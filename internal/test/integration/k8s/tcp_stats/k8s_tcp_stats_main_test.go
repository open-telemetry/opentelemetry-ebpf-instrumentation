// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package tcpstats

import (
	"flag"
	"fmt"
	"log/slog"
	"os"
	"testing"

	"go.opentelemetry.io/obi/internal/test/integration/components/docker"
	"go.opentelemetry.io/obi/internal/test/integration/components/kube"
	k8s "go.opentelemetry.io/obi/internal/test/integration/k8s/common"
	"go.opentelemetry.io/obi/internal/test/integration/k8s/common/testpath"
	"go.opentelemetry.io/obi/internal/test/tools"
)

var cluster *kube.Kind

func TestMain(m *testing.M) {
	flag.Parse()
	if testing.Short() {
		fmt.Println("skipping integration tests in short mode")
		return
	}

	if err := docker.Build(os.Stdout, tools.ProjectDir(),
		docker.ImageBuild{Tag: "testserver:dev", Dockerfile: k8s.DockerfileTestServer},
		docker.ImageBuild{Tag: "obi:dev", Dockerfile: k8s.DockerfileOBI},
		docker.ImageBuild{Tag: "httppinger:dev", Dockerfile: k8s.DockerfileHTTPPinger},
	); err != nil {
		slog.Error("can't build docker images", "error", err)
		os.Exit(-1)
	}

	cluster = kube.NewKind("test-kind-cluster-tcp-stats",
		kube.KindConfig(testpath.Manifests+"/00-kind.yml"),
		kube.LocalImage("testserver:dev"),
		kube.LocalImage("obi:dev"),
		kube.LocalImage("httppinger:dev"),
		kube.Deploy(testpath.Manifests+"/01-volumes.yml"),
		kube.Deploy(testpath.Manifests+"/01-serviceaccount.yml"),
		kube.Deploy(testpath.Manifests+"/02-prometheus-otelscrape.yml", kube.PrometheusPort),
		// weaver-tapped otelcol + in-cluster weaver pod, validated at suite
		// teardown (enforcing)
		kube.WeaverValidation(),
		kube.Deploy(testpath.Manifests+"/03-otelcol-weaver.yml"),
		kube.Deploy(testpath.Manifests+"/08-weaver.yml"),
		kube.DeployAfterWeaverReady(testpath.Manifests+"/05-uninstrumented-service.yml"),
		kube.DeployAfterWeaverReady(testpath.Manifests+"/05-hostnetwork-pinger.yml"),
		kube.DeployAfterWeaverReady(testpath.Manifests+"/05-hostnetwork-pod-pinger.yml"),
		kube.DeployAfterWeaverReady(testpath.Manifests+"/06-obi-tcp-stats.yml"),
	)

	cluster.Run(m)
}

func TestTCPStats(t *testing.T) {
	cluster.TestEnv().Test(t, FeatureTCPStats())
}
