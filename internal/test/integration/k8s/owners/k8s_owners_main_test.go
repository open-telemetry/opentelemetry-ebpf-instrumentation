// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// package owners tests the selection and detection of pod ownership metadata, others than deployment:
// StatefulSet and DaemonSet
package owners

import (
	"flag"
	"fmt"
	"log/slog"
	"os"
	"testing"
	"time"

	"go.opentelemetry.io/obi/internal/test/integration/components/docker"
	"go.opentelemetry.io/obi/internal/test/integration/components/kube"
	k8s "go.opentelemetry.io/obi/internal/test/integration/k8s/common"
	"go.opentelemetry.io/obi/internal/test/integration/k8s/common/testpath"
	"go.opentelemetry.io/obi/internal/test/tools"
)

const testTimeout = 3 * time.Minute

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
		docker.ImageBuild{Tag: "grpcpinger:dev", Dockerfile: k8s.DockerfilePinger},
	); err != nil {
		slog.Error("can't build docker images", "error", err)
		os.Exit(-1)
	}

	cluster = kube.NewKind("test-kind-cluster-owners",
		kube.KindConfig(testpath.Manifests+"/00-kind.yml"),
		kube.LocalImage("testserver:dev"),
		kube.LocalImage("obi:dev"),
		kube.LocalImage("grpcpinger:dev"),
		kube.Deploy(testpath.Manifests+"/01-volumes.yml"),
		kube.Deploy(testpath.Manifests+"/01-serviceaccount.yml"),
		// weaver-tapped otelcol + in-cluster weaver pod, validated at suite
		// teardown (enforcing)
		kube.WeaverValidation(kube.WeaverRequireSpans()),
		kube.Deploy(testpath.Manifests+"/03-otelcol-weaver.yml"),
		kube.Deploy(testpath.Manifests+"/04-jaeger.yml", kube.JaegerPort),
		kube.Deploy(testpath.Manifests+"/08-weaver.yml"),
		kube.DeployAfterWeaverReady(testpath.Manifests+"/05-uninstrumented-statefulset.yml", 8080),
		kube.DeployAfterWeaverReady(testpath.Manifests+"/05-uninstrumented-daemonset.yml", 8081),
		kube.DeployAfterWeaverReady(testpath.Manifests+"/05-uninstrumented-job.yml", 8082),
		kube.DeployAfterWeaverReady(testpath.Manifests+"/05-uninstrumented-cronjob.yml", 8083),
		kube.DeployAfterWeaverReady(testpath.Manifests+"/06-obi-daemonset.yml"),
	)

	cluster.Run(m)
}
