// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package otel

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"sigs.k8s.io/e2e-framework/pkg/envconf"
	"sigs.k8s.io/e2e-framework/pkg/features"

	"go.opentelemetry.io/obi/internal/test/integration/components/docker"
	"go.opentelemetry.io/obi/internal/test/integration/components/kube"
	"go.opentelemetry.io/obi/internal/test/integration/components/promtest"
	k8s "go.opentelemetry.io/obi/internal/test/integration/k8s/common"
	"go.opentelemetry.io/obi/internal/test/integration/k8s/common/testpath"
	"go.opentelemetry.io/obi/internal/test/tools"
)

const (
	testTimeout        = 3 * time.Minute
	prometheusHostPort = "localhost:39090"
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

	cluster = kube.NewKind("test-kind-cluster-netolly-follownat",
		kube.KindConfig(testpath.Manifests+"/00-kind.yml"),
		kube.LocalImage("testserver:dev"),
		kube.LocalImage("obi:dev"),
		kube.LocalImage("httppinger:dev"),
		kube.Deploy(testpath.Manifests+"/01-volumes.yml"),
		kube.Deploy(testpath.Manifests+"/01-serviceaccount.yml"),
		kube.Deploy(testpath.Manifests+"/02-prometheus-otelscrape.yml"),
		// weaver-tapped otelcol + in-cluster weaver pod, validated at suite
		// teardown (enforcing)
		kube.WeaverValidation(),
		kube.Deploy(testpath.Manifests+"/03-otelcol-weaver.yml"),
		kube.Deploy(testpath.Manifests+"/08-weaver.yml"),
		kube.DeployAfterWeaverReady(testpath.Manifests+"/05-uninstrumented-service.yml"),
		kube.DeployAfterWeaverReady(testpath.Manifests+"/06-obi-netolly-follownat.yml"),
	)

	cluster.Run(m)
}

func TestNetworkFlowBytes_FollowNAT(t *testing.T) {
	pinger := kube.Template[k8s.Pinger]{
		TemplateFile: k8s.UninstrumentedPingerManifest,
		Data: k8s.Pinger{
			PodName:   "internal-pinger",
			TargetURL: "http://testserver:8080/iping",
			// a new connection per request, so the conntrack entries are created while OBI runs
			Env: map[string]string{"DISABLE_KEEPALIVES": "true"},
		},
	}
	cluster.TestEnv().Test(t, features.New("network flow bytes through kube-proxy").
		Setup(pinger.Deploy()).
		Teardown(pinger.Delete()).
		Assess("counts Service traffic once, between the pods", testServiceTrafficBetweenPods).
		Feature(),
	)
}

func testServiceTrafficBetweenPods(ctx context.Context, t *testing.T, _ *envconf.Config) context.Context {
	pq := promtest.Client{HostPort: prometheusHostPort}

	// requests and responses to the testserver Service are reported between the two pods
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		results, err := pq.Query(`obi_network_flow_bytes_total{src_name="internal-pinger",k8s_dst_owner_name="testserver",k8s_dst_type="Pod"}`)
		require.NoError(ct, err)
		require.NotEmpty(ct, results)
	}, testTimeout, 100*time.Millisecond)
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		results, err := pq.Query(`obi_network_flow_bytes_total{k8s_src_owner_name="testserver",k8s_src_type="Pod",dst_name="internal-pinger"}`)
		require.NoError(ct, err)
		require.NotEmpty(ct, results)
	}, testTimeout, 100*time.Millisecond)

	// AND never to or from the Service address, which would count the same bytes twice
	results, err := pq.Query(`obi_network_flow_bytes_total{src_name="internal-pinger",k8s_dst_type="Service"}`)
	require.NoError(t, err)
	require.Empty(t, results)
	results, err = pq.Query(`obi_network_flow_bytes_total{k8s_src_type="Service",dst_name="internal-pinger"}`)
	require.NoError(t, err)
	require.Empty(t, results)
	return ctx
}
