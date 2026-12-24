// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package kube

import (
	"context"
	"net/netip"
	"testing"

	"github.com/moby/moby/api/types/container"
	"github.com/stretchr/testify/require"
	"sigs.k8s.io/e2e-framework/support"
)

func TestKindHostPorts(t *testing.T) {
	loopback := netip.MustParseAddr("127.0.0.1")
	nodes := []container.Summary{
		{Ports: []container.PortSummary{
			{IP: loopback, Type: "tcp", PrivatePort: 8080, PublicPort: 41001},
		}},
		{Ports: []container.PortSummary{
			{IP: loopback, Type: "tcp", PrivatePort: 9090, PublicPort: 41002},
			{IP: loopback, Type: "tcp", PrivatePort: 16686, PublicPort: 41003},
			{IP: loopback, Type: "tcp", PrivatePort: 4320, PublicPort: 41004},
			{IP: loopback, Type: "tcp", PrivatePort: 8888, PublicPort: 41005},
			{IP: loopback, Type: "tcp", PrivatePort: 8890, PublicPort: 41006},
		}},
	}
	k := NewKind("test",
		Deploy("prometheus.yml", PrometheusPort),
		Deploy("jaeger.yml", JaegerPort),
		WeaverValidation(),
		DeployAfterWeaverReady("app.yml", 8080),
	)
	require.NoError(t, k.setHostPorts(nodes))
	require.Equal(t, "http://127.0.0.1:41001", k.HTTPURL(8080))
	require.Equal(t, "127.0.0.1:41002", k.Prometheus().HostPort)
	require.Equal(t, "http://127.0.0.1:41003/api/traces", k.JaegerQueryURL())
	require.Equal(t, "http://127.0.0.1:41004", k.HTTPURL(weaverAdminPort))

	promOnly := NewKind("prom", Deploy("prometheus.yml", PrometheusPort))
	require.NoError(t, promOnly.setHostPorts(nodes))
	require.Equal(t, map[uint16]string{PrometheusPort: "127.0.0.1:41002"}, promOnly.hostPorts)

	tracesOnly := NewKind("traces", Deploy("jaeger.yml", JaegerPort))
	require.NoError(t, tracesOnly.setHostPorts(nodes))
	require.Equal(t, map[uint16]string{JaegerPort: "127.0.0.1:41003"}, tracesOnly.hostPorts)
	require.ErrorContains(t, tracesOnly.setHostPorts(nodes[:1]), "missing loopback mapping for TCP port 16686")

	require.ErrorContains(t, k.setHostPorts(nodes[1:]), "missing loopback mapping for TCP port 8080")
	require.ErrorContains(t, k.setHostPorts(append(nodes, nodes[0])), "multiple mappings for TCP port 8080")
	ports := nodes[1].Ports
	ports[len(ports)-1].PublicPort = 0
	require.ErrorContains(t, k.setHostPorts(nodes), "missing loopback mapping for TCP port 8890")
}

type testProvider struct {
	support.E2EClusterProvider
	kubeconfig string
	destroyed  bool
}

func (p *testProvider) GetKubeconfig() string { return p.kubeconfig }

func (p *testProvider) Destroy(context.Context) error {
	p.destroyed = true
	return nil
}

func TestKindFinishAfterFailedSetup(t *testing.T) {
	for _, tc := range []struct {
		name       string
		kubeconfig string
		destroy    bool
	}{
		{name: "creation failed"},
		{name: "created but setup failed", kubeconfig: "cluster.config", destroy: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k := NewKind("test", WeaverValidation(), ExportLogs(""))
			provider := &testProvider{kubeconfig: tc.kubeconfig}
			ctx, cancel := context.WithCancel(t.Context())
			cancel() // Bound any accidental Weaver readiness wait.
			_, err := k.finish(provider)(ctx, nil)
			require.NoError(t, err)
			require.False(t, k.weaverFailed)
			require.Equal(t, tc.destroy, provider.destroyed)
		})
	}
}
