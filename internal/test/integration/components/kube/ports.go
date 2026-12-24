// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package kube // import "go.opentelemetry.io/obi/internal/test/integration/components/kube"

import (
	"context"
	"fmt"
	"net/netip"
	"slices"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
	"sigs.k8s.io/e2e-framework/pkg/envconf"

	"go.opentelemetry.io/obi/internal/test/integration/components/promtest"
)

const (
	PrometheusPort = 9090
	JaegerPort     = 16686
)

type prometheusKey struct{}

func (k *Kind) discoverPorts(ctx context.Context, _ *envconf.Config) (context.Context, error) {
	cl, err := client.New(client.FromEnv)
	if err != nil {
		return ctx, fmt.Errorf("creating Docker client: %w", err)
	}
	defer cl.Close()

	// In multi-node suites the application and telemetry ports are on different workers.
	nodes, err := cl.ContainerList(ctx, client.ContainerListOptions{
		Filters: make(client.Filters).Add("label", "io.x-k8s.kind.cluster="+k.clusterName),
	})
	if err != nil {
		return ctx, fmt.Errorf("listing kind nodes for %q: %w", k.clusterName, err)
	}
	if err := k.setHostPorts(nodes.Items); err != nil {
		return ctx, fmt.Errorf("discovering ports for %q: %w", k.clusterName, err)
	}
	log().Info("kind host ports", "cluster", k.clusterName, "ports", k.hostPorts)
	return context.WithValue(ctx, prometheusKey{}, k.Prometheus()), nil
}

func (k *Kind) setHostPorts(nodes []container.Summary) error {
	hostPorts := make(map[uint16]string, len(k.requiredPorts))
	for _, node := range nodes {
		for _, p := range node.Ports {
			if p.Type != "tcp" || p.PublicPort == 0 || !p.IP.IsLoopback() {
				continue
			}
			if !slices.Contains(k.requiredPorts, p.PrivatePort) {
				continue
			}
			if _, ok := hostPorts[p.PrivatePort]; ok {
				return fmt.Errorf("multiple mappings for TCP port %d", p.PrivatePort)
			}
			hostPorts[p.PrivatePort] = netip.AddrPortFrom(p.IP, p.PublicPort).String()
		}
	}

	for _, port := range k.requiredPorts {
		if hostPorts[port] == "" {
			return fmt.Errorf("missing loopback mapping for TCP port %d", port)
		}
	}
	k.hostPorts = hostPorts
	return nil
}

// HTTPURL resolves a kind node port to the URL reachable from the test host.
func (k *Kind) HTTPURL(port uint16) string {
	return "http://" + k.hostPorts[port]
}

func (k *Kind) JaegerQueryURL() string {
	return k.HTTPURL(JaegerPort) + "/api/traces"
}

func (k *Kind) Prometheus() promtest.Client {
	return promtest.Client{HostPort: k.hostPorts[PrometheusPort]}
}

// PrometheusFromContext is for e2e features shared by multiple suites.
func PrometheusFromContext(ctx context.Context) promtest.Client {
	return ctx.Value(prometheusKey{}).(promtest.Client)
}
