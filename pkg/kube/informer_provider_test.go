// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package kube

import (
	"log/slog"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func testNode(name string, addrs ...v1.NodeAddress) *v1.Node {
	return &v1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Status:     v1.NodeStatus{Addresses: addrs},
	}
}

func TestCheckLocalHostNameWithNodeName(t *testing.T) {
	previous := hostIPs
	hostIPs = func() ([]string, error) { return []string{"10.0.2.20", "2600:1f18::5"}, nil }
	t.Cleanup(func() { hostIPs = previous })

	client := fake.NewClientset(
		testNode("ip-10-0-0-5.ec2.internal"),
		testNode("i-0aaaaaaaaaaaaaaaa",
			v1.NodeAddress{Type: v1.NodeInternalIP, Address: "10.0.1.10"},
			v1.NodeAddress{Type: v1.NodeInternalDNS, Address: "ip-10-0-1-10.ec2.internal"},
		),
		testNode("i-0bbbbbbbbbbbbbbbb",
			v1.NodeAddress{Type: v1.NodeInternalIP, Address: "10.0.2.20"},
		),
		testNode("i-0cccccccccccccccc",
			v1.NodeAddress{Type: v1.NodeHostName, Address: "IP-10-0-3-30"},
		),
	)

	for _, tc := range []struct {
		hostName string
		want     string
	}{
		{hostName: "ip-10-0-0-5", want: "ip-10-0-0-5.ec2.internal"},
		{hostName: "ip-10-0-1-10", want: "i-0aaaaaaaaaaaaaaaa"},
		{hostName: "ip-10-0-1-10.ec2.internal", want: "i-0aaaaaaaaaaaaaaaa"},
		{hostName: "ip-10-0-3-30", want: "i-0cccccccccccccccc"},
		{hostName: "unrelated", want: "i-0bbbbbbbbbbbbbbbb"},
	} {
		t.Run(tc.hostName, func(t *testing.T) {
			got, err := checkLocalHostNameWithNodeName(t.Context(), slog.Default(), client, tc.hostName)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestCheckLocalHostNameWithNodeNameAmbiguousAddress(t *testing.T) {
	previous := hostIPs
	t.Cleanup(func() { hostIPs = previous })

	client := fake.NewClientset(
		testNode("i-0aaaaaaaaaaaaaaaa",
			v1.NodeAddress{Type: v1.NodeInternalIP, Address: "10.0.1.10"},
			v1.NodeAddress{Type: v1.NodeInternalDNS, Address: "worker-a.zone1.internal"},
		),
		testNode("i-0bbbbbbbbbbbbbbbb",
			v1.NodeAddress{Type: v1.NodeInternalIP, Address: "10.0.2.20"},
			v1.NodeAddress{Type: v1.NodeInternalDNS, Address: "worker-a.zone2.internal"},
		),
		testNode("i-0cccccccccccccccc",
			v1.NodeAddress{Type: v1.NodeInternalIP, Address: "10.0.1.10"},
		),
	)

	for _, tc := range []struct {
		name    string
		hostIPs []string
		want    string
	}{
		{name: "host IP identifies the node", hostIPs: []string{"10.0.2.20"}, want: "i-0bbbbbbbbbbbbbbbb"},
		{name: "host IP is ambiguous too", hostIPs: []string{"10.0.1.10"}, want: "worker-a"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hostIPs = func() ([]string, error) { return tc.hostIPs, nil }

			got, err := checkLocalHostNameWithNodeName(t.Context(), slog.Default(), client, "worker-a")
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestCheckLocalHostNameWithNodeNameNoMatch(t *testing.T) {
	previous := hostIPs
	hostIPs = func() ([]string, error) { return []string{"192.0.2.1"}, nil }
	t.Cleanup(func() { hostIPs = previous })

	client := fake.NewClientset(testNode("i-0aaaaaaaaaaaaaaaa",
		v1.NodeAddress{Type: v1.NodeInternalIP, Address: "10.0.1.10"},
		v1.NodeAddress{Type: v1.NodeInternalDNS, Address: "ip-10-0-1-10.ec2.internal"},
	))

	got, err := checkLocalHostNameWithNodeName(t.Context(), slog.Default(), client, "ip-10-0-1-1")
	require.NoError(t, err)
	assert.Equal(t, "ip-10-0-1-1", got)
}
