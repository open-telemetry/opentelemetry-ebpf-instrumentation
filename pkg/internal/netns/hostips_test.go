// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package netns

import (
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGlobalIPs(t *testing.T) {
	ipNet := func(cidr string) net.Addr {
		ip, n, err := net.ParseCIDR(cidr)
		require.NoError(t, err)
		n.IP = ip
		return n
	}
	addrs := map[string][]net.Addr{
		"lo":         {ipNet("127.0.0.1/8"), ipNet("::1/128"), ipNet("192.0.2.10/32")},
		"eth0":       {ipNet("10.0.1.2/24"), ipNet("fe80::1/64"), ipNet("2600:1f18::5/128")},
		"kube-ipvs0": {ipNet("172.20.0.1/32")},
		"docker0":    {ipNet("172.17.0.1/16"), ipNet("169.254.1.1/16")},
	}
	ifaces := []net.Interface{
		{Name: "lo", Flags: net.FlagUp | net.FlagLoopback},
		{Name: "eth0", Flags: net.FlagUp},
		{Name: "kube-ipvs0"},
		{Name: "docker0", Flags: net.FlagUp},
	}

	ips, err := globalIPs(ifaces, func(iface *net.Interface) ([]net.Addr, error) {
		return addrs[iface.Name], nil
	})

	require.NoError(t, err)
	assert.Equal(t, []string{"10.0.1.2", "2600:1f18::5", "172.17.0.1"}, ips)
}
