// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package netns // import "go.opentelemetry.io/obi/pkg/internal/netns"

import (
	"fmt"
	"net"
)

// HostIPs lists the global unicast addresses of the up, non-loopback interfaces in PID 1's network namespace.
func HostIPs() ([]string, error) {
	var ips []string
	err := WithNetNS(1, func() error {
		ifaces, err := net.Interfaces()
		if err != nil {
			return fmt.Errorf("listing interfaces: %w", err)
		}
		ips, err = globalIPs(ifaces, (*net.Interface).Addrs)
		return err
	})
	return ips, err
}

func globalIPs(ifaces []net.Interface, addrsOf func(*net.Interface) ([]net.Addr, error)) ([]string, error) {
	var ips []string
	for i := range ifaces {
		// down interfaces include kube-proxy's kube-ipvs0, which holds every Service IP
		if ifaces[i].Flags&net.FlagUp == 0 || ifaces[i].Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := addrsOf(&ifaces[i])
		if err != nil {
			return nil, fmt.Errorf("listing addresses of %s: %w", ifaces[i].Name, err)
		}
		for _, addr := range addrs {
			if ipnet, ok := addr.(*net.IPNet); ok && ipnet.IP.IsGlobalUnicast() {
				ips = append(ips, ipnet.IP.String())
			}
		}
	}
	return ips, nil
}
