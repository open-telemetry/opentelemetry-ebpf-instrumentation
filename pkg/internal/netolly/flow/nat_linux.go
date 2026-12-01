// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package flow // import "go.opentelemetry.io/obi/pkg/internal/netolly/flow"

import (
	"fmt"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"go.opentelemetry.io/obi/pkg/internal/netns"
	"go.opentelemetry.io/obi/pkg/internal/pipe"
)

// listConntrack reads the conntrack table of the host network namespace, where the node translates addresses.
func listConntrack() ([]conntrackEntry, error) {
	var entries []conntrackEntry
	err := netns.WithNetNS(1, func() error {
		for _, family := range []netlink.InetFamily{unix.AF_INET, unix.AF_INET6} {
			flows, err := netlink.ConntrackTableList(netlink.ConntrackTable, family)
			if err != nil {
				return fmt.Errorf("listing conntrack table (family %d): %w", family, err)
			}
			for _, f := range flows {
				entries = append(entries, conntrackEntry{orig: tupleOf(&f.Forward), reply: tupleOf(&f.Reverse)})
			}
		}
		return nil
	})
	return entries, err
}

func tupleOf(t *netlink.IPTuple) natTuple {
	return natTuple{
		proto:   t.Protocol,
		src:     pipe.IPAddr(t.SrcIP.To16()),
		dst:     pipe.IPAddr(t.DstIP.To16()),
		srcPort: t.SrcPort,
		dstPort: t.DstPort,
	}
}
