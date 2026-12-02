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
				orig, origOK := tupleOf(&f.Forward)
				reply, replyOK := tupleOf(&f.Reverse)
				if origOK && replyOK {
					entries = append(entries, conntrackEntry{orig: orig, reply: reply})
				}
			}
		}
		return nil
	})
	return entries, err
}

// tupleOf fails when netlink did not parse the addresses, which would not fit an IPAddr.
func tupleOf(t *netlink.IPTuple) (natTuple, bool) {
	src, dst := t.SrcIP.To16(), t.DstIP.To16()
	if src == nil || dst == nil {
		return natTuple{}, false
	}
	return natTuple{
		proto:   t.Protocol,
		src:     pipe.IPAddr(src),
		dst:     pipe.IPAddr(dst),
		srcPort: t.SrcPort,
		dstPort: t.DstPort,
	}, true
}
