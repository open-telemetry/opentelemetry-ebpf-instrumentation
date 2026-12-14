// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && privileged_tests

package flow

import (
	"net/netip"
	"os"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"

	"go.opentelemetry.io/obi/pkg/internal/netolly/flow/transport"
	"go.opentelemetry.io/obi/pkg/internal/pipe"
)

type conntrackListings struct {
	library []conntrackEntry
	parsed  []conntrackEntry
	err     error
}

func TestDumpConntrackMatchesNetlinkLibrary(t *testing.T) {
	require.Equal(t, 0, os.Geteuid(), "creating conntrack entries requires root")

	// enough entries for the dump to take many reads of the socket
	created := append(conntrackEntries(func(i int) netip.Addr { return netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}) }, 2000),
		conntrackEntries(func(i int) netip.Addr { return netip.AddrFrom16([16]byte{0xfd, 14: byte(i >> 8), 15: byte(i)}) }, 2000)...)

	done := make(chan conntrackListings, 1)
	go func() {
		// never unlocked, so that the thread ends with the goroutine instead of running others in the new namespace
		runtime.LockOSThread()
		done <- listInNewNetNS(created)
	}()
	got := <-done

	require.NoError(t, got.err)
	assert.ElementsMatch(t, created, got.library)
	assert.Equal(t, got.library, got.parsed)
}

// conntrackEntries returns TCP and UDP connections: without translation, with SNAT, with DNAT, and with both.
func conntrackEntries(host func(i int) netip.Addr, n int) []conntrackEntry {
	tuple := func(proto transport.Protocol, src netip.Addr, srcPort uint16, dst netip.Addr, dstPort uint16) natTuple {
		return natTuple{proto: uint8(proto), src: src.As16(), dst: dst.As16(), srcPort: srcPort, dstPort: dstPort}
	}
	service, server, node := host(0xfff0), host(0xfff1), host(0xfff2)

	entries := make([]conntrackEntry, 0, n)
	for i := range n {
		proto := transport.TCP
		if i%2 == 1 {
			proto = transport.UDP
		}
		client, port := host(i), uint16(10000+i)

		orig := tuple(proto, client, port, server, 8080)
		reply := tuple(proto, server, 8080, client, port)
		switch i % 4 {
		case 1:
			reply.dst = node.As16()
		case 2:
			orig.dst, orig.dstPort = service.As16(), 80
		case 3:
			orig.dst, orig.dstPort = service.As16(), 80
			reply.dst = node.As16()
		}
		entries = append(entries, conntrackEntry{orig: orig, reply: reply})
	}
	return entries
}

func listInNewNetNS(entries []conntrackEntry) conntrackListings {
	var l conntrackListings
	if l.err = unix.Unshare(unix.CLONE_NEWNET); l.err != nil {
		return l
	}
	for _, e := range entries {
		if l.err = netlink.ConntrackCreate(netlink.ConntrackTable, familyOf(e.orig), conntrackFlow(e)); l.err != nil {
			return l
		}
	}

	buf := make([]byte, nl.RECEIVE_BUFFER_SIZE)
	for _, family := range []netlink.InetFamily{unix.AF_INET, unix.AF_INET6} {
		var flows []*netlink.ConntrackFlow
		if flows, l.err = netlink.ConntrackTableList(netlink.ConntrackTable, family); l.err != nil {
			return l
		}
		for _, f := range flows {
			l.library = append(l.library, conntrackEntry{orig: libraryTuple(&f.Forward), reply: libraryTuple(&f.Reverse)})
		}
		if l.err = dumpConntrack(family, buf, func(e conntrackEntry) { l.parsed = append(l.parsed, e) }); l.err != nil {
			return l
		}
	}
	return l
}

func familyOf(t natTuple) netlink.InetFamily {
	if netip.AddrFrom16(t.src).Is4In6() {
		return unix.AF_INET
	}
	return unix.AF_INET6
}

func conntrackFlow(e conntrackEntry) *netlink.ConntrackFlow {
	f := &netlink.ConntrackFlow{
		FamilyType: uint8(familyOf(e.orig)),
		Forward:    flowTuple(e.orig),
		Reverse:    flowTuple(e.reply),
		TimeOut:    3600,
	}
	if transport.Protocol(e.orig.proto) == transport.TCP {
		f.ProtoInfo = &netlink.ProtoInfoTCP{State: nl.TCP_CONNTRACK_ESTABLISHED}
	}
	return f
}

// flowTuple encodes IPv4 addresses in 4 bytes, as the library sends the addresses as they are
func flowTuple(t natTuple) netlink.IPTuple {
	return netlink.IPTuple{
		Protocol: t.proto,
		SrcIP:    netip.AddrFrom16(t.src).Unmap().AsSlice(),
		DstIP:    netip.AddrFrom16(t.dst).Unmap().AsSlice(),
		SrcPort:  t.srcPort,
		DstPort:  t.dstPort,
	}
}

// libraryTuple converts the tuples of netlink.ConntrackTableList as OBI did before parsing them itself.
func libraryTuple(t *netlink.IPTuple) natTuple {
	return natTuple{
		proto:   t.Protocol,
		src:     pipe.IPAddr(t.SrcIP.To16()),
		dst:     pipe.IPAddr(t.DstIP.To16()),
		srcPort: t.SrcPort,
		dstPort: t.DstPort,
	}
}
