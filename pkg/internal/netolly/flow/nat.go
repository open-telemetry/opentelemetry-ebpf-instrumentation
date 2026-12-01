// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package flow // import "go.opentelemetry.io/obi/pkg/internal/netolly/flow"

import (
	"time"

	"go.opentelemetry.io/obi/pkg/internal/netolly/ebpf"
	"go.opentelemetry.io/obi/pkg/internal/pipe"
)

const (
	protocolTCP = 6
	protocolUDP = 17

	// map evictions arrive once per active timeout and must see fresh entries; this only
	// bounds the reads when overflowing flows arrive one by one
	natRefreshInterval = 100 * time.Millisecond
)

// conntrackLister is replaced by tests
var conntrackLister = listConntrack

// natTuple is one direction of a connection, as a packet carries it.
type natTuple struct {
	proto   uint8
	src     pipe.IPAddr
	dst     pipe.IPAddr
	srcPort uint16
	dstPort uint16
}

func (t natTuple) reversed() natTuple {
	return natTuple{proto: t.proto, src: t.dst, dst: t.src, srcPort: t.dstPort, dstPort: t.srcPort}
}

// conntrackEntry holds the original and reply tuples of a conntrack entry.
type conntrackEntry struct {
	orig  natTuple
	reply natTuple
}

// natTable maps every form that a translated packet takes, before and after the
// node rewrites its addresses, to the connection's real ends.
type natTable map[natTuple]natTuple

func newNATTable(entries []conntrackEntry) natTable {
	table := natTable{}
	for _, e := range entries {
		if e.orig.proto != protocolTCP && e.orig.proto != protocolUDP {
			continue
		}
		// without translation, the reply tuple is the original one reversed
		if e.reply == e.orig.reversed() {
			continue
		}
		// the client is the original source, and the server is whoever answers
		forward := natTuple{proto: e.orig.proto, src: e.orig.src, dst: e.reply.src, srcPort: e.orig.srcPort, dstPort: e.reply.srcPort}
		reply := forward.reversed()

		table[e.orig] = forward
		table[e.reply.reversed()] = forward
		table[e.reply] = reply
		table[e.orig.reversed()] = reply
	}
	return table
}

func (t natTable) normalize(r *ebpf.Record) {
	a := &r.CommonAttrs
	ends, ok := t[natTuple{
		proto:   r.NetAttrs.TransportProtocol,
		src:     a.SrcAddr,
		dst:     a.DstAddr,
		srcPort: a.SrcPort,
		dstPort: a.DstPort,
	}]
	if !ok {
		return
	}
	r.SetEndpoints(ends.src, ends.dst, ends.srcPort, ends.dstPort)
}

// natFollower keeps a recent copy of the host's conntrack table.
type natFollower struct {
	list        func() ([]conntrackEntry, error)
	table       natTable
	lastRefresh time.Time
	failed      bool
}

func (f *natFollower) normalize(records []*ebpf.Record) {
	if f.failed {
		return
	}
	if now := timeNow(); now.Sub(f.lastRefresh) >= natRefreshInterval {
		entries, err := f.list()
		if err != nil {
			dlog().Warn("can't read the conntrack table. Translated flows can be counted twice", "error", err)
			f.failed = true
			return
		}
		f.table = newNATTable(entries)
		f.lastRefresh = now
	}
	for _, r := range records {
		f.table.normalize(r)
	}
}
