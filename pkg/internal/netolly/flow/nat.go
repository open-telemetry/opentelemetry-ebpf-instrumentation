// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package flow // import "go.opentelemetry.io/obi/pkg/internal/netolly/flow"

import (
	"context"
	"errors"
	"syscall"
	"time"

	"golang.org/x/time/rate"

	"go.opentelemetry.io/obi/pkg/internal/netolly/ebpf"
	"go.opentelemetry.io/obi/pkg/internal/netolly/flow/transport"
	"go.opentelemetry.io/obi/pkg/internal/pipe"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
	"go.opentelemetry.io/obi/pkg/pipe/swarm"
)

const (
	// one for the periodic map eviction, one spare for the early evictions of a full flow map
	natReadsPerActiveTimeout = 2

	natRetryInterval = time.Minute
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

func packetTuple(r *ebpf.Record) natTuple {
	a := &r.CommonAttrs
	return natTuple{proto: r.NetAttrs.TransportProtocol, src: a.SrcAddr, dst: a.DstAddr, srcPort: a.SrcPort, dstPort: a.DstPort}
}

// conntrackEntry holds the original and reply tuples of a conntrack entry.
type conntrackEntry struct {
	orig  natTuple
	reply natTuple
}

// natTable maps every form that a translated packet takes, before and after the
// node rewrites its addresses, to the connection's real ends.
type natTable map[natTuple]natTuple

func (table natTable) add(e conntrackEntry) {
	if proto := transport.Protocol(e.orig.proto); proto != transport.TCP && proto != transport.UDP {
		return
	}
	// without translation, the reply tuple is the original one reversed
	if e.reply == e.orig.reversed() {
		return
	}
	// the client is the original source, and the server is whoever answers
	forward := natTuple{proto: e.orig.proto, src: e.orig.src, dst: e.reply.src, srcPort: e.orig.srcPort, dstPort: e.reply.srcPort}
	reply := forward.reversed()

	table[e.orig] = forward
	table[e.reply.reversed()] = forward
	table[e.reply] = reply
	table[e.orig.reversed()] = reply
}

type retiredEnds struct {
	ends  natTuple
	until time.Time
}

// natFollower keeps a recent copy of the host's conntrack table.
type natFollower struct {
	list func(add func(conntrackEntry)) error
	// how long a translation outlives its conntrack entry, for the flows still on their way
	retain  time.Duration
	reads   *rate.Limiter
	table   natTable
	retired map[natTuple]retiredEnds

	batchTime time.Time
	retryAt   time.Time
	disabled  bool
	failing   bool
}

func newNATFollower(list func(add func(conntrackEntry)) error, retain, activeTimeout time.Duration) *natFollower {
	return &natFollower{
		list:    list,
		retain:  retain,
		reads:   rate.NewLimiter(rate.Every(activeTimeout/natReadsPerActiveTimeout), natReadsPerActiveTimeout),
		table:   natTable{},
		retired: map[natTuple]retiredEnds{},
	}
}

func (f *natFollower) refresh() {
	if f.disabled {
		return
	}
	f.batchTime = timeNow()
	if f.batchTime.Before(f.retryAt) || !f.reads.AllowN(f.batchTime, 1) {
		return
	}

	start := time.Now()
	// sized like the previous read, so that a large table isn't rehashed while it fills
	table := make(natTable, len(f.table))
	entries := 0
	err := f.list(func(e conntrackEntry) {
		entries++
		table.add(e)
	})
	if err != nil {
		f.fail(err)
		return
	}
	dlog().Debug("read the conntrack table", "entries", entries, "duration", time.Since(start))

	f.failing = false
	f.replace(table)
}

func (f *natFollower) fail(err error) {
	if errors.Is(err, syscall.EPERM) {
		dlog().Warn("can't read the conntrack table. Translated flows keep the addresses the node gave them", "error", err)
		f.disabled = true
		return
	}

	if f.failing {
		dlog().Debug("can't read the conntrack table", "error", err)
	} else {
		dlog().Warn("can't read the conntrack table. Translated flows keep the addresses the node gave them until a retry succeeds",
			"error", err, "retryInterval", natRetryInterval)
	}
	f.failing = true
	f.replace(natTable{})
	f.retryAt = f.batchTime.Add(natRetryInterval)
}

// replace keeps the translations missing from the new table for the retain duration.
func (f *natFollower) replace(table natTable) {
	for key, retired := range f.retired {
		if f.batchTime.After(retired.until) {
			delete(f.retired, key)
		}
	}
	for key, ends := range f.table {
		if _, kept := table[key]; !kept {
			f.retired[key] = retiredEnds{ends: ends, until: f.batchTime.Add(f.retain)}
		}
	}
	f.table = table
}

// ends returns the real ends of a translated flow.
func (f *natFollower) ends(r *ebpf.Record) (natTuple, bool) {
	if f.disabled {
		return natTuple{}, false
	}
	packet := packetTuple(r)
	// a live connection wins over a retired one that used the same tuple
	if ends, ok := f.table[packet]; ok {
		return ends, true
	}
	retired, found := f.retired[packet]
	if !found || f.batchTime.After(retired.until) {
		return natTuple{}, false
	}
	return retired.ends, true
}

// NAT records the real ends of the flows that the node translated, for the deduper to follow
// them and for reverse DNS to name them as their client resolved them.
type NAT struct {
	Enabled bool
	// how long a translation outlives its conntrack entry, for the flows still on their way
	Retain             time.Duration
	CacheActiveTimeout time.Duration
}

func NATProvider(cfg *NAT, input, output *msg.Queue[[]*ebpf.Record]) swarm.InstanceFunc {
	return func(_ context.Context) (swarm.RunFunc, error) {
		if !cfg.Enabled {
			return swarm.Bypass(input, output)
		}
		nat := newNATFollower(conntrackLister, cfg.Retain, cfg.CacheActiveTimeout)
		in := input.Subscribe(msg.SubscriberName("flow.NAT"))
		return func(_ context.Context) {
			defer output.Close()
			for records := range in {
				if len(records) > 0 {
					nat.refresh()
				}
				for _, record := range records {
					if ends, ok := nat.ends(record); ok {
						a := &record.CommonAttrs
						a.SrcRealAddr, a.DstRealAddr, a.SrcRealPort, a.DstRealPort = ends.src, ends.dst, ends.srcPort, ends.dstPort
					}
				}
				output.Send(records)
			}
		}, nil
	}
}

// followNAT rewrites a translated flow to the real ends that the NAT stage recorded.
func followNAT(r *ebpf.Record) {
	a := &r.CommonAttrs
	if a.SrcRealAddr != (pipe.IPAddr{}) {
		r.SetEndpoints(a.SrcRealAddr, a.DstRealAddr, a.SrcRealPort, a.DstRealPort)
	}
}
