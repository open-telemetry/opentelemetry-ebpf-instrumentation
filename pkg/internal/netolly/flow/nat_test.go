// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package flow

import (
	"errors"
	"fmt"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/internal/netolly/ebpf"
	"go.opentelemetry.io/obi/pkg/internal/netolly/flow/transport"
	"go.opentelemetry.io/obi/pkg/internal/pipe"
	"go.opentelemetry.io/obi/pkg/internal/testutil"
	"go.opentelemetry.io/obi/pkg/netolly/flowdef"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
)

func addr(ip string) pipe.IPAddr {
	return pipe.IPAddr(net.ParseIP(ip).To16())
}

func tuple(src string, srcPort uint16, dst string, dstPort uint16) natTuple {
	return natTuple{proto: uint8(transport.TCP), src: addr(src), dst: addr(dst), srcPort: srcPort, dstPort: dstPort}
}

func record(t natTuple, ifIndex uint32, bytes uint64) *ebpf.Record {
	r := ebpf.NewRecord(ebpf.NetFlowId{
		TransportProtocol: t.proto, SrcPort: t.srcPort, DstPort: t.dstPort, IfIndex: ifIndex,
	}, ebpf.NetFlowMetrics{Bytes: bytes, Packets: 1})
	r.SetEndpoints(t.src, t.dst, t.srcPort, t.dstPort)
	return r
}

var (
	// a pod reaches the internet, and the node rewrites the source (SNAT)
	snat = conntrackEntry{
		orig:  tuple("10.0.1.5", 40000, "140.82.112.3", 443),
		reply: tuple("140.82.112.3", 443, "10.0.0.10", 61000),
	}
	// a pod reaches a ClusterIP Service, and kube-proxy rewrites the destination (DNAT)
	dnat = conntrackEntry{
		orig:  tuple("10.0.1.5", 40001, "172.20.0.10", 80),
		reply: tuple("10.0.2.7", 8080, "10.0.1.5", 40001),
	}
	// a pod reaches a Service that selects the pod itself, and kube-proxy rewrites both ends (hairpin)
	hairpin = conntrackEntry{
		orig:  tuple("10.0.1.5", 40003, "172.20.0.11", 80),
		reply: tuple("10.0.1.5", 8080, "10.0.1.1", 62000),
	}
	// a connection without translation
	plain = conntrackEntry{
		orig:  tuple("10.0.1.5", 40002, "10.0.2.7", 8080),
		reply: tuple("10.0.2.7", 8080, "10.0.1.5", 40002),
	}
)

// fakeClock replaces timeNow until the test ends.
func fakeClock(t *testing.T) *time.Time {
	previous := timeNow
	t.Cleanup(func() { timeNow = previous })
	now := time.Now()
	timeNow = func() time.Time { return now }
	return &now
}

func normalized(f *natFollower, packet natTuple) natTuple {
	if ends, ok := f.ends(record(packet, 1, 100)); ok {
		return ends
	}
	return packet
}

// listing lists what entries holds at each read.
func listing(entries *[]conntrackEntry) func(func(conntrackEntry)) error {
	return func(add func(conntrackEntry)) error {
		for _, e := range *entries {
			add(e)
		}
		return nil
	}
}

func TestNATTable(t *testing.T) {
	f := newNATFollower(listing(&[]conntrackEntry{snat, dnat, plain}), time.Minute, 0)
	f.refresh()

	for _, tc := range []struct {
		name   string
		packet natTuple
		want   natTuple
	}{
		{name: "SNAT, pod side", packet: snat.orig, want: snat.orig},
		{name: "SNAT, node side", packet: snat.reply.reversed(), want: snat.orig},
		{name: "SNAT reply, node side", packet: snat.reply, want: snat.orig.reversed()},
		{name: "SNAT reply, pod side", packet: snat.orig.reversed(), want: snat.orig.reversed()},
		{name: "DNAT, before translation", packet: dnat.orig, want: tuple("10.0.1.5", 40001, "10.0.2.7", 8080)},
		{name: "DNAT, after translation", packet: dnat.reply.reversed(), want: tuple("10.0.1.5", 40001, "10.0.2.7", 8080)},
		{name: "DNAT reply, before translation", packet: dnat.reply, want: tuple("10.0.2.7", 8080, "10.0.1.5", 40001)},
		{name: "DNAT reply, after translation", packet: dnat.orig.reversed(), want: tuple("10.0.2.7", 8080, "10.0.1.5", 40001)},
		{name: "no translation", packet: plain.orig, want: plain.orig},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, normalized(f, tc.packet))
		})
	}
	assert.NotContains(t, f.table, plain.orig, "untranslated connections are not stored")
}

func runNAT(t *testing.T, input, output *msg.Queue[[]*ebpf.Record]) {
	run, err := NATProvider(&NAT{Enabled: true, Retain: time.Minute, CacheActiveTimeout: time.Second}, input, output)(t.Context())
	require.NoError(t, err)
	go run(t.Context())
}

func runDeduper(t *testing.T) (*msg.Queue[[]*ebpf.Record], <-chan []*ebpf.Record) {
	input := msg.NewQueue[[]*ebpf.Record](msg.ChannelBufferLen(10))
	natQueue := msg.NewQueue[[]*ebpf.Record](msg.ChannelBufferLen(10))
	outputQueue := msg.NewQueue[[]*ebpf.Record](msg.ChannelBufferLen(10))
	output := outputQueue.Subscribe()
	runNAT(t, input, natQueue)
	dedupe, err := DeduperProvider(&Deduper{Type: flowdef.DeduperFirstCome, FCTTL: time.Minute, FollowNAT: true}, natQueue, outputQueue)(t.Context())
	require.NoError(t, err)
	go dedupe(t.Context())
	return input, output
}

func TestNATRecordsRealEnds(t *testing.T) {
	previous := conntrackLister
	t.Cleanup(func() { conntrackLister = previous })
	conntrackLister = listing(&[]conntrackEntry{snat, plain})

	input := msg.NewQueue[[]*ebpf.Record](msg.ChannelBufferLen(10))
	outputQueue := msg.NewQueue[[]*ebpf.Record](msg.ChannelBufferLen(10))
	output := outputQueue.Subscribe()
	runNAT(t, input, outputQueue)

	input.Send([]*ebpf.Record{
		record(snat.reply.reversed(), 2, 1000),
		record(snat.reply, 2, 1000),
		record(plain.orig, 1, 500),
	})

	records := testutil.ReadChannel(t, output, time.Second)
	require.Len(t, records, 3, "every flow is still counted")

	// THEN the node-side copies of the SNAT connection keep their addresses, and record the pod's
	assert.Equal(t, snat.reply.reversed(), packetTuple(records[0]))
	assert.Equal(t, snat.orig, realEnds(records[0]))
	assert.Equal(t, snat.reply, packetTuple(records[1]))
	assert.Equal(t, snat.orig.reversed(), realEnds(records[1]))

	// AND untranslated flows have none
	assert.Equal(t, natTuple{proto: plain.orig.proto}, realEnds(records[2]))
}

func realEnds(r *ebpf.Record) natTuple {
	a := &r.CommonAttrs
	return natTuple{proto: r.NetAttrs.TransportProtocol, src: a.SrcRealAddr, dst: a.DstRealAddr, srcPort: a.SrcRealPort, dstPort: a.DstRealPort}
}

func TestDedupeFollowNAT(t *testing.T) {
	previous := conntrackLister
	t.Cleanup(func() { conntrackLister = previous })
	conntrackLister = listing(&[]conntrackEntry{snat, dnat})
	input, output := runDeduper(t)

	// each connection is seen at the pod interface (1) and, translated, at the node interface (2)
	input.Send([]*ebpf.Record{
		record(snat.orig, 1, 1000),
		record(snat.reply.reversed(), 2, 1000),
		record(dnat.orig, 1, 500),
		record(dnat.reply.reversed(), 2, 500),
	})

	deduped := testutil.ReadChannel(t, output, time.Second)
	require.Len(t, deduped, 2)
	assert.Equal(t, snat.orig, packetTuple(deduped[0]))
	assert.Equal(t, tuple("10.0.1.5", 40001, "10.0.2.7", 8080), packetTuple(deduped[1]))
}

func TestDedupeFollowNATHairpin(t *testing.T) {
	previous := conntrackLister
	t.Cleanup(func() { conntrackLister = previous })
	conntrackLister = listing(&[]conntrackEntry{hairpin})
	input, output := runDeduper(t)

	// both observations cross the pod's own host-side interface (3)
	for _, bytes := range []uint64{1000, 300} {
		input.Send([]*ebpf.Record{
			record(hairpin.orig, 3, bytes),
			record(hairpin.reply.reversed(), 3, bytes),
		})

		deduped := testutil.ReadChannel(t, output, time.Second)
		require.Len(t, deduped, 1, "batch with %d bytes", bytes)
		assert.Equal(t, tuple("10.0.1.5", 40003, "10.0.1.5", 8080), packetTuple(deduped[0]))
		assert.Equal(t, bytes, deduped[0].Metrics.Bytes)
	}
}

func TestFollowNATPermissionErrorDisablesIt(t *testing.T) {
	now := fakeClock(t)
	reads := 0
	f := newNATFollower(func(func(conntrackEntry)) error {
		reads++
		return fmt.Errorf("join target netns: %w", syscall.EPERM)
	}, time.Minute, 0)

	f.refresh()
	*now = now.Add(time.Hour)
	f.refresh()

	assert.Equal(t, 1, reads)
	assert.Equal(t, snat.reply.reversed(), normalized(f, snat.reply.reversed()))
}

func TestFollowNATRetriesOtherErrors(t *testing.T) {
	now := fakeClock(t)
	var err error
	// a read that fails midway, after listing some entries
	f := newNATFollower(func(add func(conntrackEntry)) error {
		add(snat)
		return err
	}, time.Minute, 0)

	err = errors.New("no buffer space available")
	f.refresh()
	assert.Equal(t, snat.reply.reversed(), normalized(f, snat.reply.reversed()))

	// the next batches before the retry interval don't read the table again
	err = nil
	*now = now.Add(natRetryInterval - time.Second)
	f.refresh()
	assert.Equal(t, snat.reply.reversed(), normalized(f, snat.reply.reversed()))

	*now = now.Add(time.Second)
	f.refresh()
	assert.Equal(t, snat.orig, normalized(f, snat.reply.reversed()))
}

func TestFollowNATRefreshesForNewConnections(t *testing.T) {
	fakeClock(t)
	var entries []conntrackEntry
	f := newNATFollower(listing(&entries), time.Minute, time.Second)
	f.refresh()

	// a full flow map is evicted early, with connections opened since the periodic read
	entries = []conntrackEntry{snat}
	f.refresh()

	assert.Equal(t, snat.orig, normalized(f, snat.reply.reversed()))
}

func countReads(reads *int) func(func(conntrackEntry)) error {
	return func(func(conntrackEntry)) error {
		*reads++
		return nil
	}
}

func TestFollowNATReadsForEveryPeriodicEviction(t *testing.T) {
	now := fakeClock(t)
	reads := 0
	f := newNATFollower(countReads(&reads), time.Minute, time.Second)

	for early := 10 * time.Millisecond; early < time.Second; early += 10 * time.Millisecond {
		start := *now
		before := reads
		f.refresh()
		require.Equal(t, before+1, reads, "periodic eviction after an early one")

		*now = start.Add(early)
		f.refresh()
		*now = start.Add(time.Second)
	}
}

func TestFollowNATBoundsReadsWhileFlowMapIsFull(t *testing.T) {
	now := fakeClock(t)
	reads := 0
	f := newNATFollower(countReads(&reads), time.Minute, time.Second)

	// the full flow map is evicted every 10 ms
	const periods = 10
	for range periods*100 + 1 {
		f.refresh()
		*now = now.Add(10 * time.Millisecond)
	}
	// two at once, then one every half period
	assert.Equal(t, 2+2*periods, reads)
}

func TestFollowNATKeepsTranslationsConntrackDropped(t *testing.T) {
	now := fakeClock(t)
	entries := []conntrackEntry{snat}
	f := newNATFollower(listing(&entries), time.Minute, 0)
	f.refresh()

	// conntrack drops the connection while its last flows are still on their way
	entries = nil
	*now = now.Add(time.Second)
	f.refresh()
	assert.Equal(t, snat.orig, normalized(f, snat.reply.reversed()))

	// until the retain duration passes
	*now = now.Add(time.Minute + time.Nanosecond)
	f.refresh()
	assert.Equal(t, snat.reply.reversed(), normalized(f, snat.reply.reversed()))
	assert.Empty(t, f.retired)
}

func TestFollowNATReusedTupleReplacesRetiredTranslation(t *testing.T) {
	now := fakeClock(t)
	entries := []conntrackEntry{snat}
	f := newNATFollower(listing(&entries), time.Minute, 0)
	f.refresh()

	entries = nil
	*now = now.Add(time.Second)
	f.refresh()

	// another pod's connection gets the same node address and port
	reused := conntrackEntry{
		orig:  tuple("10.0.1.6", 50000, "140.82.112.3", 443),
		reply: snat.reply,
	}
	entries = []conntrackEntry{reused}
	*now = now.Add(time.Second)
	f.refresh()

	assert.Equal(t, reused.orig, normalized(f, snat.reply.reversed()))
}
