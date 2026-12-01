// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package flow

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/internal/netolly/ebpf"
	"go.opentelemetry.io/obi/pkg/internal/pipe"
	"go.opentelemetry.io/obi/pkg/internal/testutil"
	"go.opentelemetry.io/obi/pkg/netolly/flowdef"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
)

func addr(ip string) pipe.IPAddr {
	return pipe.IPAddr(net.ParseIP(ip).To16())
}

func tuple(src string, srcPort uint16, dst string, dstPort uint16) natTuple {
	return natTuple{proto: protocolTCP, src: addr(src), dst: addr(dst), srcPort: srcPort, dstPort: dstPort}
}

func record(t natTuple, ifIndex uint32, bytes uint64) *ebpf.Record {
	r := ebpf.NewRecord(ebpf.NetFlowId{
		TransportProtocol: t.proto, SrcPort: t.srcPort, DstPort: t.dstPort, IfIndex: ifIndex,
	}, ebpf.NetFlowMetrics{Bytes: bytes, Packets: 1})
	r.SetEndpoints(t.src, t.dst, t.srcPort, t.dstPort)
	return r
}

func endpoints(r *ebpf.Record) natTuple {
	a := r.CommonAttrs
	return natTuple{proto: r.NetAttrs.TransportProtocol, src: a.SrcAddr, dst: a.DstAddr, srcPort: a.SrcPort, dstPort: a.DstPort}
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
	// a connection without translation
	plain = conntrackEntry{
		orig:  tuple("10.0.1.5", 40002, "10.0.2.7", 8080),
		reply: tuple("10.0.2.7", 8080, "10.0.1.5", 40002),
	}
)

func TestNATTable(t *testing.T) {
	table := newNATTable([]conntrackEntry{snat, dnat, plain})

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
			r := record(tc.packet, 1, 100)
			table.normalize(r)
			assert.Equal(t, tc.want, endpoints(r))
		})
	}
	assert.NotContains(t, table, plain.orig, "untranslated connections are not stored")
}

func TestDedupeFollowNAT(t *testing.T) {
	previous := conntrackLister
	t.Cleanup(func() { conntrackLister = previous })
	conntrackLister = func() ([]conntrackEntry, error) { return []conntrackEntry{snat, dnat}, nil }

	input := msg.NewQueue[[]*ebpf.Record](msg.ChannelBufferLen(10))
	outputQueue := msg.NewQueue[[]*ebpf.Record](msg.ChannelBufferLen(10))
	output := outputQueue.Subscribe()
	dedupe, err := DeduperProvider(&Deduper{Type: flowdef.DeduperFirstCome, FCTTL: time.Minute, FollowNAT: true}, input, outputQueue)(t.Context())
	require.NoError(t, err)
	go dedupe(t.Context())

	// each connection is seen at the pod interface (1) and, translated, at the node interface (2)
	input.Send([]*ebpf.Record{
		record(snat.orig, 1, 1000),
		record(snat.reply.reversed(), 2, 1000),
		record(dnat.orig, 1, 500),
		record(dnat.reply.reversed(), 2, 500),
	})

	deduped := testutil.ReadChannel(t, output, time.Second)
	require.Len(t, deduped, 2)
	assert.Equal(t, snat.orig, endpoints(deduped[0]))
	assert.Equal(t, tuple("10.0.1.5", 40001, "10.0.2.7", 8080), endpoints(deduped[1]))
}

func TestFollowNATFailureKeepsRecords(t *testing.T) {
	f := natFollower{list: func() ([]conntrackEntry, error) { return nil, errors.New("no permission") }}
	r := record(snat.reply.reversed(), 2, 1000)

	f.normalize([]*ebpf.Record{r})

	assert.True(t, f.failed)
	assert.Equal(t, snat.reply.reversed(), endpoints(r))
}

func TestFollowNATRefreshesForNewConnections(t *testing.T) {
	previous := timeNow
	t.Cleanup(func() { timeNow = previous })
	now := time.Now()
	timeNow = func() time.Time { return now }

	var entries []conntrackEntry
	f := natFollower{list: func() ([]conntrackEntry, error) { return entries, nil }}
	f.normalize(nil)

	// a connection opened after the last read is found once the next batch arrives
	entries = []conntrackEntry{snat}
	now = now.Add(natRefreshInterval)
	r := record(snat.reply.reversed(), 2, 1000)
	f.normalize([]*ebpf.Record{r})

	assert.Equal(t, snat.orig, endpoints(r))
}
