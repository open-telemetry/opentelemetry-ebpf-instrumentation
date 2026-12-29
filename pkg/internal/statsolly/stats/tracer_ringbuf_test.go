// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package stats

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"testing"
	"time"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/ebpf/ringbuf"
	"go.opentelemetry.io/obi/pkg/internal/pipe"
	"go.opentelemetry.io/obi/pkg/internal/statsolly/ebpf"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
)

const traceLoopTestTimeout = time.Second

const (
	wireSizeTCPRtt                  = 44
	wireSizeTCPFailedConnection     = 40
	wireSizeTCPSuccessfulConnection = 40
	wireSizeTCPRetransmit           = 40
	wireSizeTCPIo                   = 80
	wireSizeTCPReset                = 40

	wireFlagsOffset          = 0
	wireRttRoleOffset        = 1
	wireRttValueOffset       = 4
	wireRttConnOffset        = 8
	wireFailedReasonOffset   = 1
	wireFailedRoleOffset     = 2
	wireFailedConnOffset     = 4
	wireSuccessfulRoleOffset = 1
	wireSuccessfulConnOffset = 4
	wireRetransmitRoleOffset = 1
	wireRetransmitConnOffset = 4
	wireTCPIoDirectionOffset = 1
	wireTCPIoRoleOffset      = 2
	wireTCPIoSockPtrOffset   = 8
	wireTCPIoStartNsOffset   = 16
	wireTCPIoBytesOffset     = 24
	wireTCPIoCgroupIDOffset  = 32
	wireTCPIoConnOffset      = 40
	wireTCPIoPIDOffset       = 76
	wireResetDirectionOffset = 1
	wireResetCauseOffset     = 2
	wireResetRoleOffset      = 3
	wireResetConnOffset      = 4
	wireConnSrcAddrOffset    = 0
	wireConnDstAddrOffset    = 16
	wireConnSrcPortOffset    = 32
	wireConnDstPortOffset    = 34
)

func TestStatsEventWireSizes(t *testing.T) {
	assert.Equal(t, uintptr(wireSizeTCPRtt), unsafe.Sizeof(ebpf.StatsTCPRtt{}))
	assert.Equal(t, uintptr(wireSizeTCPFailedConnection), unsafe.Sizeof(ebpf.StatsTCPFailedConnection{}))
	assert.Equal(t, uintptr(wireSizeTCPSuccessfulConnection), unsafe.Sizeof(ebpf.StatsTCPSuccessfulConnection{}))
	assert.Equal(t, uintptr(wireSizeTCPRetransmit), unsafe.Sizeof(ebpf.StatsTCPRetransmit{}))
	assert.Equal(t, uintptr(wireSizeTCPIo), unsafe.Sizeof(ebpf.StatsTCPIo{}))
	assert.Equal(t, uintptr(wireSizeTCPReset), unsafe.Sizeof(ebpf.StatsTCPReset{}))
}

func TestParseStatDecodesEveryEventType(t *testing.T) {
	ipv4Conn := ebpf.Conn{
		S_addr: testIP("192.0.2.1"),
		D_addr: testIP("198.51.100.2"),
		S_port: 43123,
		D_port: 443,
	}
	ipv6Conn := ebpf.Conn{
		S_addr: testIP("2001:db8::1"),
		D_addr: testIP("2001:db8::2"),
		S_port: 32000,
		D_port: 8080,
	}
	oneZeroPortConn := ebpf.Conn{
		S_addr: testIP("203.0.113.10"),
		D_addr: testIP("203.0.113.20"),
		D_port: 8443,
	}
	rttRaw := newWireStat(ebpf.StatTypeTCPRtt, wireSizeTCPRtt, wireRttConnOffset, ipv4Conn)
	rttRaw[wireRttRoleOffset] = uint8(ebpf.CodeRoleServer)
	rttRaw[2], rttRaw[3] = 0xa1, 0xa2
	binary.NativeEndian.PutUint32(rttRaw[wireRttValueOffset:], 12500)
	failedRaw := newWireStat(
		ebpf.StatTypeTCPFailedConnection,
		wireSizeTCPFailedConnection,
		wireFailedConnOffset,
		ipv6Conn,
	)
	failedRaw[wireFailedReasonOffset] = uint8(ebpf.CodeConnectionRefused)
	failedRaw[wireFailedRoleOffset] = uint8(ebpf.CodeRoleClient)
	failedRaw[3] = 0xb1
	successfulRaw := newWireStat(
		ebpf.StatTypeTCPSuccessfulConnection,
		wireSizeTCPSuccessfulConnection,
		wireSuccessfulConnOffset,
		ipv4Conn,
	)
	successfulRaw[wireSuccessfulRoleOffset] = uint8(ebpf.CodeRoleServer)
	successfulRaw[2], successfulRaw[3] = 0xe1, 0xe2
	retransmitRaw := newWireStat(
		ebpf.StatTypeTCPRetransmit,
		wireSizeTCPRetransmit,
		wireRetransmitConnOffset,
		oneZeroPortConn,
	)
	retransmitRaw[wireRetransmitRoleOffset] = uint8(ebpf.CodeRoleClient)
	retransmitRaw[2], retransmitRaw[3] = 0xc2, 0xc3
	tcpIoRaw := newWireStat(ebpf.StatTypeTCPIo, wireSizeTCPIo, wireTCPIoConnOffset, ipv4Conn)
	tcpIoRaw[wireTCPIoDirectionOffset] = uint8(ebpf.CodeDirectionTransmit)
	tcpIoRaw[wireTCPIoRoleOffset] = uint8(ebpf.CodeRoleClient)
	tcpIoRaw[3], tcpIoRaw[7] = 0xd1, 0xd2
	binary.NativeEndian.PutUint64(tcpIoRaw[wireTCPIoStartNsOffset:], testStartNs)
	binary.NativeEndian.PutUint64(tcpIoRaw[wireTCPIoBytesOffset:], 5<<30)
	binary.NativeEndian.PutUint64(tcpIoRaw[wireTCPIoCgroupIDOffset:], testCgroupID)
	binary.NativeEndian.PutUint32(tcpIoRaw[wireTCPIoPIDOffset:], testPID)
	resetRaw := newWireStat(ebpf.StatTypeTCPReset, wireSizeTCPReset, wireResetConnOffset, ipv6Conn)
	resetRaw[wireResetDirectionOffset] = uint8(ebpf.CodeDirectionTransmit)
	resetRaw[wireResetCauseOffset] = uint8(ebpf.CodeResetCauseApplication)
	resetRaw[wireResetRoleOffset] = uint8(ebpf.CodeRoleServer)

	tests := []struct {
		name string
		raw  []byte
		want *ebpf.Stat
	}{
		{
			name: "TCP RTT with IPv4 addresses",
			raw:  rttRaw,
			want: &ebpf.Stat{
				Type: ebpf.StatTypeTCPRtt,
				TCPRtt: &ebpf.TCPRtt{
					SrttUs: 12500,
					Role:   uint8(ebpf.CodeRoleServer),
				},
				CommonAttrs: commonAttrs(ipv4Conn),
			},
		},
		{
			name: "failed connection with IPv6 addresses",
			raw:  failedRaw,
			want: &ebpf.Stat{
				Type: ebpf.StatTypeTCPFailedConnection,
				TCPFailedConnection: &ebpf.TCPFailedConnection{
					Reason: uint8(ebpf.CodeConnectionRefused),
					Role:   uint8(ebpf.CodeRoleClient),
				},
				CommonAttrs: commonAttrs(ipv6Conn),
			},
		},
		{
			name: "successful connection with IPv4 addresses",
			raw:  successfulRaw,
			want: &ebpf.Stat{
				Type: ebpf.StatTypeTCPSuccessfulConnection,
				TCPSuccessfulConnection: &ebpf.TCPSuccessfulConnection{
					Role: uint8(ebpf.CodeRoleServer),
				},
				CommonAttrs: commonAttrs(ipv4Conn),
			},
		},
		{
			name: "TCP retransmit with one zero port",
			raw:  retransmitRaw,
			want: &ebpf.Stat{
				Type:              ebpf.StatTypeTCPRetransmit,
				TCPRetransmit:     true,
				TCPRetransmitRole: uint8(ebpf.CodeRoleClient),
				CommonAttrs:       commonAttrs(oneZeroPortConn),
			},
		},
		{
			name: "TCP I/O",
			raw:  tcpIoRaw,
			want: &ebpf.Stat{
				Type: ebpf.StatTypeTCPIo,
				TCPIo: &ebpf.TCPIo{
					Direction: uint8(ebpf.CodeDirectionTransmit),
					Role:      uint8(ebpf.CodeRoleClient),
					Bytes:     5 << 30,
				},
				CommonAttrs: withProcess(commonAttrs(ipv4Conn)),
			},
		},
		{
			name: "TCP reset with IPv6 addresses",
			raw:  resetRaw,
			want: &ebpf.Stat{
				Type: ebpf.StatTypeTCPReset,
				TCPReset: &ebpf.TCPReset{
					Direction: uint8(ebpf.CodeDirectionTransmit),
					Cause:     uint8(ebpf.CodeResetCauseApplication),
					Role:      uint8(ebpf.CodeRoleServer),
				},
				CommonAttrs: commonAttrs(ipv6Conn),
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ignore, err := parseStat(NewTCPIoTotals(), &ringbuf.Record{RawSample: tt.raw})

			require.NoError(t, err)
			assert.False(t, ignore)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestParseStatRejectsMalformedRecords(t *testing.T) {
	tests := []struct {
		name   string
		record *ringbuf.Record
	}{
		{name: "nil record"},
		{name: "nil sample", record: &ringbuf.Record{}},
		{name: "empty sample", record: &ringbuf.Record{RawSample: []byte{}}},
		{name: "zero tag", record: &ringbuf.Record{RawSample: []byte{0}}},
		{name: "unknown tag", record: &ringbuf.Record{RawSample: []byte{255}}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ignore, err := parseStat(NewTCPIoTotals(), tt.record)

			require.Error(t, err)
			assert.False(t, ignore)
			assert.Nil(t, got)
		})
	}
}

func TestParseStatRejectsEveryTruncatedEventLength(t *testing.T) {
	for _, tt := range minimalWireStats() {
		for length := 1; length < len(tt.raw); length++ {
			t.Run(fmt.Sprintf("%s/length_%d", tt.name, length), func(t *testing.T) {
				got, ignore, err := parseStat(NewTCPIoTotals(), &ringbuf.Record{RawSample: tt.raw[:length]})

				require.Error(t, err)
				assert.False(t, ignore)
				assert.Nil(t, got)
			})
		}
	}
}

func TestConnToCommonAttrsDropsUnspecifiedConnection(t *testing.T) {
	conn := ebpf.Conn{
		S_addr: testIP("192.0.2.10"),
		D_addr: testIP("2001:db8::10"),
	}

	assert.Equal(t, pipe.CommonAttrs{}, connToCommonAttrs(conn))
}

func TestNewRingBufTracerInitializesForwarder(t *testing.T) {
	tracer := NewRingBufTracer(nil, nil, 0, NewTCPIoTotals())

	assert.NotNil(t, tracer.forward)
}

func TestTraceLoopForwardsOutputAndClosesOnCancellation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), traceLoopTestTimeout)
	defer cancel()

	want := []*ebpf.Stat{{Type: ebpf.StatTypeTCPRetransmit, TCPRetransmit: true}}
	tracer := &RingBufTracer{
		forward: func(ctx context.Context, out *msg.Queue[[]*ebpf.Stat]) {
			out.SendCtx(ctx, want)
			<-ctx.Done()
		},
	}
	out := msg.NewQueue[[]*ebpf.Stat](msg.ChannelBufferLen(1))
	output := out.Subscribe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		tracer.TraceLoop(out)(ctx)
	}()

	select {
	case got := <-output:
		assert.Equal(t, want, got)
	case <-ctx.Done():
		t.Fatal("timed out waiting for trace output")
	}

	cancel()
	shutdownCtx, stopWaiting := context.WithTimeout(t.Context(), traceLoopTestTimeout)
	defer stopWaiting()
	select {
	case <-done:
	case <-shutdownCtx.Done():
		t.Fatal("timed out waiting for trace loop cancellation")
	}

	_, ok := <-output
	assert.False(t, ok, "output channel remains open after the trace loop exits")
}

func FuzzParseStat(f *testing.F) {
	seeds := [][]byte{nil, {}, {0}, {255}}
	for _, stat := range minimalWireStats() {
		seeds = append(seeds, stat.raw[:1], stat.raw[:len(stat.raw)-1], stat.raw)
	}
	for _, seed := range seeds {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, raw []byte) {
		defer func() {
			if recovered := recover(); recovered != nil {
				t.Fatalf("parseStat panicked for %d bytes: %v", len(raw), recovered)
			}
		}()

		got, _, err := parseStat(NewTCPIoTotals(), &ringbuf.Record{RawSample: raw})
		if err != nil {
			assert.Nil(t, got)
		}
	})
}

func testIP(value string) [net.IPv6len]uint8 {
	var result [net.IPv6len]uint8
	copy(result[:], net.ParseIP(value).To16())
	return result
}

func commonAttrs(conn ebpf.Conn) pipe.CommonAttrs {
	return pipe.CommonAttrs{
		SrcAddr: pipe.IPAddr(conn.S_addr),
		DstAddr: pipe.IPAddr(conn.D_addr),
		SrcPort: conn.S_port,
		DstPort: conn.D_port,
	}
}

func withProcess(attrs pipe.CommonAttrs) pipe.CommonAttrs {
	attrs.SrcCgroupID = testCgroupID
	attrs.SrcPID = testPID
	attrs.SrcStartNs = testStartNs
	return attrs
}

func minimalWireStats() []struct {
	name string
	raw  []byte
} {
	return []struct {
		name string
		raw  []byte
	}{
		{"TCP RTT", newWireStat(ebpf.StatTypeTCPRtt, wireSizeTCPRtt, wireRttConnOffset, ebpf.Conn{})},
		{"failed connection", newWireStat(ebpf.StatTypeTCPFailedConnection, wireSizeTCPFailedConnection, wireFailedConnOffset, ebpf.Conn{})},
		{"successful connection", newWireStat(ebpf.StatTypeTCPSuccessfulConnection, wireSizeTCPSuccessfulConnection, wireSuccessfulConnOffset, ebpf.Conn{})},
		{"TCP retransmit", newWireStat(ebpf.StatTypeTCPRetransmit, wireSizeTCPRetransmit, wireRetransmitConnOffset, ebpf.Conn{})},
		{"TCP I/O", newWireStat(ebpf.StatTypeTCPIo, wireSizeTCPIo, wireTCPIoConnOffset, ebpf.Conn{})},
		{"TCP reset", newWireStat(ebpf.StatTypeTCPReset, wireSizeTCPReset, wireResetConnOffset, ebpf.Conn{})},
	}
}

func newWireStat(statType ebpf.StatType, size, connOffset int, conn ebpf.Conn) []byte {
	raw := make([]byte, size)
	raw[wireFlagsOffset] = uint8(statType)
	copy(raw[connOffset+wireConnSrcAddrOffset:], conn.S_addr[:])
	copy(raw[connOffset+wireConnDstAddrOffset:], conn.D_addr[:])
	binary.NativeEndian.PutUint16(raw[connOffset+wireConnSrcPortOffset:], conn.S_port)
	binary.NativeEndian.PutUint16(raw[connOffset+wireConnDstPortOffset:], conn.D_port)
	return raw
}
