// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && privileged_tests

package generictracer

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
	ebpfconvenience "go.opentelemetry.io/obi/pkg/internal/ebpf/convenience"
	"go.opentelemetry.io/obi/pkg/internal/ebpf/kprobe"
)

// The Java agent's ioctl hands a plaintext buffer of a connection to the
// protocol dispatcher, which makes it a way to feed the AMQP 0-9-1 walker
// exact reads and writes. Wire layout: see java_tls.c.
const (
	amqpTestSendOp   = 1
	amqpTestRecvOp   = 2
	amqpTestIoctlCmd = 0x0b10b1

	amqpTestConnOff    = 1
	amqpTestLenOff     = amqpTestConnOff + 36 // connection_info_t
	amqpTestPayloadOff = amqpTestLenOff + 4
	amqpTestBrokerPort = 5672
	amqpTestChannel    = 1

	amqpTestRingbufSize = 1 << 22
	amqpTestDrainIdle   = 300 * time.Millisecond
)

type amqpWalkObjects struct {
	Ioctl  *ebpf.Program `ebpf:"obi_kprobe_sys_ioctl"`
	Jumps  *ebpf.Map     `ebpf:"jump_table"`
	Events *ebpf.Map     `ebpf:"events"`
}

type amqpWalk struct {
	t      *testing.T
	events *ringbuf.Reader
}

// loadAMQPWalk loads the generic tracer with the walk that uses bpf_loop, or
// with the one that replaces it on kernels without bpf_loop.
func loadAMQPWalk(t *testing.T, legacy bool) *amqpWalk {
	t.Helper()
	require.NoError(t, rlimit.RemoveMemlock())
	spec, err := LoadBpf()
	require.NoError(t, err)
	ebpfcommon.FixupSpec(spec, false)
	if legacy {
		walk := spec.Programs["obi_protocol_amqp_continue_legacy"]
		require.NotNil(t, walk)
		walk.Name = "obi_protocol_amqp_continue"
		spec.Programs["obi_protocol_amqp_continue"] = walk
	}
	if !ebpfcommon.SupportsJavaHTTP1ReservationCleanup() {
		ebpfcommon.DisableJavaHTTP1Atomics(spec)
	}
	for _, m := range spec.Maps {
		m.Pinning = ebpf.PinNone
		if m.MaxEntries == 0 && m.Type == ebpf.RingBuf {
			m.MaxEntries = uint32(unix.Getpagesize())
		}
	}
	spec.Maps["events"].MaxEntries = amqpTestRingbufSize
	require.NoError(t, ebpfconvenience.RewriteConstants(spec, map[string]any{
		"filter_pids":        int32(0),
		"g_bpf_loop_enabled": !legacy,
	}))

	var objs amqpWalkObjects
	require.NoError(t, spec.LoadAndAssign(&objs, nil))
	t.Cleanup(func() {
		objs.Ioctl.Close()
		objs.Jumps.Close()
		objs.Events.Close()
	})
	attachment, err := kprobe.Attach("sys_ioctl", objs.Ioctl, false)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, attachment.Close()) })

	events, err := ringbuf.NewReader(objs.Events)
	require.NoError(t, err)
	t.Cleanup(func() { events.Close() })
	return &amqpWalk{t: t, events: events}
}

// buffer hands one read or write of the client side of a connection to the walker
func (a *amqpWalk) buffer(port uint16, op byte, payload []byte) {
	packet := make([]byte, amqpTestPayloadOff+len(payload))
	packet[0] = op
	client, broker := amqpTestAddress(1), amqpTestAddress(2)
	src, dst, srcPort, dstPort := client, broker, port, uint16(amqpTestBrokerPort)
	if op == amqpTestRecvOp {
		src, dst, srcPort, dstPort = broker, client, dstPort, srcPort
	}
	copy(packet[amqpTestConnOff:], src[:])
	copy(packet[amqpTestConnOff+16:], dst[:])
	binary.NativeEndian.PutUint16(packet[amqpTestConnOff+32:], srcPort)
	binary.NativeEndian.PutUint16(packet[amqpTestConnOff+34:], dstPort)
	binary.NativeEndian.PutUint32(packet[amqpTestLenOff:], uint32(len(payload)))
	copy(packet[amqpTestPayloadOff:], payload)
	_, _, _ = unix.Syscall(unix.SYS_IOCTL, 0, amqpTestIoctlCmd, uintptr(unsafe.Pointer(&packet[0])))
	runtime.KeepAlive(packet)
}

func amqpTestAddress(last byte) [16]byte {
	return [16]byte{10: 0xff, 11: 0xff, 12: 127, 15: last}
}

// open starts a connection with the AMQP 0-9-1 greeting
func (a *amqpWalk) open(port uint16) {
	a.buffer(port, amqpTestSendOp, []byte("AMQP\x00\x00\x09\x01"))
}

// reads hands data to the walker as reads of the given sizes, the last one
// taking the rest
func (a *amqpWalk) reads(port uint16, data []byte, sizes ...int) {
	for _, n := range sizes {
		a.buffer(port, amqpTestRecvOp, data[:n])
		data = data[n:]
	}
	if len(data) > 0 {
		a.buffer(port, amqpTestRecvOp, data)
	}
}

type amqpTestMessage struct {
	op         string
	exchange   string
	routingKey string
}

// spans drains the ringbuf and returns the messages of the AMQP spans in it
func (a *amqpWalk) spans() []amqpTestMessage {
	a.t.Helper()
	var out []amqpTestMessage
	for {
		a.events.SetDeadline(time.Now().Add(amqpTestDrainIdle))
		record, err := a.events.Read()
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return out
		}
		require.NoError(a.t, err)
		if record.RawSample[0] != ebpfcommon.EventTypeAMQPMessage {
			continue
		}
		span, ignore, err := ebpfcommon.ReadAMQP091MessageIntoSpan(nil, &record, &ebpfcommon.IdentityPidsFilter{})
		if ignore {
			continue
		}
		require.NoError(a.t, err)
		out = append(out, amqpSpanMessage(&span))
	}
}

func amqpSpanMessage(span *request.Span) amqpTestMessage {
	exchange := strings.TrimSuffix(span.Path, ":"+span.MessagingInfo.RoutingKey)
	if exchange == span.MessagingInfo.RoutingKey {
		exchange = ""
	}
	return amqpTestMessage{op: span.Method, exchange: exchange, routingKey: span.MessagingInfo.RoutingKey}
}

func amqpTestFrame(frameType byte, payload []byte) []byte {
	b := []byte{frameType}
	b = binary.BigEndian.AppendUint16(b, amqpTestChannel)
	b = binary.BigEndian.AppendUint32(b, uint32(len(payload)))
	b = append(b, payload...)
	return append(b, 0xce)
}

func amqpTestShortStr(s string) []byte {
	return append([]byte{byte(len(s))}, s...)
}

// amqpTestContent is the content header and body frames of a message
func amqpTestContent(body []byte) []byte {
	header := binary.BigEndian.AppendUint16(nil, 60)
	header = binary.BigEndian.AppendUint16(header, 0)
	header = binary.BigEndian.AppendUint64(header, uint64(len(body)))
	header = binary.BigEndian.AppendUint16(header, 0)
	out := amqpTestFrame(2, header)
	if len(body) > 0 {
		out = append(out, amqpTestFrame(3, body)...)
	}
	return out
}

func amqpTestDeliver(consumerTag string, tag uint64, exchange, routingKey string, body []byte) []byte {
	m := binary.BigEndian.AppendUint16(nil, 60)
	m = binary.BigEndian.AppendUint16(m, 60)
	m = append(m, amqpTestShortStr(consumerTag)...)
	m = binary.BigEndian.AppendUint64(m, tag)
	m = append(m, 0)
	m = append(m, amqpTestShortStr(exchange)...)
	m = append(m, amqpTestShortStr(routingKey)...)
	return append(amqpTestFrame(1, m), amqpTestContent(body)...)
}

func amqpTestGetOk(tag uint64, exchange, routingKey string, body []byte) []byte {
	m := binary.BigEndian.AppendUint16(nil, 60)
	m = binary.BigEndian.AppendUint16(m, 71)
	m = binary.BigEndian.AppendUint64(m, tag)
	m = append(m, 0)
	m = append(m, amqpTestShortStr(exchange)...)
	m = append(m, amqpTestShortStr(routingKey)...)
	m = binary.BigEndian.AppendUint32(m, 0)
	return append(amqpTestFrame(1, m), amqpTestContent(body)...)
}

func amqpTestPublish(exchange, routingKey string, body []byte) []byte {
	m := binary.BigEndian.AppendUint16(nil, 60)
	m = binary.BigEndian.AppendUint16(m, 40)
	m = binary.BigEndian.AppendUint16(m, 0)
	m = append(m, amqpTestShortStr(exchange)...)
	m = append(m, amqpTestShortStr(routingKey)...)
	m = append(m, 0)
	return append(amqpTestFrame(1, m), amqpTestContent(body)...)
}

// amqpTestDeliveries builds count deliveries and the messages they carry
func amqpTestDeliveries(prefix string, count int, body []byte) ([]byte, []amqpTestMessage) {
	var stream []byte
	var msgs []amqpTestMessage
	for i := range count {
		rk := fmt.Sprintf("%s-%04d", prefix, i)
		stream = append(stream, amqpTestDeliver("ctag", uint64(i+1), "ex", rk, body)...)
		msgs = append(msgs, amqpTestMessage{op: request.MessagingProcess, exchange: "ex", routingKey: rk})
	}
	return stream, msgs
}

func forEachAMQPWalk(t *testing.T, test func(t *testing.T, walk *amqpWalk, legacy bool)) {
	for _, legacy := range []bool{false, true} {
		t.Run(fmt.Sprintf("legacy=%v", legacy), func(t *testing.T) {
			if !legacy && !ebpfcommon.SupportsEBPFLoops(slog.Default(), false) {
				t.Skip("the walk with bpf_loop needs kernel 5.17")
			}
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			test(t, loadAMQPWalk(t, legacy), legacy)
		})
	}
}

func TestAMQPWalkManyMessagesInOneRead(t *testing.T) {
	forEachAMQPWalk(t, func(t *testing.T, walk *amqpWalk, legacy bool) {
		const port = 40100
		first, firstMsgs := amqpTestDeliveries("batch", 400, []byte("x"))
		second, secondMsgs := amqpTestDeliveries("after", 5, []byte("y"))
		walk.open(port)
		walk.reads(port, first)
		walk.reads(port, second)

		got := walk.spans()
		if !legacy {
			assert.Equal(t, append(firstMsgs, secondMsgs...), got)
			return
		}
		// the walk without bpf_loop stops early, then finds the next read's frames
		require.Greater(t, len(got), len(secondMsgs))
		require.Less(t, len(got), len(firstMsgs))
		walked := len(got) - len(secondMsgs)
		t.Logf("deliveries walked in one read: %d", walked)
		assert.Equal(t, firstMsgs[:walked], got[:walked])
		assert.Equal(t, secondMsgs, got[walked:])
	})
}

func TestAMQPWalkRecordLimit(t *testing.T) {
	forEachAMQPWalk(t, func(t *testing.T, walk *amqpWalk, legacy bool) {
		if legacy {
			t.Skip("the walk without bpf_loop stops at its frame limit first")
		}
		const port = 40150
		// deliveries without a body: the most that fit in one buffer of the ioctl
		first, firstMsgs := amqpTestDeliveries("cap", 1050, nil)
		second, secondMsgs := amqpTestDeliveries("next", 5, nil)
		walk.open(port)
		walk.reads(port, first)
		walk.reads(port, second)

		got := walk.spans()
		require.Greater(t, len(got), len(secondMsgs))
		walked := len(got) - len(secondMsgs)
		t.Logf("deliveries walked in one read: %d", walked)
		require.Less(t, walked, len(firstMsgs))
		assert.Equal(t, firstMsgs[:walked], got[:walked])
		assert.Equal(t, secondMsgs, got[walked:])
	})
}

func TestAMQPWalkLongestMethod(t *testing.T) {
	forEachAMQPWalk(t, func(t *testing.T, walk *amqpWalk, _ bool) {
		exchange, routingKey := strings.Repeat("e", 255), strings.Repeat("r", 255)
		stream := amqpTestDeliver(strings.Repeat("c", 255), 1, exchange, routingKey, []byte("z"))
		want := []amqpTestMessage{{op: request.MessagingProcess, exchange: exchange, routingKey: routingKey}}

		walk.open(40200)
		walk.reads(40200, stream)
		assert.Equal(t, want, walk.spans())

		// the method frame is cut across two reads at these offsets
		for i, cut := range []int{1, 7, 9, 300, 600, 787} {
			port := uint16(40210 + i)
			walk.open(port)
			walk.reads(port, stream, cut)
			assert.Equal(t, want, walk.spans(), "cut at %d", cut)
		}
	})
}

func TestAMQPWalkPublishCutAcrossWrites(t *testing.T) {
	forEachAMQPWalk(t, func(t *testing.T, walk *amqpWalk, _ bool) {
		first := amqpTestPublish("pub", "first", []byte("12345678"))
		second := amqpTestPublish("pub", "second", []byte("12345678"))
		want := []amqpTestMessage{
			{op: request.MessagingPublish, exchange: "pub", routingKey: "first"},
			{op: request.MessagingPublish, exchange: "pub", routingKey: "second"},
		}
		for cut := 1; cut < len(first); cut++ {
			port := uint16(40300 + cut)
			walk.open(port)
			walk.buffer(port, amqpTestSendOp, first[:cut])
			walk.buffer(port, amqpTestSendOp, append(first[cut:len(first):len(first)], second...))
			assert.Equal(t, want, walk.spans(), "cut at %d", cut)
		}
	})
}

func TestAMQPWalkMethodsCutAtBothEndsOfARead(t *testing.T) {
	forEachAMQPWalk(t, func(t *testing.T, walk *amqpWalk, _ bool) {
		const port = 40450
		first := amqpTestDeliver("ctag1.0123456789abcdef", 1, "f.cut", "first", []byte("a"))
		second := amqpTestGetOk(2, "f.cut", "second", []byte("b"))
		third := amqpTestDeliver("ctag1.0123456789abcdef", 3, "f.cut", "third", []byte("c"))
		stream := append(append(append([]byte{}, first...), second...), third...)
		// the middle read completes the first method and ends inside the second
		walk.open(port)
		walk.reads(port, stream, 20, len(first)-20+21)
		assert.Equal(t, []amqpTestMessage{
			{op: request.MessagingProcess, exchange: "f.cut", routingKey: "first"},
			{op: request.MessagingReceive, exchange: "f.cut", routingKey: "second"},
			{op: request.MessagingProcess, exchange: "f.cut", routingKey: "third"},
		}, walk.spans())
	})
}

func TestAMQPWalkOneByteReads(t *testing.T) {
	forEachAMQPWalk(t, func(t *testing.T, walk *amqpWalk, _ bool) {
		const port = 40400
		stream, msgs := amqpTestDeliveries("single", 3, []byte("body"))
		walk.open(port)
		for i := range stream {
			walk.buffer(port, amqpTestRecvOp, stream[i:i+1])
		}
		assert.Equal(t, msgs, walk.spans())
	})
}

func TestAMQPWalkRecoversAfterGarbage(t *testing.T) {
	garbage := map[string][]byte{
		"random": func() []byte {
			b := make([]byte, 8192)
			rng := rand.New(rand.NewPCG(1, 2))
			for i := range b {
				b[i] = byte(rng.Uint32())
			}
			return b
		}(),
		"http": []byte("HTTP/1.1 200 OK\r\nContent-Length: 1500\r\n\r\n<html>" + strings.Repeat("a", 1500) + "</html>"),
	}
	forEachAMQPWalk(t, func(t *testing.T, walk *amqpWalk, _ bool) {
		port := uint16(40500)
		for name, junk := range garbage {
			port++
			deliveries, msgs := amqpTestDeliveries("garb-"+name, 20, []byte("y"))
			stream := append(append([]byte{}, junk...), deliveries...)
			rng := rand.New(rand.NewPCG(3, 4))
			var sizes []int
			for left := len(stream); left > 0; {
				n := min(left, 1+rng.IntN(64))
				sizes = append(sizes, n)
				left -= n
			}
			walk.open(port)
			walk.reads(port, stream, sizes...)

			got := walk.spans()
			t.Logf("%s: %d of %d deliveries after the garbage", name, len(got), len(msgs))
			// a reader cannot know where frames resume, but it must not invent any
			require.GreaterOrEqual(t, len(got), len(msgs)/2, name)
			assert.Equal(t, msgs[len(msgs)-len(got):], got, name)
		}
	})
}

func TestAMQPWalkRecoversWithHeaderReads(t *testing.T) {
	forEachAMQPWalk(t, func(t *testing.T, walk *amqpWalk, _ bool) {
		const port = 40600
		stream, msgs := amqpTestDeliveries("hdr", 5, []byte("y"))
		walk.open(port)
		walk.reads(port, []byte("garbage!garbage!"))
		// like py-amqp: each frame's header, payload and end marker in reads of their own
		for len(stream) > 0 {
			size := int(binary.BigEndian.Uint32(stream[3:7]))
			frame := stream[:7+size+1]
			walk.reads(port, frame, 7, size)
			stream = stream[len(frame):]
		}
		assert.Equal(t, msgs, walk.spans())
	})
}
