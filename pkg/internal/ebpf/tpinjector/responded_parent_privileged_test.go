// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && privileged_tests

package tpinjector

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
)

func seedThreadServerTrace(t *testing.T, objs *BpfObjects, traceID, spanID, parentID []byte, valid, responseSent uint8) {
	t.Helper()

	var now unix.Timespec
	require.NoError(t, unix.ClockGettime(unix.CLOCK_MONOTONIC, &now))

	server := BpfTpInfoPidT{
		Pid:          uint32(os.Getpid()),
		Valid:        valid,
		ReqType:      ebpfcommon.EventTypeHTTPRequest,
		ResponseSent: responseSent,
	}
	server.Tp.Ts = uint64(now.Nano())
	server.Tp.Flags = 1
	copy(server.Tp.TraceId[:], traceID)
	copy(server.Tp.SpanId[:], spanID)
	copy(server.Tp.ParentId[:], parentID)

	key := BpfTraceKeyT{
		P_key: BpfPidKeyT{
			Tid: uint32(unix.Gettid()),
			Pid: uint32(os.Getpid()),
			Ns:  selfPidNamespace(t),
		},
	}
	require.NoError(t, objs.ServerTraces.Put(key, server))
}

func seedRustCopiedTaskTrace(t *testing.T, objs *BpfObjects, traceID, spanID, parentID []byte) {
	t.Helper()

	var now unix.Timespec
	require.NoError(t, unix.ClockGettime(unix.CLOCK_MONOTONIC, &now))

	pid := uint32(os.Getpid())
	tid := uint32(unix.Gettid())
	pidTgid := (uint64(pid) << 32) | uint64(tid)
	const taskAddr = uint64(0x1234)

	require.NoError(t, objs.RustCapabilities.Put(pid, BpfRustCapabilitiesT{
		TaskContext:  1,
		TokioRuntime: 1,
	}))

	thread := BpfRustThreadStateT{Depth: 1, PolledTask: 1}
	thread.Tasks[0] = taskAddr
	require.NoError(t, objs.RustThreads.Put(pidTgid, thread))

	copied := BpfTpInfoPidT{
		Pid:          pid,
		Valid:        1,
		ReqType:      ebpfcommon.EventTypeHTTPRequest,
		ResponseSent: 1,
	}
	copied.Tp.Ts = uint64(now.Nano())
	copied.Tp.Flags = 1
	copy(copied.Tp.TraceId[:], traceID)
	copy(copied.Tp.SpanId[:], spanID)
	copy(copied.Tp.ParentId[:], parentID)

	require.NoError(t, objs.RustTaskContext.Put(BpfRustTaskKeyT{Addr: taskAddr, Pid: pid}, copied))
}

func h2HeadersWithoutTraceparent(streamID uint32) []byte {
	// :method GET, :scheme http, :path /
	block := []byte{0x82, 0x86, 0x84}
	frame := make([]byte, h2ProbeFrameHeaderLen, h2ProbeFrameHeaderLen+len(block))
	frame[2] = byte(len(block))
	frame[3] = 1 // HEADERS
	frame[4] = 4 // END_HEADERS
	binary.BigEndian.PutUint32(frame[5:9], streamID)
	return append(frame, block...)
}

// A thread-keyed server trace whose response was already sent (e.g. a Varnish
// /hit/ kept open on a keep-alive connection) must never be synthesized onto the
// wire by tpinjector for a later unparented backend fetch, while live thread
// traces, Rust copied task contexts, and explicit matching wire headers continue
// to propagate with accurate parent_status.
func TestTPInjectorDoesNotPropagateRespondedServerTrace(t *testing.T) {
	traceID := bytes.Repeat([]byte{0x11}, 16)
	serverSpanID := bytes.Repeat([]byte{0x22}, 8)
	inboundParentID := bytes.Repeat([]byte{0x33}, 8)
	traceHex := hex.EncodeToString(traceID)
	traceparent := "00-" + traceHex + "-" + hex.EncodeToString(inboundParentID) + "-01"

	otherTraceID := bytes.Repeat([]byte{0x77}, 16)
	otherTraceHex := hex.EncodeToString(otherTraceID)
	otherTraceparent := "00-" + otherTraceHex + "-" + hex.EncodeToString(inboundParentID) + "-01"

	h1NoHeader := []byte("GET /pass HTTP/1.1\r\nHost: localhost\r\n\r\n")
	h1WithHeader := []byte("GET /forward HTTP/1.1\r\nHost: localhost\r\nTraceparent: " + traceparent + "\r\n\r\n")
	h2Setup := bytes.Join([][]byte{h2Preface, h2EmptySettings}, nil)
	h2NoHeader := h2HeadersWithoutTraceparent(1)
	h2WithHeader := h2HeadersWithTraceparent(1, traceparent)
	h2WithOtherHeader := h2HeadersWithTraceparent(1, otherTraceparent)

	for _, tc := range []struct {
		name             string
		setup            []byte
		request          []byte
		streamID         uint32
		valid            uint8
		responseSent     uint8
		rustTask         bool
		wantAdopted      bool
		wantWireTraceID  []byte
		wantParentStatus uint8
	}{
		{
			name:             "http1_responded_thread_trace_rejected",
			request:          h1NoHeader,
			valid:            1,
			responseSent:     1,
			wantAdopted:      false,
			wantParentStatus: 0,
		},
		{
			name:             "http2_responded_thread_trace_rejected",
			setup:            h2Setup,
			request:          h2NoHeader,
			streamID:         1,
			valid:            1,
			responseSent:     1,
			wantAdopted:      false,
			wantParentStatus: 0,
		},
		{
			name:             "http1_conflicted_thread_trace_rejected",
			request:          h1NoHeader,
			valid:            0,
			responseSent:     0,
			wantAdopted:      false,
			wantParentStatus: 0,
		},
		{
			name:             "http1_live_thread_trace_propagated",
			request:          h1NoHeader,
			valid:            1,
			responseSent:     0,
			wantAdopted:      true,
			wantParentStatus: 1,
		},
		{
			name:             "http1_responded_with_matching_wire_header_adopted",
			request:          h1WithHeader,
			valid:            1,
			responseSent:     1,
			wantAdopted:      true,
			wantParentStatus: 2,
		},
		{
			name:             "http1_rust_copied_task_context_propagated",
			request:          h1NoHeader,
			rustTask:         true,
			wantAdopted:      true,
			wantParentStatus: 2,
		},
		{
			name:             "http2_live_thread_trace_propagated",
			setup:            h2Setup,
			request:          h2NoHeader,
			streamID:         1,
			valid:            1,
			responseSent:     0,
			wantAdopted:      true,
			wantParentStatus: 1,
		},
		{
			name:             "http2_responded_with_matching_wire_header_adopted",
			setup:            h2Setup,
			request:          h2WithHeader,
			streamID:         1,
			valid:            1,
			responseSent:     1,
			wantAdopted:      true,
			wantParentStatus: 2,
		},
		{
			name:             "http2_responded_with_unrelated_wire_header_keeps_wire_without_parent",
			setup:            h2Setup,
			request:          h2WithOtherHeader,
			streamID:         1,
			valid:            1,
			responseSent:     1,
			wantAdopted:      false,
			wantWireTraceID:  otherTraceID,
			wantParentStatus: 0,
		},
		{
			name:             "http2_rust_copied_task_context_propagated",
			setup:            h2Setup,
			request:          h2NoHeader,
			streamID:         1,
			rustTask:         true,
			wantAdopted:      true,
			wantParentStatus: 2,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()

			constants := ebpfcommon.PIDFilterConstants()
			constants["max_transaction_time"] = uint64(time.Minute)
			objs := loadSocketGuardHarnessWith(t, constants)
			if tc.rustTask {
				seedRustCopiedTaskTrace(t, objs, traceID, serverSpanID, inboundParentID)
			} else {
				seedThreadServerTrace(t, objs, traceID, serverSpanID, inboundParentID, tc.valid, tc.responseSent)
			}

			conn := newGuardConn(t, objs)
			if len(tc.setup) != 0 {
				conn.send(tc.setup)
			}
			conn.send(tc.request)
			got := conn.received()

			var stored BpfTpInfoPidT
			require.NoError(t, objs.OutgoingTraceMap.Lookup(conn.egressKey(tc.streamID), &stored))
			require.Equal(t, tc.wantParentStatus, stored.ParentStatus)

			if tc.wantAdopted {
				require.Equal(t, traceID, stored.Tp.TraceId[:])
				require.Equal(t, serverSpanID, stored.Tp.ParentId[:])
				require.Contains(t, string(got), traceHex)
				return
			}

			require.NotEqual(t, traceID, stored.Tp.TraceId[:],
				"must not leak responded/conflicted server trace")
			require.Zero(t, stored.Tp.ParentId, "unparented client call must have no parent span ID")
			require.NotContains(t, string(got), traceHex,
				"must not inject responded/conflicted server trace_id onto the wire")
			if tc.wantWireTraceID != nil {
				require.Equal(t, tc.wantWireTraceID, stored.Tp.TraceId[:])
				require.Contains(t, string(got), hex.EncodeToString(tc.wantWireTraceID))
			}
		})
	}
}
