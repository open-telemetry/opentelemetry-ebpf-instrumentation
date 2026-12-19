// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && privileged_tests

package generictracer

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"os"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
)

func TestNodeConsumerParentResolution(t *testing.T) {
	for _, wire := range []bool{false, true} {
		for _, test := range []struct {
			name             string
			root, child      bool
			cleared, foreign bool
			clobbered        bool
			threshold        uint64
			traceLow         uint64
			flags            uint8
			parentBased      uint8
		}{
			{name: "consumer", root: true, threshold: math.MaxUint64, flags: 1},
			{name: "always_off", root: true},
			{name: "parent_based_always_off", root: true, parentBased: 1},
			{name: "ratio_sampled", root: true, threshold: 1<<62 + 1, traceLow: 1 << 63, flags: 1},
			{name: "ratio_unsampled", root: true, threshold: 1 << 62, traceLow: 1 << 63},
			{name: "manual_child", root: true, child: true, threshold: math.MaxUint64, flags: 1},
			{name: "overwritten_live_context", root: true, clobbered: true, threshold: math.MaxUint64, flags: 1},
			{name: "ordinary_manual_span", threshold: math.MaxUint64},
			{name: "after_dispatch", root: true, cleared: true, threshold: math.MaxUint64},
			{name: "different_wire_trace", root: true, foreign: true, threshold: math.MaxUint64, flags: 1},
		} {
			t.Run(fmt.Sprintf("wire=%t/%s", wire, test.name), func(t *testing.T) {
				runtime.LockOSThread()
				defer runtime.UnlockOSThread()
				objects := loadJavaHTTP1Reservations(t, true)
				var now unix.Timespec
				require.NoError(t, unix.ClockGettime(unix.CLOCK_MONOTONIC, &now))
				pid := uint32(os.Getpid())
				nsLink, err := os.Readlink("/proc/self/ns/pid")
				require.NoError(t, err)
				var ns uint32
				_, err = fmt.Sscanf(nsLink, "pid:[%d]", &ns)
				require.NoError(t, err)
				require.NoError(t, objects.Samplers.Put(BpfPidInfoT{UserPid: pid, Ns: ns}, BpfSamplerT{Threshold: test.threshold, ParentBased: test.parentBased}))
				key := BpfTraceKeyT{P_key: BpfPidKeyT{Pid: pid, Tid: uint32(unix.Gettid()), Ns: ns}}
				pidTgid := uint64(pid)<<32 | uint64(key.P_key.Tid)
				server := BpfTpInfoT{TraceId: [16]byte{1}, SpanId: [8]byte{2}, Ts: uint64(now.Nano()), Flags: 1}
				require.NoError(t, objects.Servers.Put(key, BpfTpInfoPidT{Tp: server, Valid: 1, Pid: pid, ReqType: ebpfcommon.EventTypeHTTPRequest}))
				consumer := BpfObiCtxInfoT{TraceId: [16]byte{3}, SpanId: [8]byte{4}}
				binary.BigEndian.PutUint64(consumer.TraceId[8:], test.traceLow)
				if test.child {
					consumer.SpanId[0] = 5
				}
				require.NoError(t, objects.NodeContext.Put(pidTgid, BpfNodeManualCtxT{
					Base: BpfObiCtxInfoT{TraceId: server.TraceId, SpanId: server.SpanId}, Active: consumer, RootTrace: test.root,
				}))
				live := consumer
				if test.clobbered {
					live = BpfObiCtxInfoT{TraceId: [16]byte{9}, SpanId: [8]byte{9}}
				}
				require.NoError(t, objects.ThreadContexts.Put(pidTgid, live))
				if test.cleared {
					require.NoError(t, objects.NodeContext.Delete(pidTgid))
					require.NoError(t, objects.ThreadContexts.Delete(pidTgid))
				}
				wantTrace, wantParent, wantFlags := server.TraceId, server.SpanId, uint8(1)
				if test.root && !test.cleared && !(wire && test.foreign) {
					wantTrace, wantParent, wantFlags = consumer.TraceId, consumer.SpanId, test.flags
				}
				headers := "GET / HTTP/1.1\r\nHost: localhost\r\n"
				if wire {
					wantFlags = 1
					headers += "traceparent: 00-" + hex.EncodeToString(wantTrace[:]) + "-6666666666666666-01\r\n"
				}
				javaHTTP1Data(javaHTTP1Packet(40000), javaHTTP1SendOp, []byte(headers+"\r\n"))
				var requestKey BpfPidConnectionInfoT
				var span BpfHttpInfoT
				found := false
				iter := objects.HTTP.Iterate()
				for iter.Next(&requestKey, &span) {
					if span.Type == ebpfcommon.EventTypeHTTPClient {
						require.Equal(t, wantTrace, span.Tp.TraceId)
						require.Equal(t, wantParent, span.Tp.ParentId)
						require.Equal(t, wantFlags, span.Tp.Flags)
						found = true
					}
				}
				require.NoError(t, iter.Err())
				require.True(t, found, "HTTP client span must be recorded")

			})
		}
	}
}
