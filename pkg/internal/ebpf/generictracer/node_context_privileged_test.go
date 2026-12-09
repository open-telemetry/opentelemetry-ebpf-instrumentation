// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && privileged_tests

package generictracer

import (
	"encoding/hex"
	"fmt"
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
		}{
			{name: "consumer", root: true},
			{name: "manual_child", root: true, child: true},
			{name: "overwritten_live_context", root: true, clobbered: true},
			{name: "ordinary_manual_span"},
			{name: "after_dispatch", root: true, cleared: true},
			{name: "different_wire_trace", root: true, foreign: true},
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
				key := BpfTraceKeyT{P_key: BpfPidKeyT{Pid: pid, Tid: uint32(unix.Gettid()), Ns: ns}}
				pidTgid := uint64(pid)<<32 | uint64(key.P_key.Tid)
				server := BpfTpInfoT{TraceId: [16]byte{1}, SpanId: [8]byte{2}, Ts: uint64(now.Nano()), Flags: 1}
				require.NoError(t, objects.Servers.Put(key, BpfTpInfoPidT{Tp: server, Valid: 1, Pid: pid, ReqType: ebpfcommon.EventTypeHTTPRequest}))
				consumer := BpfObiCtxInfoT{TraceId: [16]byte{3}, SpanId: [8]byte{4}}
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
				wantTrace, wantParent := server.TraceId, server.SpanId
				if test.root && !test.cleared && !(wire && test.foreign) {
					wantTrace, wantParent = consumer.TraceId, consumer.SpanId
				}
				headers := "GET / HTTP/1.1\r\nHost: localhost\r\n"
				if wire {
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
						found = true
					}
				}
				require.NoError(t, iter.Err())
				require.True(t, found, "HTTP client span must be recorded")

			})
		}
	}
}
