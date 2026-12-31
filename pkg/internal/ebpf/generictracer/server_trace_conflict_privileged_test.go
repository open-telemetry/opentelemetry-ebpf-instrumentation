// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && privileged_tests

package generictracer

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
	"golang.org/x/sys/unix"

	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
	ebpfconvenience "go.opentelemetry.io/obi/pkg/internal/ebpf/convenience"
	"go.opentelemetry.io/obi/pkg/internal/ebpf/kprobe"
)

func selfTraceKey(t *testing.T) BpfTraceKeyT {
	t.Helper()
	nsLink, err := os.Readlink("/proc/self/ns/pid")
	require.NoError(t, err)
	var ns uint32
	_, err = fmt.Sscanf(nsLink, "pid:[%d]", &ns)
	require.NoError(t, err)
	return BpfTraceKeyT{
		P_key: BpfPidKeyT{
			Tid: uint32(unix.Gettid()),
			Pid: uint32(os.Getpid()),
			Ns:  ns,
		},
	}
}

func sortedJavaConnKey(port uint16) BpfPidConnectionInfoT {
	conn := BpfPidConnectionInfoT{Pid: uint32(os.Getpid())}
	conn.Conn.S_addr[15] = 1
	conn.Conn.D_addr[15] = 2
	conn.Conn.S_port = port
	conn.Conn.D_port = 443
	return conn
}

func httpRequestWithTraceparent(path string, traceID, spanID []byte) []byte {
	return fmt.Appendf(nil,
		"GET %s HTTP/1.1\r\nHost: localhost\r\nTraceparent: 00-%s-%s-01\r\n\r\n",
		path, hex.EncodeToString(traceID), hex.EncodeToString(spanID))
}

func lookupHTTPInfo(t *testing.T, m *ebpf.Map, port uint16) BpfHttpInfoT {
	t.Helper()
	var info BpfHttpInfoT
	require.NoError(t, m.Lookup(sortedJavaConnKey(port), &info))
	return info
}

// Three or more overlapping HTTP server requests on one worker thread (as in
// multiplexed proxies like Envoy, HAProxy, and Varnish) must keep the thread
// server trace invalid until every overlapping request finishes.
func TestConcurrentServerRequestsKeepConflictSticky(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	objects := loadJavaHTTP1Reservations(t, true)
	key := selfTraceKey(t)

	trace1 := bytes.Repeat([]byte{0x11}, 16)
	trace2 := bytes.Repeat([]byte{0x22}, 16)
	trace3 := bytes.Repeat([]byte{0x33}, 16)
	trace4 := bytes.Repeat([]byte{0x44}, 16)
	trace5 := bytes.Repeat([]byte{0x55}, 16)
	span1 := bytes.Repeat([]byte{0xa1}, 8)
	span2 := bytes.Repeat([]byte{0xa2}, 8)
	span3 := bytes.Repeat([]byte{0xa3}, 8)
	span4 := bytes.Repeat([]byte{0xa4}, 8)
	span5 := bytes.Repeat([]byte{0xa5}, 8)

	conn1 := javaHTTP1Packet(41001)
	conn2 := javaHTTP1Packet(41002)
	conn3 := javaHTTP1Packet(41003)
	conn4 := javaHTTP1Packet(41004)
	conn5 := javaHTTP1Packet(41005)

	// Request 1 arrives and installs a valid thread server trace.
	javaHTTP1Data(conn1, javaHTTP1ReceiveOp, httpRequestWithTraceparent("/r1", trace1, span1))
	var st BpfTpInfoPidT
	require.NoError(t, objects.Servers.Lookup(key, &st))
	require.Equal(t, uint8(1), st.Valid)
	require.Equal(t, trace1, st.Tp.TraceId[:])

	// Request 2 overlaps Request 1 on the same thread: conflict invalidates the slot.
	javaHTTP1Data(conn2, javaHTTP1ReceiveOp, httpRequestWithTraceparent("/r2", trace2, span2))
	require.NoError(t, objects.Servers.Lookup(key, &st))
	require.Equal(t, uint8(0), st.Valid, "second concurrent request must invalidate server_traces")

	// Request 3 overlaps Requests 1 & 2: the conflict must remain sticky (no overwrite).
	javaHTTP1Data(conn3, javaHTTP1ReceiveOp, httpRequestWithTraceparent("/r3", trace3, span3))
	require.NoError(t, objects.Servers.Lookup(key, &st))
	require.Equal(t, uint8(0), st.Valid, "third concurrent request must not overwrite an active conflict")

	// Outbound client call during the 3-way overlap must not adopt any request as parent.
	client1 := javaHTTP1Packet(42001)
	javaHTTP1Data(client1, javaHTTP1SendOp, []byte("GET /up1 HTTP/1.1\r\nHost: backend\r\n\r\n"))
	c1 := lookupHTTPInfo(t, objects.HTTP, 42001)
	require.Zero(t, c1.Tp.ParentId, "client call during 3-way overlap must have no parent")
	require.NotEqual(t, trace1, c1.Tp.TraceId[:])
	require.NotEqual(t, trace2, c1.Tp.TraceId[:])
	require.NotEqual(t, trace3, c1.Tp.TraceId[:])

	// Request 1 responds while Requests 2 & 3 are still in flight; Request 4 arrives.
	okResp := []byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
	javaHTTP1Data(conn1, javaHTTP1SendOp, okResp)
	javaHTTP1Data(conn4, javaHTTP1ReceiveOp, httpRequestWithTraceparent("/r4", trace4, span4))
	require.NoError(t, objects.Servers.Lookup(key, &st))
	require.Equal(t, uint8(0), st.Valid, "conflict must stay sticky while earlier overlapping requests remain in flight")

	client2 := javaHTTP1Packet(42002)
	javaHTTP1Data(client2, javaHTTP1SendOp, []byte("GET /up2 HTTP/1.1\r\nHost: backend\r\n\r\n"))
	c2 := lookupHTTPInfo(t, objects.HTTP, 42002)
	require.Zero(t, c2.Tp.ParentId, "client call after partial drain must still have no parent")
	require.NotEqual(t, trace4, c2.Tp.TraceId[:])

	// Drain all remaining overlapping requests (2, 3, 4).
	javaHTTP1Data(conn2, javaHTTP1SendOp, okResp)
	javaHTTP1Data(conn3, javaHTTP1SendOp, okResp)
	javaHTTP1Data(conn4, javaHTTP1SendOp, okResp)
	require.NoError(t, objects.Servers.Lookup(key, &st))
	require.Equal(t, uint8(0), st.Valid,
		"server_traces conflict slot must stay invalid once every overlapping request finishes")
	require.Equal(t, uint32(0), st.InFlight,
		"server_traces conflict slot must drain to in_flight=0 once every overlapping request finishes")

	// Sequential Request 5 must recover normal parent correlation.
	javaHTTP1Data(conn5, javaHTTP1ReceiveOp, httpRequestWithTraceparent("/r5", trace5, span5))
	r5 := lookupHTTPInfo(t, objects.HTTP, 41005)
	client3 := javaHTTP1Packet(42003)
	javaHTTP1Data(client3, javaHTTP1SendOp, []byte("GET /up3 HTTP/1.1\r\nHost: backend\r\n\r\n"))
	c3 := lookupHTTPInfo(t, objects.HTTP, 42003)
	require.Equal(t, trace5, c3.Tp.TraceId[:], "sequential request after drain must recover parent trace")
	require.Equal(t, r5.Tp.SpanId, c3.Tp.ParentId, "sequential request after drain must recover parent span")
}

// When decrypted HTTP arrives on a TLS keep-alive connection that left a
// TCP_RECV entry in ongoing_tcp_req (from the TLS handshake), cleanup must only
// evict server_traces when that slot still belongs to the TCP entry itself.
func TestTCPTraceCleanupChecksOwner(t *testing.T) {
	t.Run("foreign_tcp_cleanup_preserves_active_http_trace", func(t *testing.T) {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		objects := loadJavaHTTP1Reservations(t, true)
		key := selfTraceKey(t)

		trace1 := bytes.Repeat([]byte{0x11}, 16)
		trace2 := bytes.Repeat([]byte{0x22}, 16)
		span1 := bytes.Repeat([]byte{0xb1}, 8)
		span2 := bytes.Repeat([]byte{0xb2}, 8)

		// Request 1 starts on conn1 and installs its active HTTP trace in server_traces.
		conn1 := javaHTTP1Packet(41101)
		javaHTTP1Data(conn1, javaHTTP1ReceiveOp, httpRequestWithTraceparent("/r1", trace1, span1))

		// Seed a prior TLS handshake (TCP_RECV) in ongoing_tcp_req on conn2.
		conn2Key := sortedJavaConnKey(41102)
		var tcpReq BpfTcpReqT
		tcpReq.Direction = 0 // TCP_RECV
		tcpReq.TaskTid = key.P_key.Tid
		tcpReq.Pid = BpfPidInfoT{HostPid: key.P_key.Pid, UserPid: key.P_key.Pid, Ns: key.P_key.Ns}
		copy(tcpReq.Tp.TraceId[:], bytes.Repeat([]byte{0xaa}, 16))
		copy(tcpReq.Tp.SpanId[:], bytes.Repeat([]byte{0xbb}, 8))
		require.NoError(t, objects.OngoingTCP.Update(conn2Key, tcpReq, ebpf.UpdateAny))

		// Decrypted HTTP Request 2 arrives on conn2 while Request 1 is still active.
		// TCP cleanup for conn2 must NOT wipe Request 1 from server_traces; Request 2
		// must collide with Request 1 and invalidate server_traces.
		conn2 := javaHTTP1Packet(41102)
		javaHTTP1Data(conn2, javaHTTP1ReceiveOp, httpRequestWithTraceparent("/r2", trace2, span2))

		var st BpfTpInfoPidT
		require.NoError(t, objects.Servers.Lookup(key, &st))
		require.Equal(t, uint8(0), st.Valid,
			"stale TLS TCP cleanup on conn2 must not wipe active HTTP trace from conn1")

		client := javaHTTP1Packet(42101)
		javaHTTP1Data(client, javaHTTP1SendOp, []byte("GET /up HTTP/1.1\r\nHost: backend\r\n\r\n"))
		c := lookupHTTPInfo(t, objects.HTTP, 42101)
		require.Zero(t, c.Tp.ParentId)
		require.NotEqual(t, trace1, c.Tp.TraceId[:])
		require.NotEqual(t, trace2, c.Tp.TraceId[:])
	})

	t.Run("matching_tcp_cleanup_evicts_own_server_trace", func(t *testing.T) {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		objects := loadJavaHTTP1Reservations(t, true)
		key := selfTraceKey(t)

		tcpTrace := bytes.Repeat([]byte{0xcc}, 16)
		tcpSpan := bytes.Repeat([]byte{0xdd}, 8)

		conn1Key := sortedJavaConnKey(41201)
		var tcpReq BpfTcpReqT
		tcpReq.Direction = 0 // TCP_RECV
		tcpReq.TaskTid = key.P_key.Tid
		tcpReq.Pid = BpfPidInfoT{HostPid: key.P_key.Pid, UserPid: key.P_key.Pid, Ns: key.P_key.Ns}
		copy(tcpReq.Tp.TraceId[:], tcpTrace)
		copy(tcpReq.Tp.SpanId[:], tcpSpan)
		require.NoError(t, objects.OngoingTCP.Update(conn1Key, tcpReq, ebpf.UpdateAny))

		var tcpServer BpfTpInfoPidT
		tcpServer.Pid = key.P_key.Pid
		tcpServer.Valid = 1
		tcpServer.ReqType = ebpfcommon.EventTypeTCP
		tcpServer.Tp = tcpReq.Tp
		require.NoError(t, objects.Servers.Update(key, tcpServer, ebpf.UpdateAny))

		// HTTP request on the same connection cleans up its own matching TCP trace
		// and installs itself cleanly.
		trace1 := bytes.Repeat([]byte{0x12}, 16)
		span1 := bytes.Repeat([]byte{0x34}, 8)
		conn1 := javaHTTP1Packet(41201)
		javaHTTP1Data(conn1, javaHTTP1ReceiveOp, httpRequestWithTraceparent("/r1", trace1, span1))

		var st BpfTpInfoPidT
		require.NoError(t, objects.Servers.Lookup(key, &st))
		require.Equal(t, uint8(1), st.Valid)
		require.Equal(t, trace1, st.Tp.TraceId[:])
	})
}

func h2ServerRequestFrame(t *testing.T, withPreface bool, streamID uint32) []byte {
	t.Helper()
	var buf bytes.Buffer
	if withPreface {
		buf.WriteString(http2.ClientPreface)
	}
	require.NoError(t, http2.NewFramer(&buf, nil).WriteHeaders(http2.HeadersFrameParam{
		StreamID:      streamID,
		BlockFragment: []byte{0x82, 0x87, 0x84}, // :method GET, :scheme https, :path /
		EndHeaders:    true,
		EndStream:     true,
	}))
	return buf.Bytes()
}

// Overlapping HTTP/2 server streams on one worker thread (e.g. HAProxy ALPN h2)
// must keep server_traces conflicted until all overlapping streams end, and then
// recover correlation for subsequent sequential streams.
func TestConcurrentHTTP2ServerStreamsKeepConflictSticky(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	objects := loadJavaHTTP1Reservations(t, true)
	key := selfTraceKey(t)

	conn := javaHTTP1Packet(41301)

	// Stream 1 arrives and installs a valid server trace.
	javaHTTP1Data(conn, javaHTTP1ReceiveOp, h2ServerRequestFrame(t, true, 1))
	var st BpfTpInfoPidT
	require.NoError(t, objects.Servers.Lookup(key, &st))
	require.Equal(t, uint8(1), st.Valid)
	require.Equal(t, uint32(1), st.InFlight)
	s1Trace := st.Tp.TraceId

	// Stream 3 overlaps stream 1: conflict invalidates server_traces (no unconditional overwrite).
	javaHTTP1Data(conn, javaHTTP1ReceiveOp, h2ServerRequestFrame(t, false, 3))
	require.NoError(t, objects.Servers.Lookup(key, &st))
	require.Equal(t, uint8(0), st.Valid, "second concurrent H2 stream must invalidate server_traces")
	require.Equal(t, uint32(2), st.InFlight)

	// Stream 5 overlaps streams 1 & 3: conflict stays sticky with in_flight=3.
	javaHTTP1Data(conn, javaHTTP1ReceiveOp, h2ServerRequestFrame(t, false, 5))
	require.NoError(t, objects.Servers.Lookup(key, &st))
	require.Equal(t, uint8(0), st.Valid, "third concurrent H2 stream must keep conflict sticky")
	require.Equal(t, uint32(3), st.InFlight)

	// Outbound client call while streams overlap must get a fresh trace with no parent.
	client1 := javaHTTP1Packet(42301)
	javaHTTP1Data(client1, javaHTTP1SendOp, []byte("GET /up-h2-1 HTTP/1.1\r\nHost: backend\r\n\r\n"))
	c1 := lookupHTTPInfo(t, objects.HTTP, 42301)
	require.Zero(t, c1.Tp.ParentId)
	require.NotEqual(t, s1Trace, c1.Tp.TraceId)

	// Stream 1 finishes: in_flight drops 3 -> 2, conflict remains sticky.
	javaHTTP1Data(conn, javaHTTP1SendOp, rustH2Frames(t, rustH2Headers(1, true)))
	require.NoError(t, objects.Servers.Lookup(key, &st))
	require.Equal(t, uint8(0), st.Valid)
	require.Equal(t, uint32(2), st.InFlight)

	// Streams 3 and 5 finish: server_traces conflict slot clears.
	javaHTTP1Data(conn, javaHTTP1SendOp, rustH2Frames(t, rustH2Headers(3, true)))
	javaHTTP1Data(conn, javaHTTP1SendOp, rustH2Frames(t, rustH2Headers(5, true)))
	require.NoError(t, objects.Servers.Lookup(key, &st))
	require.Equal(t, uint8(0), st.Valid,
		"H2 conflict slot must stay invalid once all overlapping streams finish")
	require.Equal(t, uint32(0), st.InFlight,
		"H2 conflict slot must drain to in_flight=0 once all overlapping streams finish")

	// Sequential stream 7 recovers normal parent correlation.
	javaHTTP1Data(conn, javaHTTP1ReceiveOp, h2ServerRequestFrame(t, false, 7))
	require.NoError(t, objects.Servers.Lookup(key, &st))
	require.Equal(t, uint8(1), st.Valid)
	require.Equal(t, uint32(1), st.InFlight)

	client2 := javaHTTP1Packet(42302)
	javaHTTP1Data(client2, javaHTTP1SendOp, []byte("GET /up-h2-2 HTTP/1.1\r\nHost: backend\r\n\r\n"))
	c2 := lookupHTTPInfo(t, objects.HTTP, 42302)
	require.Equal(t, st.Tp.TraceId, c2.Tp.TraceId, "sequential H2 stream after drain must recover parent trace")
	require.Equal(t, st.Tp.SpanId, c2.Tp.ParentId, "sequential H2 stream after drain must recover parent span")
}

// HTTP/2 RST_STREAM from either peer must tear down the ongoing stream record,
// release the server thread trace (with keep_responded=false so a reset stream
// never parents later client calls), and allow subsequent streams to recover.
func TestHTTP2ResetReleasesServerTraceAndPreventsStaleParent(t *testing.T) {
	for _, tc := range []struct {
		name      string
		op        byte
		resetID   uint32
		normalID  uint32
		freshID   uint32
		localPort uint16
	}{
		{name: "recv_reset", op: javaHTTP1ReceiveOp, resetID: 1, normalID: 3, freshID: 5, localPort: 41401},
		{name: "send_reset", op: javaHTTP1SendOp, resetID: 3, normalID: 1, freshID: 5, localPort: 41402},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()

			objects := loadJavaHTTP1Reservations(t, true)
			key := selfTraceKey(t)
			conn := javaHTTP1Packet(tc.localPort)

			javaHTTP1Data(conn, javaHTTP1ReceiveOp, h2ServerRequestFrame(t, true, 1))
			javaHTTP1Data(conn, javaHTTP1ReceiveOp, h2ServerRequestFrame(t, false, 3))

			var st BpfTpInfoPidT
			require.NoError(t, objects.Servers.Lookup(key, &st))
			require.Equal(t, uint8(0), st.Valid)
			require.Equal(t, uint32(2), st.InFlight)

			javaHTTP1Data(conn, tc.op, rustH2Frames(t, rustH2Reset(tc.resetID)))
			javaHTTP1Data(conn, javaHTTP1SendOp, rustH2Frames(t, rustH2Headers(tc.normalID, true)))

			require.NoError(t, objects.Servers.Lookup(key, &st))
			require.Equal(t, uint8(0), st.Valid)
			require.Equal(t, uint32(0), st.InFlight)
			require.Zero(t, javaHTTP1MapSize(t, objects.HTTP2))
			require.Zero(t, javaHTTP1MapSize(t, objects.ServerSpans))

			javaHTTP1Data(conn, javaHTTP1ReceiveOp, h2ServerRequestFrame(t, false, tc.freshID))
			require.NoError(t, objects.Servers.Lookup(key, &st))
			require.Equal(t, uint8(1), st.Valid)
			require.Equal(t, uint32(1), st.InFlight)
		})
	}

	t.Run("single_stream_reset_does_not_parent_later_client", func(t *testing.T) {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		objects := loadJavaHTTP1Reservations(t, true)
		key := selfTraceKey(t)
		conn := javaHTTP1Packet(41403)

		javaHTTP1Data(conn, javaHTTP1ReceiveOp, h2ServerRequestFrame(t, true, 1))
		var st BpfTpInfoPidT
		require.NoError(t, objects.Servers.Lookup(key, &st))
		require.Equal(t, uint8(1), st.Valid)

		javaHTTP1Data(conn, javaHTTP1ReceiveOp, rustH2Frames(t, rustH2Reset(1)))
		javaHTTP1Data(javaHTTP1Packet(41404), javaHTTP1SendOp, []byte("GET /next HTTP/1.1\r\nHost: b\r\n\r\n"))

		client := lookupHTTPInfo(t, objects.HTTP, 41404)
		require.NotEqual(t, st.Tp.TraceId, client.Tp.TraceId)
		require.Zero(t, client.Tp.ParentId)
	})
}

// Cross-thread HTTP/2 responses must decrement only the owning thread's
// in_flight counter, and LRU eviction of server_trace_spans must fail closed
// without ever decrementing a foreign thread's conflict slot.
func TestHTTP2CrossThreadResponseAndOwnerEviction(t *testing.T) {
	t.Run("saved_owner", func(t *testing.T) {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		objects := loadJavaHTTP1Reservations(t, true)
		ownerKey := selfTraceKey(t)
		connA := javaHTTP1Packet(41410)

		javaHTTP1Data(connA, javaHTTP1ReceiveOp, h2ServerRequestFrame(t, true, 1))
		javaHTTP1Data(connA, javaHTTP1ReceiveOp, h2ServerRequestFrame(t, false, 3))

		var stA BpfTpInfoPidT
		require.NoError(t, objects.Servers.Lookup(ownerKey, &stA))
		require.Equal(t, uint32(2), stA.InFlight)

		done := make(chan uint32)
		response := rustH2Frames(t, rustH2Headers(1, true))
		start1 := h2ServerRequestFrame(t, true, 1)
		start3 := h2ServerRequestFrame(t, false, 3)
		go func() {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()

			connB := javaHTTP1Packet(41411)
			javaHTTP1Data(connB, javaHTTP1ReceiveOp, start1)
			javaHTTP1Data(connB, javaHTTP1ReceiveOp, start3)
			javaHTTP1Data(connA, javaHTTP1SendOp, response)
			done <- uint32(unix.Gettid())
		}()

		otherKey := ownerKey
		otherKey.P_key.Tid = <-done
		require.NotEqual(t, ownerKey.P_key.Tid, otherKey.P_key.Tid)

		var stB BpfTpInfoPidT
		require.NoError(t, objects.Servers.Lookup(ownerKey, &stA))
		require.NoError(t, objects.Servers.Lookup(otherKey, &stB))
		require.Equal(t, uint32(1), stA.InFlight, "owning thread A must decrement 2 -> 1")
		require.Equal(t, uint32(2), stB.InFlight, "sending thread B must not be decremented")
	})

	t.Run("real_lru_eviction_preserves_foreign_thread", func(t *testing.T) {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		objects := loadJavaHTTP1ReservationsWithConfig(t, true, false, time.Minute, 1)
		ownerKey := selfTraceKey(t)
		connA := javaHTTP1Packet(41412)

		javaHTTP1Data(connA, javaHTTP1ReceiveOp, h2ServerRequestFrame(t, true, 1))
		javaHTTP1Data(connA, javaHTTP1ReceiveOp, h2ServerRequestFrame(t, false, 3))
		require.Equal(t, 2, javaHTTP1MapSize(t, objects.HTTP2))
		require.Equal(t, 1, javaHTTP1MapSize(t, objects.ServerSpans))

		done := make(chan uint32)
		response := rustH2Frames(t, rustH2Headers(1, true))
		req := []byte("GET / HTTP/1.1\r\nHost: a\r\n\r\n")
		okResp := []byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
		go func() {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()

			javaHTTP1Data(javaHTTP1Packet(41413), javaHTTP1ReceiveOp, req)
			javaHTTP1Data(javaHTTP1Packet(41414), javaHTTP1ReceiveOp, req)
			// Respond to A's evicted stream 1 from thread B; must not decrement B.
			javaHTTP1Data(connA, javaHTTP1SendOp, response)
			// Finish one of B's own requests and receive another; B must stay conflicted.
			javaHTTP1Data(javaHTTP1Packet(41413), javaHTTP1SendOp, okResp)
			javaHTTP1Data(javaHTTP1Packet(41415), javaHTTP1ReceiveOp, req)
			done <- uint32(unix.Gettid())
		}()

		otherKey := ownerKey
		otherKey.P_key.Tid = <-done
		require.NotEqual(t, ownerKey.P_key.Tid, otherKey.P_key.Tid)

		var stB BpfTpInfoPidT
		require.NoError(t, objects.Servers.Lookup(otherKey, &stB))
		require.Equal(t, uint8(0), stB.Valid, "foreign thread B must stay conflicted after evicted cross-thread release")
	})
}

// Adopting an injected outgoing_trace_map entry must preserve ParentStatus for
// both HTTP/1 and HTTP/2 client requests (including conditional=2).
func TestClientAdoptsInjectedParentStatus(t *testing.T) {
	t.Run("http2", func(t *testing.T) {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		objects := loadJavaHTTP1Reservations(t, true)
		injected := BpfTpInfoPidT{Pid: uint32(os.Getpid()), Valid: 1, Written: 1, ReqType: ebpfcommon.EventTypeHTTPClient, ParentStatus: 2}
		copy(injected.Tp.TraceId[:], bytes.Repeat([]byte{0x11}, 16))
		copy(injected.Tp.SpanId[:], bytes.Repeat([]byte{0x22}, 8))
		copy(injected.Tp.ParentId[:], bytes.Repeat([]byte{0x33}, 8))
		injected.Tp.Flags = 1
		require.NoError(t, objects.Outgoing.Update(BpfEgressKeyT{S_port: 41420, D_port: 443, StreamId: 1}, injected, ebpf.UpdateAny))

		javaHTTP1Data(javaHTTP1Packet(41420), javaHTTP1SendOp, h2ServerRequestFrame(t, true, 1))

		var key BpfHttp2ConnStreamT
		var info BpfHttp2GrpcRequestT
		it := objects.HTTP2.Iterate()
		require.True(t, it.Next(&key, &info))
		require.Equal(t, injected.Tp.TraceId, info.Tp.TraceId)
		require.Equal(t, injected.Tp.ParentId, info.Tp.ParentId)
		require.Equal(t, injected.ParentStatus, info.ParentStatus)
	})

	t.Run("http1", func(t *testing.T) {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		objects := loadJavaHTTP1Reservations(t, true)
		injected := BpfTpInfoPidT{Pid: uint32(os.Getpid()), Valid: 1, Written: 1, ReqType: ebpfcommon.EventTypeHTTPClient, ParentStatus: 2}
		copy(injected.Tp.TraceId[:], bytes.Repeat([]byte{0x11}, 16))
		copy(injected.Tp.SpanId[:], bytes.Repeat([]byte{0x22}, 8))
		copy(injected.Tp.ParentId[:], bytes.Repeat([]byte{0x33}, 8))
		injected.Tp.Flags = 1
		require.NoError(t, objects.Outgoing.Update(BpfEgressKeyT{S_port: 41421, D_port: 443}, injected, ebpf.UpdateAny))

		javaHTTP1Data(javaHTTP1Packet(41421), javaHTTP1SendOp, []byte("GET / HTTP/1.1\r\nHost: b\r\n\r\n"))

		info := lookupHTTPInfo(t, objects.HTTP, 41421)
		require.Equal(t, injected.Tp.TraceId, info.Tp.TraceId)
		require.Equal(t, injected.Tp.ParentId, info.Tp.ParentId)
		require.Equal(t, injected.ParentStatus, info.ParentStatus)
	})
}

// Interim 100/103 responses must not decrement in_flight; final responses drain cleanly.
func TestHTTP1InterimResponseKeepsConflictActive(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	objects := loadJavaHTTP1Reservations(t, true)
	key := selfTraceKey(t)
	c1 := javaHTTP1Packet(41425)
	c2 := javaHTTP1Packet(41426)
	req := []byte("GET / HTTP/1.1\r\nHost: a\r\n\r\n")

	javaHTTP1Data(c1, javaHTTP1ReceiveOp, req)
	javaHTTP1Data(c2, javaHTTP1ReceiveOp, req)
	javaHTTP1Data(c1, javaHTTP1SendOp, []byte("HTTP/1.1 103 Early Hints\r\n\r\n"))

	var st BpfTpInfoPidT
	require.NoError(t, objects.Servers.Lookup(key, &st))
	require.Equal(t, uint8(0), st.Valid)
	require.Equal(t, uint32(2), st.InFlight)

	ok := []byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
	javaHTTP1Data(c1, javaHTTP1SendOp, ok)
	javaHTTP1Data(c2, javaHTTP1SendOp, ok)
	require.NoError(t, objects.Servers.Lookup(key, &st))
	require.Equal(t, uint8(0), st.Valid)
	require.Equal(t, uint32(0), st.InFlight)

	javaHTTP1Data(javaHTTP1Packet(41427), javaHTTP1ReceiveOp, req)
	require.NoError(t, objects.Servers.Lookup(key, &st))
	require.Equal(t, uint8(1), st.Valid)
	require.Equal(t, uint32(1), st.InFlight)
}

// Split-packet Traceparent continuations arriving on another thread must update
// both server_traces and traces_ctx_v1 for the owning thread and preserve the
// continuation thread's trace and context on both legacy and bpf_loop paths.
func TestHTTP1LateTraceparentPreservesForeignThread(t *testing.T) {
	for _, useLoop := range []bool{false, true} {
		name := "legacy"
		if useLoop {
			name = "loop"
		}
		t.Run(name, func(t *testing.T) {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()

			objects := loadConflictFallbackObjects(t, false, false, useLoop)
			connA := javaHTTP1Packet(41430)
			connB := javaHTTP1Packet(41431)

			javaHTTP1Data(connA, javaHTTP1ReceiveOp, []byte("GET /a HTTP/1.1\r\nHost: a\r\n"))
			ownerKey := selfTraceKey(t)
			ownerID := uint64(os.Getpid())<<32 | uint64(ownerKey.P_key.Tid)

			var ctxABefore BpfObiCtxInfoT
			require.NoError(t, objects.ThreadContexts.Lookup(ownerID, &ctxABefore))

			done := make(chan uint32)
			go func() {
				runtime.LockOSThread()
				defer runtime.UnlockOSThread()

				javaHTTP1Data(connB, javaHTTP1ReceiveOp, []byte("GET /b HTTP/1.1\r\nHost: b\r\n\r\n"))
				javaHTTP1Data(connA, javaHTTP1ReceiveOp, []byte("Traceparent: 00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01\r\n\r\n"))
				done <- uint32(unix.Gettid())
			}()

			otherKey := ownerKey
			otherKey.P_key.Tid = <-done
			otherID := uint64(os.Getpid())<<32 | uint64(otherKey.P_key.Tid)
			require.NotEqual(t, ownerKey.P_key.Tid, otherKey.P_key.Tid)

			var aNow, bNow BpfTpInfoPidT
			require.NoError(t, objects.Servers.Lookup(ownerKey, &aNow))
			require.NoError(t, objects.Servers.Lookup(otherKey, &bNow))
			ar := lookupHTTPInfo(t, objects.HTTP, 41430)
			br := lookupHTTPInfo(t, objects.HTTP, 41431)
			require.Equal(t, br.Tp.TraceId, bNow.Tp.TraceId, "foreign thread B must retain B's trace")
			require.Equal(t, ar.Tp.TraceId, aNow.Tp.TraceId, "owning thread A must receive A's late traceparent")

			var ctxAAfterLate, ctxBAfterLate BpfObiCtxInfoT
			require.NoError(t, objects.ThreadContexts.Lookup(ownerID, &ctxAAfterLate))
			require.NoError(t, objects.ThreadContexts.Lookup(otherID, &ctxBAfterLate))
			require.Equal(t, ar.Tp.TraceId, ctxAAfterLate.TraceId, "owning thread A traces_ctx_v1 must reflect late traceparent")
			require.Equal(t, br.Tp.TraceId, ctxBAfterLate.TraceId, "foreign thread B traces_ctx_v1 must retain B's trace")

			javaHTTP1Data(connA, javaHTTP1SendOp, []byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))

			var ctxAAfterResp BpfObiCtxInfoT
			require.ErrorIs(t, objects.ThreadContexts.Lookup(ownerID, &ctxAAfterResp), ebpf.ErrKeyNotExist,
				"owning thread A must clear its own traces_ctx_v1 after responding")
			require.NoError(t, objects.ThreadContexts.Lookup(otherID, &ctxBAfterLate))
			require.Equal(t, br.Tp.TraceId, ctxBAfterLate.TraceId, "A's response must preserve B's traces_ctx_v1")
		})
	}
}

// Sending an HTTP/1 response for thread A's request from thread B must preserve
// both traces_ctx_v1 entries. Thread A may be publishing a newer context, so only
// A clears its own.
func TestHTTP1CrossThreadResponsePreservesForeignContext(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	objects := loadJavaHTTP1ReservationsWithLoops(t, true, true)
	connA := javaHTTP1Packet(41435)
	connB := javaHTTP1Packet(41436)

	javaHTTP1Data(connA, javaHTTP1ReceiveOp, []byte("GET /a HTTP/1.1\r\nHost: a\r\n\r\n"))
	ownerID := uint64(os.Getpid())<<32 | uint64(unix.Gettid())

	done := make(chan uint64)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		javaHTTP1Data(connB, javaHTTP1ReceiveOp, []byte("GET /b HTTP/1.1\r\nHost: b\r\n\r\n"))
		id := uint64(os.Getpid())<<32 | uint64(unix.Gettid())
		var before BpfObiCtxInfoT
		if err := objects.ThreadContexts.Lookup(id, &before); err != nil {
			t.Errorf("B context missing at start: %v", err)
		}
		javaHTTP1Data(connA, javaHTTP1SendOp, []byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))
		done <- id
	}()

	otherID := <-done
	var afterB BpfObiCtxInfoT
	require.NoError(t, objects.ThreadContexts.Lookup(otherID, &afterB),
		"A's response must preserve B's current thread context")
	require.Equal(t, lookupHTTPInfo(t, objects.HTTP, 41436).Tp.TraceId, afterB.TraceId)

	var afterA BpfObiCtxInfoT
	require.NoError(t, objects.ThreadContexts.Lookup(ownerID, &afterA),
		"B must not clear A's thread context")
	require.Equal(t, lookupHTTPInfo(t, objects.HTTP, 41435).Tp.TraceId, afterA.TraceId)
}

// A rolling window of overlapping requests whose total span exceeds
// max_transaction_time (with each gap within max_transaction_time) must drain
// cleanly to in_flight=0 and recover sequential correlation.
func TestRollingWindowConflictDrainsAndRecovers(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	objects := loadJavaHTTP1ReservationsWithConfig(t, true, false, 2*time.Second, 0)
	key := selfTraceKey(t)
	req := []byte("GET / HTTP/1.1\r\nHost: a\r\n\r\n")
	ok := []byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")

	for i := range 3 {
		if i > 0 {
			time.Sleep(1200 * time.Millisecond)
		}
		javaHTTP1Data(javaHTTP1Packet(uint16(41440+i)), javaHTTP1ReceiveOp, req)
		var st BpfTpInfoPidT
		require.NoError(t, objects.Servers.Lookup(key, &st))
		require.Equal(t, uint32(i+1), st.InFlight)
	}

	for i := range 3 {
		javaHTTP1Data(javaHTTP1Packet(uint16(41440+i)), javaHTTP1SendOp, ok)
	}

	var drained BpfTpInfoPidT
	require.NoError(t, objects.Servers.Lookup(key, &drained))
	require.Equal(t, uint8(0), drained.Valid)
	require.Equal(t, uint32(0), drained.InFlight)

	javaHTTP1Data(javaHTTP1Packet(41443), javaHTTP1ReceiveOp, req)
	var next BpfTpInfoPidT
	require.NoError(t, objects.Servers.Lookup(key, &next))
	require.Equal(t, uint8(1), next.Valid)
	require.Equal(t, uint32(1), next.InFlight)
}

// Kprobe-only client calls started while an HTTP/1 server response is underway
// keep conditional parent_status=2 for userspace parent_settle resolution.
func TestKprobeClientAdoptsConditionalRespondedParent(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	objects := loadJavaHTTP1Reservations(t, true)
	req := []byte("GET / HTTP/1.1\r\nHost: a\r\n\r\n")
	serverConn := javaHTTP1Packet(41450)
	javaHTTP1Data(serverConn, javaHTTP1ReceiveOp, req)
	parent := lookupHTTPInfo(t, objects.HTTP, 41450)

	javaHTTP1Data(serverConn, javaHTTP1SendOp, []byte("HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\n1234"))
	javaHTTP1Data(javaHTTP1Packet(41451), javaHTTP1SendOp, req)
	child := lookupHTTPInfo(t, objects.HTTP, 41451)
	require.Equal(t, parent.Tp.SpanId, child.Tp.ParentId)
	require.Equal(t, uint8(2), child.ParentStatus)
	javaHTTP1Data(serverConn, javaHTTP1SendOp, []byte("5678"))
}

type conflictFallbackObjects struct {
	HTTP            *ebpf.Map     `ebpf:"ongoing_http"`
	HTTP2           *ebpf.Map     `ebpf:"ongoing_http2_grpc"`
	Servers         *ebpf.Map     `ebpf:"server_traces"`
	ThreadContexts  *ebpf.Map     `ebpf:"traces_ctx_v1"`
	JavaTasks       *ebpf.Map     `ebpf:"java_tasks"`
	CloneMap        *ebpf.Map     `ebpf:"clone_map"`
	JobContexts     *ebpf.Map     `ebpf:"job_contexts"`
	CpSupport       *ebpf.Map     `ebpf:"cp_support_connect_info"`
	PyExcProcs      *ebpf.Map     `ebpf:"python_exception_procs"`
	PyExcPending    *ebpf.Map     `ebpf:"python_exception_pending"`
	ExceptionEvents *ebpf.Map     `ebpf:"exception_events"`
	Jumps           *ebpf.Map     `ebpf:"jump_table"`
	TCPEventJumps   *ebpf.Map     `ebpf:"tcp_event_jump_table"`
	Ioctl           *ebpf.Program `ebpf:"obi_kprobe_sys_ioctl"`
}

func loadConflictFallbackObjects(t *testing.T, exceptionsEnabled, jobTracesEnabled, useBPFLoop bool) *conflictFallbackObjects {
	t.Helper()
	require.NoError(t, rlimit.RemoveMemlock())
	spec, err := LoadBpf()
	require.NoError(t, err)
	ebpfcommon.FixupSpec(spec, false)
	for _, m := range spec.Maps {
		m.Pinning = ebpf.PinNone
		if m.MaxEntries == 0 && m.Type == ebpf.RingBuf {
			m.MaxEntries = uint32(unix.Getpagesize())
		}
	}
	spec.Maps["java_http1_requests"].MaxEntries = 1
	spec.Maps["java_http1_connections"].MaxEntries = 1
	if !ebpfcommon.SupportsJavaHTTP1ReservationCleanup() {
		ebpfcommon.DisableJavaHTTP1Atomics(spec)
	}
	require.NoError(t, ebpfconvenience.RewriteConstants(spec, map[string]any{
		"filter_pids":                    int32(0),
		"java_http1_max_requests":        uint32(1),
		"g_bpf_java_http1_enabled":       true,
		"g_bpf_traceparent_enabled":      true,
		"g_bpf_header_propagation":       true,
		"g_bpf_probe_write_user_enabled": true,
		"g_bpf_loop_enabled":             useBPFLoop,
		"g_traces_ctx_v1_enabled":        true,
		"g_exceptions_enabled":           exceptionsEnabled,
		"g_job_traces_enabled":           jobTracesEnabled,
		"capture_header_buffer":          int32(1),
		"max_transaction_time":           uint64(time.Minute),
	}))
	var objs conflictFallbackObjects
	require.NoError(t, spec.LoadAndAssign(&objs, nil))
	t.Cleanup(func() {
		objs.HTTP.Close()
		objs.HTTP2.Close()
		objs.Servers.Close()
		objs.ThreadContexts.Close()
		objs.JavaTasks.Close()
		objs.CloneMap.Close()
		objs.JobContexts.Close()
		objs.CpSupport.Close()
		objs.PyExcProcs.Close()
		objs.PyExcPending.Close()
		objs.ExceptionEvents.Close()
		objs.Jumps.Close()
		objs.TCPEventJumps.Close()
		objs.Ioctl.Close()
	})
	attachment, err := kprobe.Attach("sys_ioctl", objs.Ioctl, false)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, attachment.Close()) })
	return &objs
}

// Synchronous Python HTTP/1 servers write HTTP 500 from the same thread that
// owns server_traces. exception_on_server_response must run before
// release_http_server_thread_trace sets response_sent=1 so python_exception_responding
// still matches the owning thread and emits the exception record.
func TestHTTP1SyncPythonException500EmitsRecord(t *testing.T) {
	for _, tc := range []struct {
		name       string
		port       uint16
		response   string
		wantRecord bool
	}{
		{
			name:       "500_emits_exception_record",
			port:       43101,
			response:   "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\n\r\nboom",
			wantRecord: true,
		},
		{
			name:       "200_clears_pending_without_emitting",
			port:       43102,
			response:   "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
			wantRecord: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()

			objs := loadConflictFallbackObjects(t, true, false, true)
			reader, err := ringbuf.NewReader(objs.ExceptionEvents)
			require.NoError(t, err)
			defer reader.Close()

			pid := uint32(os.Getpid())
			tid := uint32(unix.Gettid())
			pidTgid := (uint64(pid) << 32) | uint64(tid)
			key := selfTraceKey(t)

			const excType = uint64(0x1122334455667788)
			var tb2, tb1, excObj [64]byte
			var excItem, tstate [32]byte
			binary.LittleEndian.PutUint64(tb1[16:24], uint64(uintptr(unsafe.Pointer(&tb2[0]))))
			binary.LittleEndian.PutUint64(excObj[0:8], 1)
			binary.LittleEndian.PutUint64(excObj[8:16], excType)
			binary.LittleEndian.PutUint64(excObj[40:48], uint64(uintptr(unsafe.Pointer(&tb1[0]))))
			binary.LittleEndian.PutUint64(excItem[8:16], uint64(uintptr(unsafe.Pointer(&excObj[0]))))
			binary.LittleEndian.PutUint64(tstate[16:24], uint64(uintptr(unsafe.Pointer(&excItem[0]))))

			var proc BpfPythonExceptionProcT
			proc.ExceptionTraceback = 40
			proc.TstateExcInfo = 16
			proc.ErrItemValue = 8
			proc.ErrItemPrevious = 16
			require.NoError(t, objs.PyExcProcs.Update(pid, proc, ebpf.UpdateAny))

			conn := javaHTTP1Packet(tc.port)
			javaHTTP1Data(conn, javaHTTP1ReceiveOp, []byte("GET /boom HTTP/1.1\r\nHost: flask\r\n\r\n"))

			info := lookupHTTPInfo(t, objs.HTTP, tc.port)
			excKey := BpfPythonExceptionKeyT{Pid: pid, SpanId: info.Tp.SpanId}
			var pending BpfPythonExceptionPendingT
			pending.Latest.CaptureNs = info.StartMonotimeNs + 1
			pending.Latest.PidTgid = pidTgid
			pending.Latest.Tstate = uint64(uintptr(unsafe.Pointer(&tstate[0])))
			pending.Latest.Exception = uint64(uintptr(unsafe.Pointer(&excObj[0])))
			pending.Latest.Owner = 1
			pending.Latest.Propagated = 0
			pending.Latest.Payload.Type = excType
			pending.Latest.Payload.ObiPid = pid
			require.NoError(t, objs.PyExcPending.Update(excKey, pending, ebpf.UpdateAny))

			javaHTTP1Data(conn, javaHTTP1SendOp, []byte(tc.response))

			runtime.KeepAlive(&tstate)
			runtime.KeepAlive(&excItem)
			runtime.KeepAlive(&excObj)
			runtime.KeepAlive(&tb1)
			runtime.KeepAlive(&tb2)

			var st BpfTpInfoPidT
			require.NoError(t, objs.Servers.Lookup(key, &st))
			require.Equal(t, uint8(1), st.Valid)
			require.Equal(t, uint8(1), st.ResponseSent)
			require.Equal(t, uint32(0), st.InFlight)

			reader.SetDeadline(time.Now().Add(200 * time.Millisecond))
			rec, readErr := reader.Read()
			if tc.wantRecord {
				require.NoError(t, readErr, "HTTP 500 must emit a Python exception record")
				require.NotEmpty(t, rec.RawSample)
			} else {
				require.ErrorIs(t, readErr, os.ErrDeadlineExceeded, "HTTP 200 must not emit an exception record")
			}

			var afterPending BpfPythonExceptionPendingT
			require.ErrorIs(t, objs.PyExcPending.Lookup(excKey, &afterPending), ebpf.ErrKeyNotExist)
		})
	}
}

// Inert {valid=0, in_flight=0} tombstones left in server_traces after conflict
// drain or abort must never shadow java_tasks, job_contexts, clone_map,
// cp_support_connect_info, or direct java_http1_parent lookups, while an active
// conflict ({valid=0, in_flight>0}) must continue suppressing them.
func TestServerTraceTombstoneDoesNotShadowFallbacks(t *testing.T) {
	fallbacks := []string{"java_tasks", "job_contexts", "clone_map", "cp_support"}
	modes := []struct {
		name           string
		expectParent   bool
		setupTombstone func(t *testing.T, objs *conflictFallbackObjects, workerKey BpfTraceKeyT)
	}{
		{
			name:         "conflict_drain",
			expectParent: true,
			setupTombstone: func(t *testing.T, objs *conflictFallbackObjects, workerKey BpfTraceKeyT) {
				c1 := javaHTTP1Packet(43201)
				c2 := javaHTTP1Packet(43202)
				javaHTTP1Data(c1, javaHTTP1ReceiveOp, []byte("GET /a HTTP/1.1\r\nHost: a\r\n\r\n"))
				javaHTTP1Data(c2, javaHTTP1ReceiveOp, []byte("GET /b HTTP/1.1\r\nHost: b\r\n\r\n"))
				okResp := []byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
				javaHTTP1Data(c1, javaHTTP1SendOp, okResp)
				javaHTTP1Data(c2, javaHTTP1SendOp, okResp)
				var st BpfTpInfoPidT
				require.NoError(t, objs.Servers.Lookup(workerKey, &st))
				require.Equal(t, uint8(0), st.Valid)
				require.Equal(t, uint32(0), st.InFlight)
			},
		},
		{
			name:         "h2_reset_abort",
			expectParent: true,
			setupTombstone: func(t *testing.T, objs *conflictFallbackObjects, workerKey BpfTraceKeyT) {
				conn := javaHTTP1Packet(43203)
				javaHTTP1Data(conn, javaHTTP1ReceiveOp, h2ServerRequestFrame(t, true, 1))
				javaHTTP1Data(conn, javaHTTP1ReceiveOp, rustH2Frames(t, rustH2Reset(1)))
				var st BpfTpInfoPidT
				require.NoError(t, objs.Servers.Lookup(workerKey, &st))
				require.Equal(t, uint8(0), st.Valid)
				require.Equal(t, uint32(0), st.InFlight)
			},
		},
		{
			name:         "active_conflict",
			expectParent: false,
			setupTombstone: func(t *testing.T, objs *conflictFallbackObjects, workerKey BpfTraceKeyT) {
				c1 := javaHTTP1Packet(43204)
				c2 := javaHTTP1Packet(43205)
				javaHTTP1Data(c1, javaHTTP1ReceiveOp, []byte("GET /a HTTP/1.1\r\nHost: a\r\n\r\n"))
				javaHTTP1Data(c2, javaHTTP1ReceiveOp, []byte("GET /b HTTP/1.1\r\nHost: b\r\n\r\n"))
				var st BpfTpInfoPidT
				require.NoError(t, objs.Servers.Lookup(workerKey, &st))
				require.Equal(t, uint8(0), st.Valid)
				require.Equal(t, uint32(2), st.InFlight)
			},
		},
	}

	for _, mode := range modes {
		for _, fb := range fallbacks {
			t.Run(mode.name+"/"+fb, func(t *testing.T) {
				runtime.LockOSThread()
				defer runtime.UnlockOSThread()

				objs := loadConflictFallbackObjects(t, false, true, true)
				workerKey := selfTraceKey(t)
				mode.setupTombstone(t, objs, workerKey)

				parentTrace := bytes.Repeat([]byte{0xaa}, 16)
				parentSpan := bytes.Repeat([]byte{0xbb}, 8)
				parentKey := workerKey
				parentKey.P_key.Tid = workerKey.P_key.Tid + 100000
				var now unix.Timespec
				require.NoError(t, unix.ClockGettime(unix.CLOCK_MONOTONIC, &now))
				var parentTP BpfTpInfoPidT
				copy(parentTP.Tp.TraceId[:], parentTrace)
				copy(parentTP.Tp.SpanId[:], parentSpan)
				parentTP.Tp.Ts = uint64(now.Nano())
				parentTP.Tp.Flags = 1
				parentTP.Pid = workerKey.P_key.Pid
				parentTP.Valid = 1
				parentTP.ReqType = ebpfcommon.EventTypeHTTPRequest
				require.NoError(t, objs.Servers.Update(parentKey, parentTP, ebpf.UpdateAny))

				clientPort := uint16(43250)
				switch fb {
				case "java_tasks":
					require.NoError(t, objs.JavaTasks.Update(workerKey.P_key, parentKey.P_key, ebpf.UpdateAny))
				case "clone_map":
					require.NoError(t, objs.CloneMap.Update(workerKey.P_key, parentKey.P_key, ebpf.UpdateAny))
				case "job_contexts":
					var jc BpfJobContextT
					jc.Tp = parentTP
					require.NoError(t, objs.JobContexts.Update(workerKey.P_key, jc, ebpf.UpdateAny))
				case "cp_support":
					var cp BpfCpSupportDataT
					cp.T_key = parentKey
					cp.Ts = uint64(now.Nano())
					require.NoError(t, objs.CpSupport.Update(sortedJavaConnKey(clientPort), cp, ebpf.UpdateAny))
				}

				if fb == "java_tasks" {
					// Also verify direct find_parent_java_trace via java_http1_parent ioctl.
					req := make([]byte, 1+javaHTTP1TraceIDSize+javaHTTP1SpanIDSize+2)
					req[0] = javaHTTP1Parent
					javaHTTP1Ioctl(req)
					if mode.expectParent {
						require.Zero(t, req[0], "java_http1_parent must acknowledge inherited parent past tombstone")
						require.Equal(t, parentTrace, req[1:1+javaHTTP1TraceIDSize])
						require.Equal(t, parentSpan, req[1+javaHTTP1TraceIDSize:1+javaHTTP1TraceIDSize+javaHTTP1SpanIDSize])
					} else {
						require.Equal(t, byte(javaHTTP1Parent), req[0], "active conflict must suppress java_http1_parent")
					}
				}

				javaHTTP1Data(javaHTTP1Packet(clientPort), javaHTTP1SendOp, []byte("GET /out HTTP/1.1\r\nHost: backend\r\n\r\n"))
				clientInfo := lookupHTTPInfo(t, objs.HTTP, clientPort)
				if mode.expectParent {
					require.Equal(t, parentTrace, clientInfo.Tp.TraceId[:])
					require.Equal(t, parentSpan, clientInfo.Tp.ParentId[:])
				} else {
					require.Zero(t, clientInfo.Tp.ParentId)
					require.NotEqual(t, parentTrace, clientInfo.Tp.TraceId[:])
				}
			})
		}
	}
}

// Concurrent single-request release (e.g., HTTP/2 response HEADERS(END_STREAM)
// on a writer thread racing client RST_STREAM on the owner thread) must claim
// the server_trace_spans token at most once and never underflow in_flight to
// 0xffffffff or wedge subsequent sequential parent correlation.
func TestHTTP2ConcurrentReleaseNeverUnderflowsOrWedges(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	objs := loadJavaHTTP1ReservationsWithConfig(t, true, true, 500*time.Millisecond, 0)
	ownerKey := selfTraceKey(t)

	const iters = 8000
	conn := javaHTTP1Packet(45001)
	reqFrames := make([][]byte, iters)
	hdrResps := make([][]byte, iters)
	rstFrames := make([][]byte, iters)
	for i := range iters {
		streamID := uint32(2*i + 1)
		reqFrames[i] = h2ServerRequestFrame(t, i == 0, streamID)
		hdrResps[i] = rustH2Frames(t, rustH2Headers(streamID, true))
		rstFrames[i] = rustH2Frames(t, rustH2Reset(streamID))
	}

	var curIdx atomic.Int32
	var phase atomic.Int32 // 0=idle, 1=run, 2=done, -1=stop
	var ready atomic.Int32
	var wg sync.WaitGroup
	wg.Go(func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		ready.Store(1)
		for {
			p := phase.Load()
			if p == -1 {
				return
			}
			if p != 1 {
				runtime.Gosched()
				continue
			}
			idx := curIdx.Load()
			javaHTTP1Data(conn, javaHTTP1SendOp, hdrResps[idx])
			phase.Store(2)
		}
	})
	for ready.Load() == 0 {
		runtime.Gosched()
	}
	defer func() {
		phase.Store(-1)
		wg.Wait()
	}()

	for i := range iters {
		javaHTTP1Data(conn, javaHTTP1ReceiveOp, reqFrames[i])

		curIdx.Store(int32(i))
		phase.Store(1)
		javaHTTP1Data(conn, javaHTTP1ReceiveOp, rstFrames[i])
		for phase.Load() != 2 {
			runtime.Gosched()
		}
		phase.Store(0)

		var st BpfTpInfoPidT
		require.NoError(t, objs.Servers.Lookup(ownerKey, &st))
		require.NotEqual(t, uint32(0xffffffff), st.InFlight,
			"concurrent HTTP/2 HEADERS + RST_STREAM release underflowed in_flight at iter=%d (valid=%d response_sent=%d)",
			i, st.Valid, st.ResponseSent)
		require.Equal(t, uint32(0), st.InFlight,
			"completed single HTTP/2 request must drain in_flight to 0 at iter=%d", i)
	}

	// Sequential parent correlation must keep working immediately afterwards.
	wantTrace := bytes.Repeat([]byte{0x55}, 16)
	wantSpan := bytes.Repeat([]byte{0xa5}, 8)
	javaHTTP1Data(javaHTTP1Packet(45100), javaHTTP1ReceiveOp, httpRequestWithTraceparent("/after-race", wantTrace, wantSpan))
	javaHTTP1Data(javaHTTP1Packet(45101), javaHTTP1SendOp, []byte("GET /backend HTTP/1.1\r\nHost: b\r\n\r\n"))
	cli := lookupHTTPInfo(t, objs.HTTP, 45101)
	require.Equal(t, wantTrace, cli.Tp.TraceId[:], "sequential parent correlation must survive concurrent H2 release")
	require.NotZero(t, cli.Tp.ParentId)
}

// Even if server_traces ever saturates at in_flight=0xffffffff, subsequent
// requests must not refresh last_ts so the slot still expires after
// max_transaction_time under continuous sequential traffic.
func TestSaturatedInFlightExpiresUnderContinuousTraffic(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	objs := loadJavaHTTP1ReservationsWithConfig(t, true, true, 500*time.Millisecond, 0)
	ownerKey := selfTraceKey(t)

	seedConn := javaHTTP1Packet(45200)
	javaHTTP1Data(seedConn, javaHTTP1ReceiveOp, []byte("GET /seed HTTP/1.1\r\nHost: a\r\n\r\n"))

	var st BpfTpInfoPidT
	require.NoError(t, objs.Servers.Lookup(ownerKey, &st))
	st.Valid = 0
	st.InFlight = 0xffffffff
	require.NoError(t, objs.Servers.Update(ownerKey, st, ebpf.UpdateAny))

	// Continuous sequential traffic spaced well below max_transaction_time (200ms < 500ms)
	// spanning > 2x max_transaction_time must not keep refreshing last_ts.
	okResp := []byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
	for q := range 6 {
		time.Sleep(200 * time.Millisecond)
		c := javaHTTP1Packet(uint16(45210 + q))
		javaHTTP1Data(c, javaHTTP1ReceiveOp, []byte("GET /seq HTTP/1.1\r\nHost: a\r\n\r\n"))
		javaHTTP1Data(c, javaHTTP1SendOp, okResp)
	}

	wantTrace := bytes.Repeat([]byte{0x66}, 16)
	wantSpan := bytes.Repeat([]byte{0xb6}, 8)
	javaHTTP1Data(javaHTTP1Packet(45250), javaHTTP1ReceiveOp, httpRequestWithTraceparent("/recovered", wantTrace, wantSpan))
	require.NoError(t, objs.Servers.Lookup(ownerKey, &st))
	require.Equal(t, uint8(1), st.Valid, "saturated slot must expire after max_transaction_time under continuous traffic")
	require.Equal(t, uint32(1), st.InFlight)

	javaHTTP1Data(javaHTTP1Packet(45251), javaHTTP1SendOp, []byte("GET /backend HTTP/1.1\r\nHost: b\r\n\r\n"))
	cli := lookupHTTPInfo(t, objs.HTTP, 45251)
	require.Equal(t, wantTrace, cli.Tp.TraceId[:])
	require.Equal(t, st.Tp.SpanId, cli.Tp.ParentId)
}
