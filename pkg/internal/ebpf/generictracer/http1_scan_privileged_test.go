// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && privileged_tests

package generictracer

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"log/slog"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
	"go.opentelemetry.io/obi/pkg/ebpf/ringbuf"
	"go.opentelemetry.io/obi/pkg/obi"
)

func TestHTTP1ResponseCapture(t *testing.T) {
	for _, tc := range []struct {
		name    string
		graphql bool
	}{
		{name: "no payload extraction"},
		{name: "GraphQL only", graphql: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := obi.DefaultConfig
			cfg.EBPF.BufferSizes.HTTP = 8192
			cfg.EBPF.PayloadExtraction.HTTP.GraphQL.Enabled = tc.graphql
			tracer := Tracer{cfg: &cfg}
			objects := loadHTTP1TestObjects(t, false, false, tracer.constants(0))
			reader, err := ringbuf.NewReader(objects.Events)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, reader.Close()) })

			// The full path and Host extend past the inline request buffer.
			conn := javaHTTP1Packet(40000)
			path := "/" + strings.Repeat("a", 300)
			query := `{"query":"query Items { items }"}`
			request := fmt.Appendf(nil, "POST %s HTTP/1.1\r\nHost: example.com\r\nContent-Length: %d\r\n\r\n%s", path, len(query), query)
			headers := []byte("HTTP/1.1 503 Service Unavailable\r\nContent-Length: 12\r\n\r\n")
			body := []byte("unavailable!")
			javaHTTP1Data(conn, javaHTTP1ReceiveOp, request)
			// Exercise both the initial response and a subsequent body write.
			javaHTTP1Data(conn, javaHTTP1SendOp, headers)
			javaHTTP1Data(conn, javaHTTP1SendOp, body)

			parseCtx := ebpfcommon.NewEBPFParseContext(&cfg.EBPF, nil, nil)
			t.Cleanup(parseCtx.Close)
			for reader.AvailableBytes() > 0 {
				record, err := reader.Read()
				require.NoError(t, err)
				require.Equal(t, ebpfcommon.EventTypeTCPLargeBuffer, record.RawSample[0])
				_, _, err = ebpfcommon.ReadBPFTraceAsSpan(parseCtx, &cfg.EBPF, &record, nil)
				require.NoError(t, err)
			}

			var key BpfPidConnectionInfoT
			var info ebpfcommon.BPFHTTPInfo
			iter := objects.HTTP.Iterate()
			require.True(t, iter.Next(&key, &info))
			require.NoError(t, iter.Err())
			require.EqualValues(t, len(request), info.LbReqBytes)
			span, ignored, err := ebpfcommon.HTTPInfoEventToSpan(parseCtx, &info)
			require.NoError(t, err)
			require.False(t, ignored)
			require.Equal(t, path, span.Path)
			require.Equal(t, "https;example.com", span.Statement)
			require.Equal(t, 503, span.Status)
			require.EqualValues(t, len(body), span.ResponseLength)
			if tc.graphql {
				require.EqualValues(t, len(headers)+len(body), info.LbResBytes)
				require.NotNil(t, span.GraphQL)
				require.Equal(t, "Items", span.GraphQL.OperationName)
			} else {
				require.Zero(t, info.LbResBytes)
				require.Nil(t, span.GraphQL)
			}
		})
	}
}

func TestHTTP1FragmentedTraceparent(t *testing.T) {
	if !ebpfcommon.SupportsEBPFLoops(slog.Default(), false) {
		t.Skip("fragmented HTTP headers require bpf_loop")
	}
	objects := loadJavaHTTP1ReservationsWithLoops(t, true, true)

	for i, offset := range []int{1020, 4090, 8190, 16*1024 - len("Traceparent: ") - javaHTTP1TraceparentSize} {
		t.Run(strconv.Itoa(offset), func(t *testing.T) {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			const parentID = "fedcba9876543210"
			traceID := fmt.Sprintf("%032x", i+1)
			prefix := "GET /fragmented HTTP/1.1\r\nX-Padding: "
			payload := []byte(prefix + strings.Repeat("a", offset-len(prefix)-2) +
				"\r\nTraceparent: 00-" + traceID + "-" + parentID + "-01\r\n\r\n")
			if offset > 2048 {
				copy(payload[1024:], "GET /padding-value")
			}
			port := uint16(40000 + i)
			connection := javaHTTP1Packet(port)
			const fragmentSize = 512
			for pos := 0; pos < len(payload); pos += fragmentSize {
				javaHTTP1Data(connection, javaHTTP1ReceiveOp, payload[pos:min(pos+fragmentSize, len(payload))])
			}

			var key BpfPidConnectionInfoT
			var info BpfHttpInfoT
			iterator := objects.HTTP.Iterate()
			found := false
			for iterator.Next(&key, &info) {
				if key.Conn.S_port == port {
					found = true
					break
				}
			}
			require.NoError(t, iterator.Err())
			require.True(t, found)
			require.Equal(t, traceID, hex.EncodeToString(info.Tp.TraceId[:]))
			require.Equal(t, parentID, hex.EncodeToString(info.Tp.ParentId[:]))
			require.True(t, strings.HasPrefix(string(info.Buf[:]), "GET /fragmented HTTP/1.1"))
			require.Equal(t, len(payload), int(info.Len))
			require.Zero(t, javaHTTP1MapSize(t, objects.HeaderScans))

			parent := make([]byte, 1+javaHTTP1TraceIDSize+javaHTTP1SpanIDSize+2)
			parent[0] = javaHTTP1Parent
			javaHTTP1Ioctl(parent)
			require.Zero(t, parent[0])
			require.Equal(t, traceID, hex.EncodeToString(parent[1:1+javaHTTP1TraceIDSize]))

			var thread uint64
			var context BpfObiCtxInfoT
			contexts := objects.ThreadContexts.Iterate()
			found = false
			for contexts.Next(&thread, &context) {
				if bytes.Equal(context.SpanId[:], info.Tp.SpanId[:]) {
					require.Equal(t, traceID, hex.EncodeToString(context.TraceId[:]))
					found = true
				}
			}
			require.NoError(t, contexts.Err())
			require.True(t, found, "log correlation must use the adopted trace")

			var auxiliaryKey BpfConnectionInfoPartT
			var auxiliary BpfTpInfoPidT
			auxiliaryTraces := objects.ServerAux.Iterate()
			found = false
			for auxiliaryTraces.Next(&auxiliaryKey, &auxiliary) {
				if bytes.Equal(auxiliary.Tp.SpanId[:], info.Tp.SpanId[:]) {
					require.Equal(t, traceID, hex.EncodeToString(auxiliary.Tp.TraceId[:]))
					found = true
				}
			}
			require.NoError(t, auxiliaryTraces.Err())
			require.True(t, found, "asynchronous propagation must use the adopted trace")
			javaHTTP1Data(connection, javaHTTP1SendOp, []byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))
		})
	}
}
