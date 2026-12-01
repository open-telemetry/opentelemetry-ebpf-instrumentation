// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && privileged_tests

package generictracer

import (
	"bytes"
	"os"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"

	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
)

const rustH2StreamID = 1

type rustH2Write func(fr *http2.Framer) error

func rustH2Headers(endStream bool) rustH2Write {
	return func(fr *http2.Framer) error {
		// :status 200
		block := []byte{0x88}
		return fr.WriteHeaders(http2.HeadersFrameParam{
			StreamID: rustH2StreamID, BlockFragment: block, EndHeaders: true, EndStream: endStream,
		})
	}
}

func rustH2Data(endStream bool) rustH2Write {
	return func(fr *http2.Framer) error {
		return fr.WriteData(rustH2StreamID, endStream, []byte("chunk"))
	}
}

func rustH2Reset(fr *http2.Framer) error {
	return fr.WriteRSTStream(rustH2StreamID, http2.ErrCodeCancel)
}

func rustH2Frames(t *testing.T, writes ...rustH2Write) []byte {
	t.Helper()
	var payload bytes.Buffer
	fr := http2.NewFramer(&payload, nil)
	for _, write := range writes {
		require.NoError(t, write(fr))
	}
	return payload.Bytes()
}

// The server span of a task-tracked HTTP/2 stream stays live, for the task hyper
// spawns per stream, until the stream ends: at the server's END_STREAM, or at a
// reset, also one sent in the same write as the response HEADERS.
func TestRustHTTP2StreamEndsLiveSpan(t *testing.T) {
	type state struct{ live, streams int }
	for _, test := range []struct {
		name   string
		writes [][]rustH2Write
		want   []state
	}{
		{
			name:   "end_stream_with_headers",
			writes: [][]rustH2Write{{rustH2Headers(true)}},
			want:   []state{{0, 0}},
		},
		{
			name:   "open_stream",
			writes: [][]rustH2Write{{rustH2Headers(false), rustH2Data(false)}},
			want:   []state{{1, 1}},
		},
		{
			name:   "end_stream_later",
			writes: [][]rustH2Write{{rustH2Headers(false)}, {rustH2Data(true)}},
			want:   []state{{1, 1}, {0, 0}},
		},
		{
			name:   "reset_later",
			writes: [][]rustH2Write{{rustH2Headers(false)}, {rustH2Reset}},
			want:   []state{{1, 1}, {0, 0}},
		},
		{
			name:   "reset_in_headers_write",
			writes: [][]rustH2Write{{rustH2Headers(false), rustH2Reset}},
			want:   []state{{0, 0}},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			objects := loadJavaHTTP1Reservations(t, true)
			pid := uint32(os.Getpid())
			caps := BpfRustCapabilitiesT{TaskContext: 1, TokioRuntime: 1}
			require.NoError(t, objects.RustCaps.Update(pid, caps, ebpf.UpdateAny))

			var request bytes.Buffer
			request.WriteString(http2.ClientPreface)
			fr := http2.NewFramer(&request, nil)
			// GET, http, /
			block := []byte{0x82, 0x86, 0x84}
			require.NoError(t, fr.WriteHeaders(http2.HeadersFrameParam{
				StreamID: rustH2StreamID, BlockFragment: block, EndHeaders: true, EndStream: true,
			}))
			reservation := javaHTTP1Packet(40000)
			javaHTTP1Data(reservation, javaHTTP1ReceiveOp, request.Bytes())

			var key BpfHttp2ConnStreamT
			var info BpfHttp2GrpcRequestT
			iter := objects.HTTP2.Iterate()
			for iter.Next(&key, &info) {
				if info.Type == ebpfcommon.EventTypeHTTPRequest {
					break
				}
			}
			require.NoError(t, iter.Err())
			require.Equal(t, ebpfcommon.EventTypeHTTPRequest, info.Type, "the HTTP/2 server request was recorded")
			liveKey := BpfRustServerSpanKeyT{SpanId: info.Tp.SpanId, Pid: pid}
			var live uint8
			require.NoError(t, objects.RustLiveSpans.Lookup(liveKey, &live), "the request is live")
			require.Zero(t, javaHTTP1MapSize(t, objects.RustH2Streams))

			for i, write := range test.writes {
				javaHTTP1Data(reservation, javaHTTP1SendOp, rustH2Frames(t, write...))
				require.Equal(t, test.want[i].live, javaHTTP1MapSize(t, objects.RustLiveSpans), "live spans after write %d", i+1)
				require.Equal(t, test.want[i].streams, javaHTTP1MapSize(t, objects.RustH2Streams), "open streams after write %d", i+1)
			}
		})
	}
}
