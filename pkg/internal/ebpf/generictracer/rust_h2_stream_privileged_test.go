// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && privileged_tests

package generictracer

import (
	"bytes"
	"os"
	"slices"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"

	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
)

type rustH2Write func(fr *http2.Framer) error

func rustH2Headers(stream uint32, endStream bool) rustH2Write {
	return func(fr *http2.Framer) error {
		// :status 200
		block := []byte{0x88}
		return fr.WriteHeaders(http2.HeadersFrameParam{
			StreamID: stream, BlockFragment: block, EndHeaders: true, EndStream: endStream,
		})
	}
}

func rustH2Data(stream uint32, endStream bool) rustH2Write {
	return func(fr *http2.Framer) error {
		return fr.WriteData(stream, endStream, []byte("chunk"))
	}
}

func rustH2Reset(stream uint32) rustH2Write {
	return func(fr *http2.Framer) error {
		return fr.WriteRSTStream(stream, http2.ErrCodeCancel)
	}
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
// reset, also one sent in the same write as the response HEADERS, and also for a
// stream whose HEADERS shared a write with another stream's.
func TestRustHTTP2StreamEndsLiveSpan(t *testing.T) {
	type state struct {
		live    []uint32 // streams whose server span is still live
		streams int      // entries in rust_h2_streams
	}
	for _, test := range []struct {
		name     string
		requests []uint32
		writes   [][]rustH2Write
		want     []state
	}{
		{
			name:     "end_stream_with_headers",
			requests: []uint32{1},
			writes:   [][]rustH2Write{{rustH2Headers(1, true)}},
			want:     []state{{nil, 0}},
		},
		{
			name:     "open_stream",
			requests: []uint32{1},
			writes:   [][]rustH2Write{{rustH2Headers(1, false), rustH2Data(1, false)}},
			want:     []state{{[]uint32{1}, 1}},
		},
		{
			name:     "end_stream_later",
			requests: []uint32{1},
			writes:   [][]rustH2Write{{rustH2Headers(1, false)}, {rustH2Data(1, true)}},
			want:     []state{{[]uint32{1}, 1}, {nil, 0}},
		},
		{
			name:     "reset_later",
			requests: []uint32{1},
			writes:   [][]rustH2Write{{rustH2Headers(1, false)}, {rustH2Reset(1)}},
			want:     []state{{[]uint32{1}, 1}, {nil, 0}},
		},
		{
			name:     "reset_in_headers_write",
			requests: []uint32{1},
			writes:   [][]rustH2Write{{rustH2Headers(1, false), rustH2Reset(1)}},
			want:     []state{{nil, 0}},
		},
		{
			// only stream 3, saved at the end of the scan, is registered
			name:     "reset_after_shared_headers_write",
			requests: []uint32{1, 3},
			writes: [][]rustH2Write{
				{rustH2Headers(1, false), rustH2Headers(3, false)},
				{rustH2Reset(1)},
			},
			want: []state{{[]uint32{1, 3}, 1}, {[]uint32{3}, 1}},
		},
		{
			name:     "reset_before_other_stream_headers",
			requests: []uint32{1, 3},
			writes: [][]rustH2Write{
				{rustH2Headers(1, false), rustH2Reset(1), rustH2Headers(3, false)},
			},
			want: []state{{[]uint32{3}, 1}},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			objects := loadJavaHTTP1Reservations(t, true)
			pid := uint32(os.Getpid())
			caps := BpfRustCapabilitiesT{TaskContext: 1, TokioRuntime: 1}
			require.NoError(t, objects.RustCaps.Update(pid, caps, ebpf.UpdateAny))

			reservation := javaHTTP1Packet(40000)
			// one read per request: HEADERS read together share one request
			for i, stream := range test.requests {
				var request bytes.Buffer
				if i == 0 {
					request.WriteString(http2.ClientPreface)
				}
				fr := http2.NewFramer(&request, nil)
				// GET, http, /
				block := []byte{0x82, 0x86, 0x84}
				require.NoError(t, fr.WriteHeaders(http2.HeadersFrameParam{
					StreamID: stream, BlockFragment: block, EndHeaders: true, EndStream: true,
				}))
				javaHTTP1Data(reservation, javaHTTP1ReceiveOp, request.Bytes())
			}

			liveKeys := map[uint32]BpfRustServerSpanKeyT{}
			var key BpfHttp2ConnStreamT
			var info BpfHttp2GrpcRequestT
			iter := objects.HTTP2.Iterate()
			for iter.Next(&key, &info) {
				if info.Type == ebpfcommon.EventTypeHTTPRequest {
					liveKeys[key.StreamId] = BpfRustServerSpanKeyT{SpanId: info.Tp.SpanId, Pid: pid}
				}
			}
			require.NoError(t, iter.Err())
			require.Len(t, liveKeys, len(test.requests), "every HTTP/2 server request was recorded")
			require.Equal(t, len(test.requests), javaHTTP1MapSize(t, objects.RustLiveSpans), "every request has its own live span")
			require.Zero(t, javaHTTP1MapSize(t, objects.RustH2Streams))

			for i, write := range test.writes {
				javaHTTP1Data(reservation, javaHTTP1SendOp, rustH2Frames(t, write...))
				for _, stream := range test.requests {
					var live uint8
					found := objects.RustLiveSpans.Lookup(liveKeys[stream], &live) == nil
					require.Equal(t, slices.Contains(test.want[i].live, stream), found, "stream %d live after write %d", stream, i+1)
				}
				require.Equal(t, test.want[i].streams, javaHTTP1MapSize(t, objects.RustH2Streams), "open streams after write %d", i+1)
			}
		})
	}
}
