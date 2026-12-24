// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon

import (
	"bytes"
	"encoding/binary"
	"math"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/ebpf/ringbuf"
)

func redisReceiveRecord(t *testing.T, event GoRedisPubSubInfo) *ringbuf.Record {
	t.Helper()
	var buf bytes.Buffer
	require.NoError(t, binary.Write(&buf, binary.LittleEndian, &event))
	return &ringbuf.Record{RawSample: buf.Bytes()}
}

func TestRedisApplicationReceive(t *testing.T) {
	for _, channel := range []string{"orders.eu", "", strings.Repeat("x", 256), "订单"} {
		t.Run(channel, func(t *testing.T) {
			event := GoRedisPubSubInfo{ChannelLen: uint16(len(channel)), BodySize: 0, StartMonotimeNs: 100, EndMonotimeNs: 600}
			copy(event.Channel[:], channel)
			event.Tp.TraceId[0] = 1
			event.Tp.SpanId[0] = 2
			event.Tp.ParentId[0] = 3
			event.Tp.Flags = TPFlagSampled
			event.Pid.HostPid = 42
			span, ignore, err := readGoRedisPubSub(redisReceiveRecord(t, event))
			require.NoError(t, err)
			require.False(t, ignore)
			assert.Equal(t, request.EventTypeRedisPubSub, span.Type)
			assert.Equal(t, request.MessagingReceive, span.Method)
			assert.Equal(t, channel, span.Path)
			assert.Equal(t, int64(100), span.Start)
			assert.Equal(t, int64(600), span.End)
			assert.Equal(t, span.Start, span.RequestStart)
			assert.Zero(t, span.ContentLength)
			assert.Empty(t, span.Statement)
			assert.Empty(t, span.Host)
			assert.Zero(t, span.HostPort)
			assert.True(t, span.TraceID.IsValid())
			assert.True(t, span.ParentSpanID.IsValid())
			assert.Equal(t, uint8(TPFlagSampled), span.TraceFlags)
		})
	}
}

func TestRedisReceiveRejectsInvalidEvents(t *testing.T) {
	cases := []GoRedisPubSubInfo{
		{ChannelLen: 257},
		{ChannelLen: 1, Channel: [256]uint8{0xff}},
		{BodySize: math.MaxUint64},
		{StartMonotimeNs: 2, EndMonotimeNs: 1},
		{EndMonotimeNs: math.MaxUint64},
	}
	for _, event := range cases {
		_, ignore, err := readGoRedisPubSub(redisReceiveRecord(t, event))
		require.Error(t, err)
		assert.True(t, ignore)
	}
	_, ignore, err := readGoRedisPubSub(&ringbuf.Record{RawSample: []byte{37}})
	require.Error(t, err)
	assert.True(t, ignore)
}
