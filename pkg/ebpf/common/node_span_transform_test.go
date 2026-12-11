// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon

import (
	"testing"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/ebpf/ringbuf"
)

func nodeSpanRecordBytes(t *testing.T, ev *NodeSpanEvent, payload string) *ringbuf.Record {
	t.Helper()

	require.LessOrEqual(t, len(payload), len(ev.Payload))
	copy(ev.Payload[:], payload)
	ev.PayloadLen = uint32(len(payload))
	ev.Type = EventNodeSpan

	raw := unsafe.Slice((*byte)(unsafe.Pointer(ev)), unsafe.Sizeof(*ev))

	return &ringbuf.Record{RawSample: raw}
}

func TestReadNodeSpanEventIntoSpan_Invalid(t *testing.T) {
	// malformed JSON
	ev := NodeSpanEvent{EndKtime: 1}
	_, ignore, err := ReadNodeSpanEventIntoSpan(nodeSpanRecordBytes(t, &ev, `{"name":`))
	require.Error(t, err)
	assert.True(t, ignore)

	// empty payload
	ev2 := NodeSpanEvent{EndKtime: 1}
	rec := nodeSpanRecordBytes(t, &ev2, "")
	_, ignore, err = ReadNodeSpanEventIntoSpan(rec)
	require.Error(t, err)
	assert.True(t, ignore)

	// missing name
	ev3 := NodeSpanEvent{EndKtime: 1}
	_, ignore, err = ReadNodeSpanEventIntoSpan(nodeSpanRecordBytes(t, &ev3,
		`{"sid":"eee19b7ec3c1b174","durNs":"1"}`))
	require.Error(t, err)
	assert.True(t, ignore)
}

func TestReadNodeSpanEventIntoSpan_RejectsMalformedEvents(t *testing.T) {
	for _, payload := range []string{
		`{"name":"process","sid":"invalid","durNs":"1"}`,
		`{"name":"process","sid":"eee19b7ec3c1b174","durNs":"-1"}`,
		`{"name":"process","sid":"eee19b7ec3c1b174","durNs":"not-a-number"}`,
	} {
		t.Run(payload, func(t *testing.T) {
			ev := NodeSpanEvent{EndKtime: 1}
			_, ignore, err := ReadNodeSpanEventIntoSpan(nodeSpanRecordBytes(t, &ev, payload))
			require.Error(t, err)
			assert.True(t, ignore)
		})
	}

	_, ignore, err := ReadNodeSpanEventIntoSpan(&ringbuf.Record{RawSample: []byte{EventNodeSpan}})
	require.Error(t, err)
	assert.True(t, ignore)

	ev := NodeSpanEvent{EndKtime: 1}
	rec := nodeSpanRecordBytes(t, &ev, `{}`)
	ev.PayloadLen = uint32(len(ev.Payload) + 1)
	_, ignore, err = ReadNodeSpanEventIntoSpan(rec)
	require.Error(t, err)
	assert.True(t, ignore)
}
