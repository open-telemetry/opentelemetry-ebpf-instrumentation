// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package amqpparser

import (
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func method091(classID, methodID uint16, args ...[]byte) []byte {
	b := binary.BigEndian.AppendUint16(nil, classID)
	b = binary.BigEndian.AppendUint16(b, methodID)
	for _, a := range args {
		b = append(b, a...)
	}
	return b
}

func shortStr091(s string) []byte {
	return append([]byte{byte(len(s))}, s...)
}

func tag091(tag uint64) []byte {
	return binary.BigEndian.AppendUint64(nil, tag)
}

func delivery091(tag uint64) []byte {
	return append(tag091(tag), 0)
}

func TestParseMethod091(t *testing.T) {
	ticket := []byte{0, 0}
	bits := []byte{0}
	messageCount := []byte{0, 0, 0, 3}

	tests := []struct {
		name    string
		payload []byte
		want    Message091
	}{
		{
			name:    "publish",
			payload: method091(classBasic091, methodPublish091, ticket, shortStr091("logs"), shortStr091("warning"), bits),
			want:    Message091{Operation: Publish091, Exchange: "logs", RoutingKey: "warning"},
		},
		{
			name:    "publish to the default exchange",
			payload: method091(classBasic091, methodPublish091, ticket, shortStr091(""), shortStr091("tasks"), bits),
			want:    Message091{Operation: Publish091, RoutingKey: "tasks"},
		},
		{
			name: "deliver",
			payload: method091(classBasic091, methodDeliver091, shortStr091("ctag1.0"), delivery091(7),
				shortStr091("logs"), shortStr091("warning")),
			want: Message091{
				Operation: Deliver091, Exchange: "logs", RoutingKey: "warning", ConsumerTag: "ctag1.0", DeliveryTag: 7,
			},
		},
		{
			name: "get-ok",
			payload: method091(classBasic091, methodGetOk091, delivery091(2), shortStr091(""),
				shortStr091("tasks"), messageCount),
			want: Message091{Operation: GetOk091, RoutingKey: "tasks", DeliveryTag: 2},
		},
		{
			name:    "get",
			payload: method091(classBasic091, methodGet091, ticket, shortStr091("tasks"), bits),
			want:    Message091{Operation: Get091},
		},
		{
			name:    "get-empty",
			payload: method091(classBasic091, methodGetEmpty091, shortStr091("")),
			want:    Message091{Operation: GetEmpty091},
		},
		{
			name:    "ack",
			payload: method091(classBasic091, methodAck091, tag091(5), bits),
			want:    Message091{Operation: Ack091, DeliveryTag: 5},
		},
		{
			name:    "ack multiple",
			payload: method091(classBasic091, methodAck091, tag091(5), []byte{multipleBit091}),
			want:    Message091{Operation: Ack091, DeliveryTag: 5, Multiple: true},
		},
		{
			name:    "nack multiple with requeue",
			payload: method091(classBasic091, methodNack091, tag091(6), []byte{0b11}),
			want:    Message091{Operation: Nack091, DeliveryTag: 6, Multiple: true},
		},
		{
			// the lowest bit of Basic.Reject is requeue
			name:    "reject with requeue",
			payload: method091(classBasic091, methodReject091, tag091(7), []byte{1}),
			want:    Message091{Operation: Reject091, DeliveryTag: 7},
		},
		{
			name: "consume",
			payload: method091(classBasic091, methodConsume091, ticket, shortStr091("tasks"),
				shortStr091("ctag1.0"), bits, []byte{0, 0, 0, 0}),
			want: Message091{Operation: Consume091, ConsumerTag: "ctag1.0"},
		},
		{
			name: "consume without acknowledgements",
			payload: method091(classBasic091, methodConsume091, ticket, shortStr091("tasks"),
				shortStr091("ctag1.0"), []byte{noAckBit091}, []byte{0, 0, 0, 0}),
			want: Message091{Operation: Consume091, ConsumerTag: "ctag1.0", NoAck: true},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseMethod091(tt.payload)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestParseMethod091Truncated(t *testing.T) {
	payload := method091(classBasic091, methodPublish091, []byte{0, 0}, shortStr091("logs"), shortStr091("warning"))
	cut := payload[:len(payload)-len("ning")]

	got, err := ParseMethod091(cut)
	require.ErrorIs(t, err, errTruncated091)
	assert.Equal(t, Message091{Operation: Publish091, Exchange: "logs", RoutingKey: "war"}, got)

	got, err = ParseMethod091(method091(classBasic091, methodDeliver091, shortStr091("ctag")))
	require.ErrorIs(t, err, errTruncated091)
	assert.Equal(t, Deliver091, got.Operation)

	for name, payload := range map[string][]byte{
		"ack without its bits":       method091(classBasic091, methodAck091, tag091(1)),
		"nack inside the tag":        method091(classBasic091, methodNack091, tag091(1)[:4]),
		"consume inside the tag":     method091(classBasic091, methodConsume091, []byte{0, 0}, shortStr091("q"), []byte{4}, []byte("ct")),
		"consume without its bits":   method091(classBasic091, methodConsume091, []byte{0, 0}, shortStr091("q"), shortStr091("ctag")),
		"consume inside the reserve": method091(classBasic091, methodConsume091, []byte{0}),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseMethod091(payload)
			require.ErrorIs(t, err, errTruncated091)
		})
	}
}

func TestParseMethod091TruncatedInsideCharacter(t *testing.T) {
	for name, tt := range map[string]struct {
		routingKey string
		cut        int
		want       string
	}{
		"two-byte character":   {routingKey: "café.créé", cut: len("café.cr") + 1, want: "café.cr"},
		"four-byte character":  {routingKey: "order.🚚", cut: len("order.") + 3, want: "order."},
		"after a character":    {routingKey: "café.créé", cut: len("café"), want: "café"},
		"inside the first one": {routingKey: "é", cut: 1, want: ""},
	} {
		t.Run(name, func(t *testing.T) {
			payload := method091(classBasic091, methodPublish091, []byte{0, 0}, shortStr091(""), shortStr091(tt.routingKey))
			keyStart := len(payload) - len(tt.routingKey)

			got, err := ParseMethod091(payload[:keyStart+tt.cut])
			require.ErrorIs(t, err, errTruncated091)
			assert.Equal(t, tt.want, got.RoutingKey)
		})
	}
}

func TestParseMethod091NotTraced(t *testing.T) {
	const classChannel, methodOpen, methodQos = 20, 10, 10

	for name, payload := range map[string][]byte{
		"empty":        nil,
		"class only":   {0, classBasic091},
		"basic.qos":    method091(classBasic091, methodQos, []byte{0, 0, 0, 0}, []byte{0, 1}, []byte{0}),
		"channel.open": method091(classChannel, methodOpen, shortStr091("")),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseMethod091(payload)
			require.ErrorIs(t, err, ErrNotTraced091)
		})
	}
}
