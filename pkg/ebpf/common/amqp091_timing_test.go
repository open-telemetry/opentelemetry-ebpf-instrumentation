// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon

import (
	"encoding/binary"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
)

const (
	amqpConsume091  = 20
	amqpPublish091  = 40
	amqpDeliver091  = 60
	amqpGet091      = 70
	amqpGetOk091    = 71
	amqpGetEmpty091 = 72
	amqpAck091      = 80
	amqpReject091   = 90
	amqpNack091     = 120

	amqpMultiple091 = 1
	amqpNoAck091    = 1 << 1
)

// amqp091Client feeds the events of one client process to a parse context
// and collects the spans each one completes
type amqp091Client struct {
	t     *testing.T
	ctx   *EBPFParseContext
	extra []request.Span
}

func newAMQP091Client(t *testing.T) *amqp091Client {
	c := &amqp091Client{t: t}
	c.ctx = &EBPFParseContext{
		amqp091:   newAMQP091Timing(),
		emitSpans: func(spans []request.Span) { c.extra = append(c.extra, spans...) },
	}
	return c
}

func (c *amqp091Client) on(channel uint16, at uint64, method []byte) []request.Span {
	c.t.Helper()
	return c.onConnection(54321, channel, at, method)
}

func (c *amqp091Client) onConnection(port, channel uint16, at uint64, method []byte) []request.Span {
	c.t.Helper()

	record := amqp091RecordOf(c.t, method, func(event *BpfAmqpMsgEventT) {
		event.ConnInfo.S_port = port
		event.Channel = channel
		event.MonotimeNs = at
	})
	span, ignore, err := ReadAMQP091MessageIntoSpan(c.ctx, record, &IdentityPidsFilter{})
	require.NoError(c.t, err)

	var spans []request.Span
	if !ignore {
		spans = append(spans, span)
	}
	spans = append(spans, c.extra...)
	c.extra = nil
	return spans
}

func deliver091(consumerTag string, tag uint64) []byte {
	return amqpMethod091(amqpDeliver091, amqpShortStr091(consumerTag),
		append(binary.BigEndian.AppendUint64(nil, tag), 0), amqpShortStr091(""), amqpShortStr091("tasks"))
}

func acknowledge091(methodID uint16, tag uint64, bits byte) []byte {
	return amqpMethod091(methodID, binary.BigEndian.AppendUint64(nil, tag), []byte{bits})
}

func consume091(consumerTag string, bits byte) []byte {
	return amqpMethod091(amqpConsume091, []byte{0, 0}, amqpShortStr091("tasks"),
		amqpShortStr091(consumerTag), []byte{bits}, []byte{0, 0, 0, 0})
}

func get091() []byte {
	return amqpMethod091(amqpGet091, []byte{0, 0}, amqpShortStr091("tasks"), []byte{0})
}

func getOk091(tag uint64) []byte {
	return amqpMethod091(amqpGetOk091, append(binary.BigEndian.AppendUint64(nil, tag), 0),
		amqpShortStr091(""), amqpShortStr091("tasks"), []byte{0, 0, 0, 0})
}

func getEmpty091() []byte {
	return amqpMethod091(amqpGetEmpty091, amqpShortStr091(""))
}

// spanTimes maps each process span's delivery tag to its start and end
func spanTimes(spans []request.Span) map[uint64][2]int64 {
	times := map[uint64][2]int64{}
	for i := range spans {
		times[spans[i].MessagingInfo.DeliveryTag] = [2]int64{spans[i].Start, spans[i].End}
	}
	return times
}

func TestAMQP091ProcessSpanEndsAtAck(t *testing.T) {
	c := newAMQP091Client(t)
	assert.Empty(t, c.on(1, 50, consume091("ctag1", 0)))
	assert.Empty(t, c.on(1, 100, deliver091("ctag1", 1)))

	spans := c.on(1, 250, acknowledge091(amqpAck091, 1, 0))
	require.Len(t, spans, 1)
	span := spans[0]
	assert.Equal(t, request.MessagingProcess, span.Method)
	assert.Equal(t, int64(100), span.RequestStart)
	assert.Equal(t, int64(100), span.Start)
	assert.Equal(t, int64(250), span.End)
	// the trace context is the one captured with the delivery
	assert.Equal(t, [16]uint8{1}, [16]uint8(span.TraceID))
	assert.Equal(t, [8]uint8{3}, [8]uint8(span.ParentSpanID))

	assert.Empty(t, c.on(1, 300, acknowledge091(amqpAck091, 1, 0)), "the delivery is already acknowledged")
	assert.Empty(t, c.ctx.amqp091.deliveries)
}

func TestAMQP091MultipleAck(t *testing.T) {
	c := newAMQP091Client(t)
	for tag := uint64(1); tag <= 3; tag++ {
		assert.Empty(t, c.on(1, 100+tag, deliver091("ctag1", tag)))
	}

	assert.Equal(t, map[uint64][2]int64{1: {101, 200}, 2: {102, 200}},
		spanTimes(c.on(1, 200, acknowledge091(amqpAck091, 2, amqpMultiple091))))
	assert.Equal(t, map[uint64][2]int64{3: {103, 300}},
		spanTimes(c.on(1, 300, acknowledge091(amqpAck091, 3, amqpMultiple091))))
}

func TestAMQP091MultipleAckOfEveryDelivery(t *testing.T) {
	c := newAMQP091Client(t)
	for tag := uint64(1); tag <= 3; tag++ {
		assert.Empty(t, c.on(1, 100+tag, deliver091("ctag1", tag)))
	}

	assert.Equal(t, map[uint64][2]int64{1: {101, 200}, 2: {102, 200}, 3: {103, 200}},
		spanTimes(c.on(1, 200, acknowledge091(amqpAck091, 0, amqpMultiple091))))
}

func TestAMQP091NackAndReject(t *testing.T) {
	c := newAMQP091Client(t)
	for tag := uint64(1); tag <= 4; tag++ {
		assert.Empty(t, c.on(1, 100+tag, deliver091("ctag1", tag)))
	}

	assert.Equal(t, map[uint64][2]int64{1: {101, 200}, 2: {102, 200}},
		spanTimes(c.on(1, 200, acknowledge091(amqpNack091, 2, amqpMultiple091))))
	// Basic.Reject has no multiple: its lowest bit is requeue
	assert.Equal(t, map[uint64][2]int64{4: {104, 300}},
		spanTimes(c.on(1, 300, acknowledge091(amqpReject091, 4, 1))))
	assert.Equal(t, map[uint64][2]int64{3: {103, 400}},
		spanTimes(c.on(1, 400, acknowledge091(amqpNack091, 3, 0))))
}

func TestAMQP091OutOfOrderAcks(t *testing.T) {
	c := newAMQP091Client(t)
	for tag := uint64(1); tag <= 3; tag++ {
		assert.Empty(t, c.on(1, 100+tag, deliver091("ctag1", tag)))
	}

	assert.Equal(t, map[uint64][2]int64{3: {103, 200}}, spanTimes(c.on(1, 200, acknowledge091(amqpAck091, 3, 0))))
	assert.Equal(t, map[uint64][2]int64{1: {101, 300}}, spanTimes(c.on(1, 300, acknowledge091(amqpAck091, 1, 0))))
	assert.Equal(t, map[uint64][2]int64{2: {102, 400}},
		spanTimes(c.on(1, 400, acknowledge091(amqpAck091, 3, amqpMultiple091))))
}

func TestAMQP091NoAckConsumer(t *testing.T) {
	c := newAMQP091Client(t)
	assert.Empty(t, c.on(1, 50, consume091("auto", amqpNoAck091)))
	assert.Empty(t, c.on(1, 60, consume091("manual", 0)))

	assert.Equal(t, map[uint64][2]int64{1: {100, 100}}, spanTimes(c.on(1, 100, deliver091("auto", 1))))
	assert.Empty(t, c.on(1, 110, deliver091("manual", 2)))
	assert.Equal(t, map[uint64][2]int64{2: {110, 200}},
		spanTimes(c.on(1, 200, acknowledge091(amqpAck091, 2, amqpMultiple091))))

	// the tag of a cancelled consumer can come back for one that acknowledges
	assert.Empty(t, c.on(1, 300, consume091("auto", 0)))
	assert.Empty(t, c.on(1, 310, deliver091("auto", 3)))
}

func TestAMQP091NoAckConsumerOfAnotherChannel(t *testing.T) {
	c := newAMQP091Client(t)
	assert.Empty(t, c.on(1, 50, consume091("ctag1", amqpNoAck091)))
	assert.Empty(t, c.on(2, 100, deliver091("ctag1", 1)))
}

func TestAMQP091NoAckConsumerWithBrokerGeneratedTag(t *testing.T) {
	c := newAMQP091Client(t)
	assert.Empty(t, c.on(1, 50, consume091("", amqpNoAck091)))

	assert.Equal(t, map[uint64][2]int64{1: {100, 100}},
		spanTimes(c.on(1, 100, deliver091("amq.ctag-xyz", 1))))
	assert.Empty(t, c.ctx.amqp091.deliveries)
}

func TestAMQP091AckTimeout(t *testing.T) {
	c := newAMQP091Client(t)
	read := uint64(time.Second)
	assert.Empty(t, c.on(1, read, deliver091("ctag1", 1)))

	deadline := time.Duration(read) + amqp091ReplyTimeout
	assert.Empty(t, c.ctx.ExpireAMQP091Deliveries(deadline-1))

	expired := c.ctx.ExpireAMQP091Deliveries(deadline)
	assert.Equal(t, map[uint64][2]int64{1: {int64(read), int64(deadline)}}, spanTimes(expired))
	assert.Empty(t, c.on(1, uint64(deadline), acknowledge091(amqpAck091, 1, 0)))
}

func TestAMQP091ExpiresOnlyOldDeliveries(t *testing.T) {
	c := newAMQP091Client(t)
	assert.Empty(t, c.on(1, 100, deliver091("ctag1", 1)))
	assert.Empty(t, c.on(2, 200, deliver091("ctag1", 1)))

	expired := c.ctx.ExpireAMQP091Deliveries(time.Duration(150) + amqp091ReplyTimeout)
	require.Len(t, expired, 1)
	assert.Equal(t, int64(100), expired[0].Start)
	assert.Equal(t, map[uint64][2]int64{1: {200, 300}}, spanTimes(c.on(2, 300, acknowledge091(amqpAck091, 1, 0))))
}

func TestAMQP091ReceiveSpanStartsAtGet(t *testing.T) {
	c := newAMQP091Client(t)
	assert.Empty(t, c.on(1, 100, get091()))

	spans := c.on(1, 400, getOk091(7))
	require.Len(t, spans, 1)
	assert.Equal(t, request.MessagingReceive, spans[0].Method)
	assert.Equal(t, int64(100), spans[0].RequestStart)
	assert.Equal(t, int64(100), spans[0].Start)
	assert.Equal(t, int64(400), spans[0].End)

	// a reply answers a single Basic.Get
	spans = c.on(1, 500, getOk091(8))
	require.Len(t, spans, 1)
	assert.Equal(t, int64(500), spans[0].Start)
	assert.Equal(t, int64(500), spans[0].End)
}

func TestAMQP091GetEmpty(t *testing.T) {
	c := newAMQP091Client(t)
	assert.Empty(t, c.on(1, 100, get091()))
	assert.Empty(t, c.on(1, 200, getEmpty091()))

	assert.Empty(t, c.on(1, 300, get091()))
	spans := c.on(1, 450, getOk091(1))
	require.Len(t, spans, 1)
	assert.Equal(t, int64(300), spans[0].Start)
	assert.Equal(t, int64(450), spans[0].End)
}

func TestAMQP091GetReplyTimeout(t *testing.T) {
	c := newAMQP091Client(t)
	assert.Empty(t, c.on(1, 100, get091()))

	received := 100 + uint64(amqp091ReplyTimeout)
	spans := c.on(1, received, getOk091(1))
	require.Len(t, spans, 1)
	assert.Equal(t, int64(received), spans[0].Start)
}

func TestAMQP091Channels(t *testing.T) {
	c := newAMQP091Client(t)
	assert.Empty(t, c.on(1, 101, deliver091("ctag1", 1)))
	assert.Empty(t, c.on(2, 102, deliver091("ctag2", 1)))
	assert.Empty(t, c.onConnection(40000, 1, 103, deliver091("ctag1", 1)))
	assert.Empty(t, c.on(1, 110, get091()))
	assert.Empty(t, c.on(2, 120, get091()))

	assert.Equal(t, map[uint64][2]int64{1: {102, 200}},
		spanTimes(c.on(2, 200, acknowledge091(amqpAck091, 1, amqpMultiple091))))
	assert.Equal(t, map[uint64][2]int64{1: {103, 300}},
		spanTimes(c.onConnection(40000, 1, 300, acknowledge091(amqpAck091, 1, 0))))
	assert.Equal(t, map[uint64][2]int64{1: {101, 400}},
		spanTimes(c.on(1, 400, acknowledge091(amqpAck091, 0, amqpMultiple091))))

	spans := c.on(2, 500, getOk091(2))
	require.Len(t, spans, 1)
	assert.Equal(t, int64(120), spans[0].Start)
}

func TestAMQP091ReopenedChannel(t *testing.T) {
	c := newAMQP091Client(t)
	assert.Empty(t, c.on(1, 100, deliver091("ctag1", 1)))

	assert.Equal(t, map[uint64][2]int64{1: {100, 200}}, spanTimes(c.on(1, 200, deliver091("ctag2", 1))))
	assert.Equal(t, map[uint64][2]int64{1: {200, 300}}, spanTimes(c.on(1, 300, acknowledge091(amqpAck091, 1, 0))))
}

func TestAMQP091PendingDeliveriesBound(t *testing.T) {
	c := newAMQP091Client(t)
	for tag := uint64(1); tag <= amqp091MaxPendingDeliveries; tag++ {
		require.Empty(t, c.on(1, 100+tag, deliver091("ctag1", tag)))
	}

	const next = amqp091MaxPendingDeliveries + 1
	assert.Equal(t, map[uint64][2]int64{1: {101, 100 + next}}, spanTimes(c.on(1, 100+next, deliver091("ctag1", next))))
	assert.Equal(t, amqp091MaxPendingDeliveries, c.ctx.amqp091.order.Len())

	assert.Len(t, c.on(1, 10000, acknowledge091(amqpAck091, 0, amqpMultiple091)), amqp091MaxPendingDeliveries)
	assert.Zero(t, c.ctx.amqp091.order.Len())
	assert.Empty(t, c.ctx.amqp091.deliveries)
}

func TestAMQP091PublishIsInstantaneous(t *testing.T) {
	c := newAMQP091Client(t)
	method := amqpMethod091(amqpPublish091, []byte{0, 0}, amqpShortStr091(""), amqpShortStr091("tasks"), []byte{0})

	spans := c.on(1, 100, method)
	require.Len(t, spans, 1)
	assert.Equal(t, request.MessagingPublish, spans[0].Method)
	assert.Equal(t, int64(100), spans[0].Start)
	assert.Equal(t, int64(100), spans[0].End)
}

func TestAMQP091PendingGetsBound(t *testing.T) {
	c := newAMQP091Client(t)
	for channel := uint16(1); channel <= amqp091MaxPendingGets+1; channel++ {
		require.Empty(t, c.on(channel, 100, get091()))
	}
	assert.Equal(t, amqp091MaxPendingGets, c.ctx.amqp091.gets.Len())

	spans := c.on(1, 200, getOk091(1))
	require.Len(t, spans, 1)
	assert.Equal(t, int64(200), spans[0].Start, "the oldest Basic.Get made room")

	spans = c.on(2, 200, getOk091(1))
	require.Len(t, spans, 1)
	assert.Equal(t, int64(100), spans[0].Start)
}
