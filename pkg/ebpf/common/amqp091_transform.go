// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon // import "go.opentelemetry.io/obi/pkg/ebpf/common"

import (
	"errors"
	"time"
	"unsafe"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/ebpf/ringbuf"
	"go.opentelemetry.io/obi/pkg/internal/ebpf/amqpparser"
)

// amqpDefaultExchange names the default exchange, which has no name on the wire
const amqpDefaultExchange = "amq.default"

// ReadAMQP091MessageIntoSpan converts an event of bpf/generictracer/protocol_amqp.h
// into the messaging spans it completes. A delivery's span waits for the
// application to acknowledge it, so it can complete with a later event.
func ReadAMQP091MessageIntoSpan(parseCtx *EBPFParseContext, record *ringbuf.Record, filter ServiceFilter) (request.Span, bool, error) {
	// the record ends after the method bytes the event carries, so only its
	// header is copied into the struct
	var header BpfAmqpMsgEventT
	headerSize := int(unsafe.Offsetof(header.Method))
	if len(record.RawSample) < headerSize {
		return request.Span{}, true, errors.New("AMQP 0-9-1 event shorter than its header")
	}
	copy(unsafe.Slice((*byte)(unsafe.Pointer(&header)), headerSize), record.RawSample)
	event := &header

	if !filter.ValidPID(app.PID(event.Pid.UserPid), event.Pid.Ns, PIDTypeKProbes) {
		return request.Span{}, true, nil
	}

	method := record.RawSample[headerSize:]
	method = method[:min(int(event.MethodLen), len(method))]
	msg, err := amqpparser.ParseMethod091(method)
	if errors.Is(err, amqpparser.ErrNotTraced091) {
		return request.Span{}, true, err
	}

	// a message's method frame longer than the kernel copied keeps the names up
	// to the cut; one cut before them would be reported as the default exchange
	if err != nil && (!amqp091CarriesMessage(msg.Operation) || (msg.Exchange == "" && msg.RoutingKey == "")) {
		return request.Span{}, true, err
	}

	var timing *amqp091Timing
	if parseCtx != nil {
		timing = parseCtx.amqp091
	}
	return completedAMQP091Spans(parseCtx, timeAMQP091Event(timing, event, &msg))
}

// ExpireAMQP091Deliveries ends, at now, the spans of deliveries that no
// acknowledgement ended in time. now reads CLOCK_MONOTONIC.
func (ctx *EBPFParseContext) ExpireAMQP091Deliveries(now time.Duration) []request.Span {
	if ctx == nil || ctx.amqp091 == nil {
		return nil
	}
	return ctx.amqp091.expire(now)
}

func amqp091CarriesMessage(op amqpparser.Operation091) bool {
	return op == amqpparser.Publish091 || op == amqpparser.Deliver091 || op == amqpparser.GetOk091
}

// timeAMQP091Event returns the spans that event completes. Without timing, a
// message's span is instantaneous at its event.
func timeAMQP091Event(timing *amqp091Timing, event *BpfAmqpMsgEventT, msg *amqpparser.Message091) []request.Span {
	at := int64(event.MonotimeNs)
	if timing == nil {
		if !amqp091CarriesMessage(msg.Operation) {
			return nil
		}
		return []request.Span{amqp091MessageToSpan(event, msg, at)}
	}

	ch := amqp091Channel{conn: event.ConnInfo, hostPID: event.Pid.HostPid, id: event.Channel}
	switch msg.Operation {
	case amqpparser.Publish091:
		return []request.Span{amqp091MessageToSpan(event, msg, at)}
	case amqpparser.Deliver091:
		span := amqp091MessageToSpan(event, msg, at)
		return timing.deliver(ch, msg.ConsumerTag, msg.DeliveryTag, &span)
	case amqpparser.GetOk091:
		start, ok := timing.getReply(ch, at)
		if !ok {
			start = at
		}
		return []request.Span{amqp091MessageToSpan(event, msg, start)}
	case amqpparser.Get091:
		timing.get(ch, at)
	case amqpparser.GetEmpty091:
		timing.getReply(ch, at)
	case amqpparser.Ack091, amqpparser.Nack091, amqpparser.Reject091:
		return timing.acknowledge(ch, msg.DeliveryTag, msg.Multiple, at)
	case amqpparser.Consume091:
		timing.consume(ch, msg.ConsumerTag, msg.NoAck)
	}
	return nil
}

func completedAMQP091Spans(parseCtx *EBPFParseContext, spans []request.Span) (request.Span, bool, error) {
	if len(spans) == 0 {
		return request.Span{}, true, nil
	}
	parseCtx.emitExtraSpans(spans[1:]...)
	return spans[0], false, nil
}

// amqp091MessageToSpan returns the span of the message event carries, from
// start to the event
func amqp091MessageToSpan(event *BpfAmqpMsgEventT, msg *amqpparser.Message091, start int64) request.Span {
	peer, host := (*BPFConnInfo)(&event.ConnInfo).reqHostInfo()

	return request.Span{
		Type:              request.EventTypeAMQPClient,
		SubType:           request.AMQPSubtype091,
		Method:            amqp091Operation(msg.Operation),
		Path:              amqpDestination(msg.Exchange, msg.RoutingKey),
		Peer:              peer,
		PeerPort:          int(event.ConnInfo.S_port),
		Host:              host,
		HostPort:          int(event.ConnInfo.D_port),
		RequestStart:      start,
		Start:             start,
		End:               int64(event.MonotimeNs),
		TraceID:           event.Tp.TraceId,
		SpanID:            event.Tp.SpanId,
		ParentSpanID:      event.Tp.ParentId,
		TraceFlags:        event.Tp.Flags,
		ParentConditional: event.ParentStatus == parentStatusConditional,
		Pid: request.PidInfo{
			HostPID:   app.PID(event.Pid.HostPid),
			UserPID:   app.PID(event.Pid.UserPid),
			Namespace: event.Pid.Ns,
		},
		MessagingInfo: &request.MessagingInfo{
			RoutingKey:     msg.RoutingKey,
			DeliveryTag:    msg.DeliveryTag,
			HasDeliveryTag: msg.Operation != amqpparser.Publish091,
		},
	}
}

func amqp091Operation(op amqpparser.Operation091) string {
	switch op {
	case amqpparser.Deliver091:
		return request.MessagingProcess
	case amqpparser.GetOk091:
		return request.MessagingReceive
	default:
		return request.MessagingPublish
	}
}

// amqpDestination names a RabbitMQ destination as semantic conventions do. A
// delivery does not name the queue it came from, so the consumer side omits it.
func amqpDestination(exchange, routingKey string) string {
	switch {
	case exchange != "" && routingKey != "":
		return exchange + ":" + routingKey
	case exchange != "":
		return exchange
	case routingKey != "":
		return routingKey
	}
	return amqpDefaultExchange
}
