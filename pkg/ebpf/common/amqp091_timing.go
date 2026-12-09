// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon // import "go.opentelemetry.io/obi/pkg/ebpf/common"

import (
	"container/list"
	"sync"
	"time"

	"github.com/hashicorp/golang-lru/v2/simplelru"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
)

const (
	// past this many, the oldest delivery's span ends at the newest delivery's read
	amqp091MaxPendingDeliveries = 4096
	amqp091MaxNoAckConsumers    = 1024
	amqp091MaxPendingGets       = 1024
	// how long a delivery waits for its acknowledgement, and a Basic.Get for its reply
	amqp091ReplyTimeout = 30 * time.Second
)

// amqp091Channel is a channel of a connection, which numbers its deliveries
type amqp091Channel struct {
	conn    BpfConnectionInfoT
	hostPID uint32
	id      uint16
}

type amqp091Consumer struct {
	channel amqp091Channel
	tag     string
}

type amqp091Delivery struct {
	channel amqp091Channel
	tag     uint64
	span    request.Span
}

// amqp091Timing pairs RabbitMQ spans with the methods that time them: a
// delivery's process span ends at the application's Basic.Ack, Basic.Nack or
// Basic.Reject, and a pulled message's receive span starts at its Basic.Get.
type amqp091Timing struct {
	mu sync.Mutex
	// deliveries awaiting an acknowledgement, oldest first
	order      *list.List
	deliveries map[amqp091Channel]map[uint64]*list.Element
	noAck      *simplelru.LRU[amqp091Consumer, struct{}]
	// when each channel's unanswered Basic.Get was sent
	gets *simplelru.LRU[amqp091Channel, int64]
}

func newAMQP091Timing() *amqp091Timing {
	noAck, _ := simplelru.NewLRU[amqp091Consumer, struct{}](amqp091MaxNoAckConsumers, nil)
	gets, _ := simplelru.NewLRU[amqp091Channel, int64](amqp091MaxPendingGets, nil)
	return &amqp091Timing{
		order:      list.New(),
		deliveries: map[amqp091Channel]map[uint64]*list.Element{},
		noAck:      noAck,
		gets:       gets,
	}
}

func (t *amqp091Timing) consume(ch amqp091Channel, consumerTag string, noAck bool) {
	t.mu.Lock()
	defer t.mu.Unlock()

	consumer := amqp091Consumer{channel: ch, tag: consumerTag}
	if noAck {
		t.noAck.Add(consumer, struct{}{})
		return
	}
	// a channel can reuse the tag of a cancelled consumer
	t.noAck.Remove(consumer)
}

// deliver holds span until the application acknowledges its delivery tag. It
// returns the spans that are complete: span itself when no acknowledgement
// will come, and any span held so far that had to make room.
func (t *amqp091Timing) deliver(ch amqp091Channel, consumerTag string, tag uint64, span *request.Span) []request.Span {
	t.mu.Lock()
	defer t.mu.Unlock()

	// the broker names a consumer that started with an empty tag
	if t.noAck.Contains(amqp091Consumer{channel: ch, tag: consumerTag}) ||
		t.noAck.Contains(amqp091Consumer{channel: ch}) {
		return []request.Span{*span}
	}

	var done []request.Span
	if el, ok := t.deliveries[ch][tag]; ok {
		// a reopened channel numbers its deliveries from one again
		done = append(done, endAMQP091Span(t.remove(el), span.Start))
	}
	if t.order.Len() >= amqp091MaxPendingDeliveries {
		done = append(done, endAMQP091Span(t.remove(t.order.Front()), span.Start))
	}

	tags := t.deliveries[ch]
	if tags == nil {
		tags = map[uint64]*list.Element{}
		t.deliveries[ch] = tags
	}
	tags[tag] = t.order.PushBack(&amqp091Delivery{channel: ch, tag: tag, span: *span})
	return done
}

// acknowledge ends the spans of the deliveries that a Basic.Ack, Basic.Nack or
// Basic.Reject sent at the given time settles
func (t *amqp091Timing) acknowledge(ch amqp091Channel, tag uint64, multiple bool, sent int64) []request.Span {
	t.mu.Lock()
	defer t.mu.Unlock()

	tags := t.deliveries[ch]
	if !multiple {
		el, ok := tags[tag]
		if !ok {
			return nil
		}
		return []request.Span{endAMQP091Span(t.remove(el), sent)}
	}

	var done []request.Span
	for pending, el := range tags {
		if tag == 0 || pending <= tag {
			done = append(done, endAMQP091Span(t.remove(el), sent))
		}
	}
	return done
}

// expire ends, at now, the spans of deliveries that waited longer than
// amqp091ReplyTimeout. now reads CLOCK_MONOTONIC, as the eBPF timestamps do.
func (t *amqp091Timing) expire(now time.Duration) []request.Span {
	t.mu.Lock()
	defer t.mu.Unlock()

	var done []request.Span
	for front := t.order.Front(); front != nil; front = t.order.Front() {
		d := front.Value.(*amqp091Delivery)
		if now-time.Duration(d.span.Start) < amqp091ReplyTimeout {
			break
		}
		done = append(done, endAMQP091Span(t.remove(front), int64(now)))
	}
	return done
}

func (t *amqp091Timing) get(ch amqp091Channel, sent int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.gets.Add(ch, sent)
}

// getReply returns when the Basic.Get that a Basic.Get-Ok or Basic.Get-Empty
// received at the given time answers was sent, and false when OBI did not see it
func (t *amqp091Timing) getReply(ch amqp091Channel, received int64) (int64, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()

	sent, ok := t.gets.Peek(ch)
	if !ok {
		return 0, false
	}
	t.gets.Remove(ch)

	if time.Duration(received-sent) >= amqp091ReplyTimeout {
		return 0, false
	}
	return sent, true
}

func (t *amqp091Timing) remove(el *list.Element) request.Span {
	d := t.order.Remove(el).(*amqp091Delivery)

	tags := t.deliveries[d.channel]
	delete(tags, d.tag)
	if len(tags) == 0 {
		delete(t.deliveries, d.channel)
	}
	return d.span
}

func endAMQP091Span(span request.Span, end int64) request.Span {
	span.End = max(span.Start, end)
	return span
}
