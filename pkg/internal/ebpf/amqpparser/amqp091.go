// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package amqpparser // import "go.opentelemetry.io/obi/pkg/internal/ebpf/amqpparser"

import (
	"encoding/binary"
	"errors"
	"unicode/utf8"
)

// AMQP 0-9-1 method frame payloads, as bpf/generictracer/protocol_amqp.h copies
// them into its events: class id, method id, then the method arguments.

// Operation091 is a Basic method that carries a message, or one that times
// the span of a message
type Operation091 uint8

const (
	Publish091 Operation091 = iota + 1
	Deliver091
	GetOk091
	Get091
	GetEmpty091
	Ack091
	Nack091
	Reject091
	Consume091
)

const (
	classBasic091 = 60

	methodConsume091  = 20
	methodPublish091  = 40
	methodDeliver091  = 60
	methodGet091      = 70
	methodGetOk091    = 71
	methodGetEmpty091 = 72
	methodAck091      = 80
	methodReject091   = 90
	methodNack091     = 120

	shortSize091       = 2
	deliveryTagSize091 = 8
	// Basic.Publish and Basic.Consume start with a reserved short, the access
	// ticket of older versions
	ticketSize091 = shortSize091
	// Basic.Deliver and Basic.Get-Ok carry a redelivered bit in its own octet
	redeliveredSize091 = 1

	// consecutive bit arguments share an octet, the first in its lowest bit
	multipleBit091 = 1 << 0 // Basic.Ack and Basic.Nack
	noAckBit091    = 1 << 1 // Basic.Consume, after no-local
)

var (
	ErrNotTraced091 = errors.New("not an AMQP 0-9-1 Basic method OBI traces")
	errTruncated091 = errors.New("AMQP 0-9-1 method frame truncated")
)

// Message091 is what a Basic method frame says about the message it carries,
// or about the deliveries or consumer it refers to
type Message091 struct {
	Operation  Operation091
	Exchange   string
	RoutingKey string
	// ConsumerTag names the consumer of a Basic.Deliver or Basic.Consume
	ConsumerTag string
	// DeliveryTag numbers a delivered message in its channel; zero for a publish
	DeliveryTag uint64
	// Multiple acknowledges every delivery up to DeliveryTag, or every
	// outstanding one when DeliveryTag is zero
	Multiple bool
	// NoAck asks the broker to treat the consumer's deliveries as acknowledged
	NoAck bool
}

// ParseMethod091 decodes the payload of a Basic method frame OBI traces. A
// payload cut inside the exchange or routing key yields their characters
// before the cut, along with errTruncated091.
func ParseMethod091(payload []byte) (Message091, error) {
	r := reader091{buf: payload}
	classID, okClass := r.uint16()
	methodID, okMethod := r.uint16()
	if !okClass || !okMethod || classID != classBasic091 {
		return Message091{}, ErrNotTraced091
	}

	switch methodID {
	case methodPublish091, methodDeliver091, methodGetOk091:
		return r.message(methodID)
	case methodAck091:
		return r.acknowledgement(Ack091)
	case methodNack091:
		return r.acknowledgement(Nack091)
	case methodReject091:
		return r.acknowledgement(Reject091)
	case methodConsume091:
		return r.consume()
	case methodGet091:
		return Message091{Operation: Get091}, nil
	case methodGetEmpty091:
		return Message091{Operation: GetEmpty091}, nil
	}
	return Message091{}, ErrNotTraced091
}

func (r *reader091) message(methodID uint16) (Message091, error) {
	var msg Message091
	switch methodID {
	case methodPublish091:
		msg.Operation = Publish091
		if !r.skip(ticketSize091) {
			return msg, errTruncated091
		}
	case methodDeliver091:
		msg.Operation = Deliver091
		var ok bool
		if msg.ConsumerTag, ok = r.shortString(); !ok {
			return msg, errTruncated091
		}
		if !r.delivery(&msg) {
			return msg, errTruncated091
		}
	case methodGetOk091:
		msg.Operation = GetOk091
		if !r.delivery(&msg) {
			return msg, errTruncated091
		}
	}

	var ok bool
	if msg.Exchange, ok = r.shortString(); !ok {
		return msg, errTruncated091
	}
	if msg.RoutingKey, ok = r.shortString(); !ok {
		return msg, errTruncated091
	}
	return msg, nil
}

// acknowledgement decodes a Basic.Ack, Basic.Nack or Basic.Reject: a delivery
// tag and an octet of bits, of which Basic.Reject has no multiple
func (r *reader091) acknowledgement(op Operation091) (Message091, error) {
	msg := Message091{Operation: op}
	tag, okTag := r.uint64()
	bits, okBits := r.octet()
	if !okTag || !okBits {
		return msg, errTruncated091
	}
	msg.DeliveryTag = tag
	msg.Multiple = op != Reject091 && bits&multipleBit091 != 0
	return msg, nil
}

func (r *reader091) consume() (Message091, error) {
	msg := Message091{Operation: Consume091}
	if !r.skip(ticketSize091) {
		return msg, errTruncated091
	}
	if _, ok := r.shortString(); !ok { // the queue
		return msg, errTruncated091
	}
	var ok bool
	if msg.ConsumerTag, ok = r.shortString(); !ok {
		return msg, errTruncated091
	}
	bits, ok := r.octet()
	if !ok {
		return msg, errTruncated091
	}
	msg.NoAck = bits&noAckBit091 != 0
	return msg, nil
}

type reader091 struct {
	buf []byte
	off int
}

func (r *reader091) uint16() (uint16, bool) {
	if len(r.buf)-r.off < shortSize091 {
		return 0, false
	}
	v := binary.BigEndian.Uint16(r.buf[r.off:])
	r.off += shortSize091
	return v, true
}

func (r *reader091) uint64() (uint64, bool) {
	if len(r.buf)-r.off < deliveryTagSize091 {
		return 0, false
	}
	v := binary.BigEndian.Uint64(r.buf[r.off:])
	r.off += deliveryTagSize091
	return v, true
}

func (r *reader091) octet() (byte, bool) {
	if r.off >= len(r.buf) {
		return 0, false
	}
	v := r.buf[r.off]
	r.off++
	return v, true
}

func (r *reader091) skip(n int) bool {
	if len(r.buf)-r.off < n {
		return false
	}
	r.off += n
	return true
}

func (r *reader091) delivery(msg *Message091) bool {
	tag, ok := r.uint64()
	if !ok || !r.skip(redeliveredSize091) {
		return false
	}
	msg.DeliveryTag = tag
	return true
}

// shortString reads a length octet and that many bytes; a cut string yields the
// characters before the cut and false
func (r *reader091) shortString() (string, bool) {
	if r.off >= len(r.buf) {
		return "", false
	}
	n := int(r.buf[r.off])
	r.off++
	if len(r.buf)-r.off < n {
		s := string(trimCutRune(r.buf[r.off:]))
		r.off = len(r.buf)
		return s, false
	}
	s := string(r.buf[r.off : r.off+n])
	r.off += n
	return s, true
}

// trimCutRune drops the first bytes of a UTF-8 character the cut splits
func trimCutRune(b []byte) []byte {
	for i := len(b) - 1; i >= 0 && i >= len(b)-utf8.UTFMax; i-- {
		if !utf8.RuneStart(b[i]) {
			continue
		}
		if !utf8.FullRune(b[i:]) {
			return b[:i]
		}
		return b
	}
	return b
}
