// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon // import "go.opentelemetry.io/obi/pkg/ebpf/common"

import (
	"slices"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/config"
)

const (
	mongoLegacyPrefixLimit = 4096
	mongoLegacyMaxPending  = 128
)

var mongoLegacyProtocol = tcpMultiplexProtocol{
	match: func(x tcpExchange) bool {
		if x.event.IsServer {
			return false
		}
		var header [msgHeaderSize]byte
		if err := x.request.CopyAt(0, header[:]); err != nil {
			return false
		}
		h, err := mongoLegacyHeader(header[:])
		return err == nil && h.OpCode != mongoOpReply && h.OpCode != opMsg
	},
	newDecoder: func(*config.EBPFTracer) tcpMultiplexDecoder {
		return &mongoLegacyConnection{}
	},
}

type mongoLegacyPending struct {
	request        mongoLegacyRequest
	event          TCPRequestInfo
	id             int32
	opcode         int32
	lastResponseID int32
	hasResponse    bool
	ambiguous      bool
}

type mongoLegacyConnection struct {
	streams   [2]mongoLegacyStream
	requests  []mongoLegacyPending
	confirmed bool
}

type mongoLegacyStream struct {
	prefix    []byte
	header    msgHeader
	event     TCPRequestInfo
	remaining int
	gap       bool
	broken    bool
}

func (conn *mongoLegacyConnection) exchange(x tcpExchange) ([]request.Span, bool) {
	if x.event.IsServer || x.event.Direction != directionSend {
		return nil, false
	}
	for i := range conn.streams {
		if conn.streams[i].broken {
			conn.streams[i] = mongoLegacyStream{}
		}
	}
	first, recorded := x.firstOperation()
	var spans []request.Span
	if recorded {
		for op := range x.initialOperations {
			spans = append(spans, conn.consume(x.event, op)...)
		}
	} else {
		spans = append(spans, conn.consume(x.event, first)...)
	}
	spans = append(spans, conn.consume(x.event, x.oppositeOperation())...)
	detachExtraSpans(spans)
	return spans, conn.confirmed
}

func (conn *mongoLegacyConnection) observe(event *TCPRequestInfo, op tcpOperation) []request.Span {
	spans := conn.consume(event, op)
	detachExtraSpans(spans)
	return spans
}

func (conn *mongoLegacyConnection) consume(event *TCPRequestInfo, op tcpOperation) []request.Span {
	if op.direction > directionSend || op.length <= 0 || event.IsServer {
		return nil
	}
	s := &conn.streams[op.direction]
	if s.broken {
		return nil
	}
	var spans []request.Span
	for left := op.length; left > 0; {
		if s.header.MessageLength == 0 {
			if len(s.prefix) == 0 {
				s.event = TCPRequestInfo{
					ConnInfo: event.ConnInfo, Pid: event.Pid, Tp: event.Tp,
					StartMonotimeNs: op.observed, ParentStatus: event.ParentStatus,
				}
			}
			n := min(msgHeaderSize-len(s.prefix), left, op.data.Remaining())
			data, _ := op.data.ReadN(n)
			s.prefix = append(s.prefix, data...)
			left -= n
			if len(s.prefix) < msgHeaderSize {
				if left > 0 {
					s.broken = true
				}
				break
			}
			h, err := mongoLegacyHeader(s.prefix)
			if err != nil || h.OpCode != opMsg && (h.OpCode == mongoOpReply) != (op.direction == directionRecv) ||
				h.OpCode == opMsg && op.direction == directionSend && h.ResponseTo != 0 {
				s.broken = true
				break
			}
			s.header, s.remaining = h, int(h.MessageLength)-msgHeaderSize
			conn.confirmed = true
		}
		n := min(left, s.remaining)
		captured := min(n, op.data.Remaining())
		if !s.gap {
			keep := min(captured, mongoLegacyPrefixLimit-len(s.prefix))
			data, _ := op.data.ReadN(keep)
			s.prefix = append(s.prefix, data...)
			_ = op.data.Skip(captured - keep)
		} else {
			_ = op.data.Skip(captured)
		}
		s.gap = s.gap || captured != n
		s.remaining -= n
		left -= n
		if s.remaining != 0 {
			break
		}
		s.event.ReqLen = uint32(s.header.MessageLength)
		if span, ok := conn.message(s.header, s.prefix[msgHeaderSize:], s.event, op.observed, op.direction); ok {
			spans = append(spans, span)
		}
		s.prefix = s.prefix[:0]
		s.header, s.gap = msgHeader{}, false
		// An uncaptured header cannot be reconstructed from a later payload.
		if left > 0 && op.data.Remaining() == 0 || op.capped {
			s.broken = true
			break
		}
	}
	return spans
}

func (conn *mongoLegacyConnection) message(h msgHeader, body []byte, event TCPRequestInfo, observed uint64, direction uint8) (request.Span, bool) {
	if direction == directionRecv {
		return conn.reply(h, body, observed)
	}
	r, err := parseMongoLegacyRequest(h, body)
	if err != nil {
		if i := slices.IndexFunc(conn.requests, func(p mongoLegacyPending) bool { return p.id == h.RequestID }); i >= 0 {
			conn.requests[i].ambiguous = true
		}
		return request.Span{}, false
	}
	if r.noreply {
		event.EndMonotimeNs = observed
		return mongoLegacySpan(&event, &r.info), true
	}
	// An identifier reused before its reply makes both requests ambiguous.
	if i := slices.IndexFunc(conn.requests, func(p mongoLegacyPending) bool { return p.id == h.RequestID }); i >= 0 {
		conn.requests[i].ambiguous = true
		return request.Span{}, false
	}
	if len(conn.requests) == mongoLegacyMaxPending {
		conn.requests = slices.Delete(conn.requests, 0, 1)
	}
	conn.requests = append(conn.requests, mongoLegacyPending{request: r, event: event, id: h.RequestID, opcode: h.OpCode})
	return request.Span{}, false
}

func (conn *mongoLegacyConnection) reply(h msgHeader, body []byte, observed uint64) (request.Span, bool) {
	index := -1
	for i, p := range conn.requests {
		matches := p.id == h.ResponseTo || p.request.exhaust && p.hasResponse && p.lastResponseID == h.ResponseTo
		if matches {
			if index >= 0 {
				return request.Span{}, false
			}
			index = i
		}
	}
	if index < 0 {
		return request.Span{}, false
	}
	p := conn.requests[index]
	if p.ambiguous || (p.opcode == opMsg) != (h.OpCode == opMsg) || observed < p.event.StartMonotimeNs {
		return request.Span{}, false
	}
	var info mongoSpanInfo
	var cursor int64
	var err error
	more := false
	if h.OpCode == opMsg {
		info, more, err = mongoLegacyOpMsgReply(h, body, p.request)
	} else {
		info, cursor, err = parseMongoLegacyReply(h, body, p.request)
		more = cursor != 0
	}
	if err != nil {
		return request.Span{}, false
	}
	if p.request.exhaust && info.Success && more {
		conn.requests[index].lastResponseID = h.RequestID
		conn.requests[index].hasResponse = true
		return request.Span{}, false
	}
	conn.requests = slices.Delete(conn.requests, index, index+1)
	p.event.EndMonotimeNs = observed
	return mongoLegacySpan(&p.event, &info), true
}

func mongoLegacyOpMsgReply(h msgHeader, body []byte, req mongoLegacyRequest) (mongoSpanInfo, bool, error) {
	wire := make([]byte, msgHeaderSize, msgHeaderSize+len(body))
	wire = append(wire, body...)
	pending := &MongoRequestValue{}
	if req.exhaust {
		pending.Flags = flagExhaustAllowed
	}
	value, more, err := parseOpMessage(wire, 0, true, pending, len(wire) < int(h.MessageLength))
	if err != nil || len(value.ResponseSections) == 0 {
		return req.info, false, errMongoLegacyFrame
	}
	info, err := mongoLegacyCommandStatus(req.info, value.ResponseSections[0].Body, false)
	return info, more, err
}

func mongoLegacySpan(event *TCPRequestInfo, info *mongoSpanInfo) request.Span {
	span := TCPToMongoToSpan(event, info)
	span.ParentConditional = event.ParentStatus == parentStatusConditional
	if !info.Success && info.ErrorCode == 0 {
		span.DBError.ErrorCode = info.ErrorCodeName
	}
	return span
}
