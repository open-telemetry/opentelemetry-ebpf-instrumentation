// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon // import "go.opentelemetry.io/obi/pkg/ebpf/common"

import (
	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/internal/largebuf"
)

const maxPendingMongoResponses = 128

type pendingMongoResponse struct {
	event TCPRequestInfo
	body  []byte
}

// deferMongoResponse buffers an incomplete compressed response that matches a
// pending request. It reports whether the response was buffered for completion
// by subsequent TCP buffer append events.
func deferMongoResponse(ctx *EBPFParseContext, event *TCPRequestInfo, response *largebuf.LargeBuffer) bool {
	if ctx.pendingMongoResponses == nil || event.ProtocolType != ProtocolTypeUnknown || response.Len() < msgHeaderSize {
		return false
	}
	header, err := parseMongoHeader(response.UnsafeView())
	if err != nil || header.OpCode != opCompressed || header.ResponseTo == 0 ||
		header.MessageLength < mongoCompressedHeaderSize || int(header.MessageLength) <= response.Len() ||
		uint32(header.MessageLength) > min(ctx.mongoResponseCaptureLimit, maxMongoDecompressedBytes) {
		return false
	}
	if _, ok := ctx.mongoRequestCache.Peek(MongoRequestKey{connInfo: event.ConnInfo, requestID: header.ResponseTo}); !ok {
		return false
	}

	packet := uint8(packetTypeResponse)
	if event.Direction != directionByPacketType(packetTypeRequest, !event.IsServer) {
		packet = packetTypeRequest
	}
	conn := event.ConnInfo
	sortConnectionInfo(&conn)
	key := largeBufferKey{
		traceID:    event.Tp.TraceId,
		spanID:     event.Tp.SpanId,
		packetType: packet,
		direction:  reverseDirection(event.Direction),
		connInfo:   conn,
		kind:       KindLayerWire,
	}
	body := make([]byte, response.Len(), int(header.MessageLength))
	copy(body, response.UnsafeView())
	ctx.pendingMongoResponses.Add(key, &pendingMongoResponse{event: *event, body: body})
	return true
}

func appendMongoResponse(ctx *EBPFParseContext, key largeBufferKey, chunk []byte) (request.Span, bool, bool) {
	if ctx.pendingMongoResponses == nil {
		return request.Span{}, false, false
	}
	pending, ok := ctx.pendingMongoResponses.Peek(key)
	if !ok {
		return request.Span{}, false, false
	}
	pending.body = append(pending.body, chunk[:min(len(chunk), cap(pending.body)-len(pending.body))]...)
	if len(pending.body) < cap(pending.body) {
		return request.Span{}, true, true
	}
	ctx.pendingMongoResponses.Remove(key)
	event := &pending.event
	result, more, err := processMongoEvent(pending.body, int64(event.StartMonotimeNs), int64(event.EndMonotimeNs), event.ConnInfo, ctx.mongoRequestCache, true)
	if err != nil || result == nil || more {
		return request.Span{}, true, true
	}
	info, err := getMongoInfo(result)
	if err != nil {
		return request.Span{}, true, true
	}
	span := TCPToMongoToSpan(event, info)
	span.ParentConditional = event.ParentStatus == parentStatusConditional
	return span, false, true
}
