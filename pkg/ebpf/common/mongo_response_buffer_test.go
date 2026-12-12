// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon

import (
	"testing"
	"time"

	"github.com/hashicorp/golang-lru/v2/expirable"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/x/mongo/driver/wiremessage"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/internal/largebuf"
)

func TestMongoResponseAcrossSocketReads(t *testing.T) {
	for _, compressor := range []wiremessage.CompressorID{wiremessage.CompressorSnappy, wiremessage.CompressorZLib, wiremessage.CompressorZstd} {
		t.Run(compressor.String(), func(t *testing.T) {
			ctx := &EBPFParseContext{
				mongoRequestCache:         expirable.NewLRU[MongoRequestKey, *MongoRequestValue](4, nil, 0),
				pendingMongoResponses:     expirable.NewLRU[largeBufferKey, *pendingMongoResponse](maxPendingMongoResponses, nil, time.Minute),
				mongoResponseCaptureLimit: 4096,
			}
			defer ctx.Close()
			event := &TCPRequestInfo{Direction: directionSend, ConnInfo: getConnInfo(), StartMonotimeNs: StartTime, EndMonotimeNs: EndTime}
			event.Tp.TraceId[0] = 1
			event.Tp.SpanId[0] = 2
			link := request.SpanLink{TraceID: testTraceID(3), SpanID: testSpanID(4)}
			ctx.ensurePendingSpanLinks().recordLink(tpToSpanLinkKey(event.Tp.TraceId, event.Tp.SpanId), link)
			responseBody := bson.D{{Key: "ok", Value: 0.0}, {Key: "code", Value: int32(26)}, {Key: "codeName", Value: "NamespaceNotFound"}}
			response := compressedMongoPayload(t, getResponsePayload(nil, 0, sectionTypeBody, &responseBody), compressor)
			first := append([]byte(nil), response[:msgHeaderSize]...)
			_, ignore, matched, err := matchMongo(ctx, event,
				largebuf.NewLargeBufferFrom(getRequestPayload(nil, 0, sectionTypeBody, nil)), largebuf.NewLargeBufferFrom(first))
			require.NoError(t, err)
			require.True(t, ignore)
			require.True(t, matched)
			require.Equal(t, 1, ctx.pendingMongoResponses.Len())
			// Neither the pending header nor the event may reference ring-buffer memory.
			clear(first)
			conn := event.ConnInfo
			sortConnectionInfo(&conn)
			event.StartMonotimeNs = 0
			for i, chunk := range [][]byte{response[msgHeaderSize:mongoCompressedHeaderSize], response[mongoCompressedHeaderSize:]} {
				header := TCPLargeBufferHeader{
					Type:       EventTypeTCPLargeBuffer,
					Action:     largeBufferActionAppend,
					Len:        uint32(len(chunk)),
					ConnInfo:   conn,
					PacketType: packetTypeResponse,
					Direction:  directionRecv,
					Kind:       uint8(KindLayerWire),
					Tp:         event.Tp,
				}
				span, ignore, err := ReadBPFTraceAsSpan(ctx, nil, toRingbufRecord(t, header, string(chunk)), nil)
				require.NoError(t, err)
				if i == 0 {
					require.True(t, ignore)
					continue
				}
				require.False(t, ignore)
				require.Equal(t, request.EventTypeMongoClient, span.Type)
				require.Equal(t, "find", span.Method)
				require.Equal(t, "my_collection", span.Path)
				require.Equal(t, "my_db", span.DBNamespace)
				require.Equal(t, 1, span.Status)
				require.Equal(t, int64(StartTime), span.Start)
				require.Equal(t, []request.SpanLink{link}, span.Links)
			}
			require.Zero(t, ctx.pendingMongoResponses.Len())
		})
	}
}

func TestMongoResponseCaptureBudget(t *testing.T) {
	ctx := &EBPFParseContext{
		mongoRequestCache:         expirable.NewLRU[MongoRequestKey, *MongoRequestValue](4, nil, 0),
		pendingMongoResponses:     expirable.NewLRU[largeBufferKey, *pendingMongoResponse](maxPendingMongoResponses, nil, time.Minute),
		mongoResponseCaptureLimit: msgHeaderSize,
	}
	defer ctx.Close()
	event := &TCPRequestInfo{Direction: directionSend, ConnInfo: getConnInfo()}
	response := compressedMongoPayload(t, getResponsePayload(nil, 0, sectionTypeBody, nil), wiremessage.CompressorSnappy)
	_, _, _, err := matchMongo(ctx, event, largebuf.NewLargeBufferFrom(getRequestPayload(nil, 0, sectionTypeBody, nil)), largebuf.NewLargeBufferFrom(response[:msgHeaderSize]))
	require.NoError(t, err)
	require.Zero(t, ctx.pendingMongoResponses.Len())
}

func TestMongoResponseBufferCapacityAndDirection(t *testing.T) {
	ctx := &EBPFParseContext{
		mongoRequestCache:         expirable.NewLRU[MongoRequestKey, *MongoRequestValue](4, nil, 0),
		pendingMongoResponses:     expirable.NewLRU[largeBufferKey, *pendingMongoResponse](maxPendingMongoResponses, nil, time.Minute),
		mongoResponseCaptureLimit: 4096,
	}
	event := &TCPRequestInfo{Direction: directionSend, IsServer: true, ConnInfo: getConnInfo()}
	_, _, err := processMongoEvent(getRequestPayload(nil, 0, sectionTypeBody, nil), 0, 0, event.ConnInfo, ctx.mongoRequestCache, true)
	require.NoError(t, err)
	response := compressedMongoPayload(t, getResponsePayload(nil, 0, sectionTypeBody, nil), wiremessage.CompressorSnappy)
	for i := range maxPendingMongoResponses + 1 {
		event.Tp.SpanId[0] = byte(i)
		require.True(t, deferMongoResponse(ctx, event, largebuf.NewLargeBufferFrom(response[:msgHeaderSize])))
	}
	require.Equal(t, maxPendingMongoResponses, ctx.pendingMongoResponses.Len())
	for _, key := range ctx.pendingMongoResponses.Keys() {
		require.Equal(t, uint8(packetTypeRequest), key.packetType)
		require.Equal(t, uint8(directionRecv), key.direction)
	}
	ctx.Close()
	require.Zero(t, ctx.pendingMongoResponses.Len())
}
