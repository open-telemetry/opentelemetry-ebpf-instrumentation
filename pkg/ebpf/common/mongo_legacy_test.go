// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon

import (
	"encoding/binary"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/v2/bson"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/ebpf/ringbuf"
	"go.opentelemetry.io/obi/pkg/internal/largebuf"
)

func legacyMongoInts(values ...int32) []byte {
	var buf []byte
	for _, v := range values {
		buf = binary.LittleEndian.AppendUint32(buf, uint32(v))
	}
	return buf
}

func legacyMongoBSON(tb testing.TB, doc bson.D) []byte {
	tb.Helper()
	buf, err := bson.Marshal(doc)
	require.NoError(tb, err)
	return buf
}

func legacyMongoWire(op, id, responseTo int32, body []byte) []byte {
	return append(legacyMongoInts(int32(16+len(body)), id, responseTo, op), body...)
}

func legacyMongoQuery(tb testing.TB, id int32, namespace string, flags int32, doc bson.D) []byte {
	tb.Helper()
	body := append(legacyMongoInts(flags), []byte(namespace+"\x00")...)
	body = append(body, legacyMongoInts(0, 1)...)
	return legacyMongoWire(2004, id, 0, append(body, legacyMongoBSON(tb, doc)...))
}

func legacyMongoReply(tb testing.TB, id, responseTo, flags int32, cursor int64, docs ...bson.D) []byte {
	tb.Helper()
	body := binary.LittleEndian.AppendUint64(legacyMongoInts(flags), uint64(cursor))
	body = append(body, legacyMongoInts(0, int32(len(docs)))...)
	for _, doc := range docs {
		body = append(body, legacyMongoBSON(tb, doc)...)
	}
	return legacyMongoWire(1, id, responseTo, body)
}

func TestMongoLegacyRequests(t *testing.T) {
	doc := legacyMongoBSON(t, bson.D{{Key: "x", Value: int32(1)}})
	namespace := []byte("shop.items.archive\x00")
	insert := append(append(legacyMongoInts(0), namespace...), doc...)
	update := append(append(append(legacyMongoInts(0), namespace...), legacyMongoInts(3)...), append(doc, doc...)...)
	deleteBody := append(append(append(legacyMongoInts(0), namespace...), legacyMongoInts(1)...), doc...)
	getMore := append(append(legacyMongoInts(0), namespace...), legacyMongoInts(2, 42, 0)...)
	tests := []struct {
		name, op string
		wire     []byte
		noreply  bool
	}{
		{"query", "find", legacyMongoQuery(t, 1, "shop.items.archive", 0, bson.D{{Key: "customerField", Value: "private"}}), false},
		{"insert", "insert", legacyMongoWire(2002, 2, 0, insert), true},
		{"update", "update", legacyMongoWire(2001, 3, 0, update), true},
		{"delete", "delete", legacyMongoWire(2006, 4, 0, deleteBody), true},
		{"get more", "getMore", legacyMongoWire(2005, 5, 0, getMore), false},
		{"kill cursors", "killCursors", legacyMongoWire(2007, 6, 0, legacyMongoInts(0, 1, 42, 0)), true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h, err := mongoLegacyHeader(tc.wire)
			require.NoError(t, err)
			r, err := parseMongoLegacyRequest(h, tc.wire[16:])
			require.NoError(t, err)
			assert.Equal(t, tc.op, r.info.OpName)
			assert.Equal(t, tc.noreply, r.noreply)
			if tc.name == "kill cursors" {
				assert.Empty(t, r.info.DB)
				assert.Empty(t, r.info.Collection)
			} else {
				assert.Equal(t, "shop", r.info.DB)
				assert.Equal(t, "items.archive", r.info.Collection)
			}
		})
	}
}

func TestMongoLegacyCommands(t *testing.T) {
	for _, wrapper := range []string{"", "$query", "query"} {
		t.Run("wrapper="+wrapper, func(t *testing.T) {
			doc := bson.D{{Key: "find", Value: "items"}}
			if wrapper != "" {
				doc = bson.D{{Key: wrapper, Value: doc}, {Key: "$readPreference", Value: bson.D{{Key: "mode", Value: "secondary"}}}}
			}
			wire := legacyMongoQuery(t, 1, "shop.$cmd", 0, doc)
			h, err := mongoLegacyHeader(wire)
			require.NoError(t, err)
			r, err := parseMongoLegacyRequest(h, wire[16:])
			require.NoError(t, err)
			assert.True(t, r.command)
			assert.Equal(t, "find", r.info.OpName)
			assert.Equal(t, "items", r.info.Collection)
			assert.Equal(t, "shop", r.info.DB)
		})
	}
	for _, name := range []string{"hello", "isMaster", "ismaster", "ping", "atlasVersion"} {
		wire := legacyMongoQuery(t, 1, "admin.$cmd", 0, bson.D{{Key: name, Value: 1}})
		h, err := mongoLegacyHeader(wire)
		require.NoError(t, err)
		_, err = parseMongoLegacyRequest(h, wire[16:])
		assert.ErrorIs(t, err, errMongoHeartbeatIgnored, name)
	}
}

func TestMongoLegacyCollectionlessAggregate(t *testing.T) {
	for _, wrapper := range []string{"", "$query", "query"} {
		for _, value := range []any{int32(1), int64(1), float64(1)} {
			doc := bson.D{{Key: "aggregate", Value: value}, {Key: "pipeline", Value: bson.A{
				bson.D{{Key: "$currentOp", Value: bson.D{}}},
			}}, {Key: "cursor", Value: bson.D{}}}
			if wrapper != "" {
				doc = bson.D{{Key: wrapper, Value: doc}}
			}
			conn := &mongoLegacyConnection{}
			wire := legacyMongoQuery(t, 1, "admin.$cmd", 0, doc)
			require.Empty(t, legacyMongoObserve(conn, directionSend, 100, wire))
			reply := legacyMongoReply(t, 2, 1, 0, 0, bson.D{{Key: "ok", Value: 1.0}})
			spans := legacyMongoObserve(conn, directionRecv, 200, reply)
			require.Len(t, spans, 1, "wrapper=%q value=%T", wrapper, value)
			assert.Equal(t, "aggregate", spans[0].Method)
			assert.Equal(t, "admin", spans[0].DBNamespace)
			assert.Empty(t, spans[0].Path)
		}
	}
}

func TestMongoLegacyCommandQueryFilter(t *testing.T) {
	for _, filterKey := range []string{"query", "$query"} {
		doc := bson.D{{Key: "count", Value: "items"}, {Key: filterKey, Value: bson.D{{Key: "privateField", Value: "private"}}}}
		wire := legacyMongoQuery(t, 1, "shop.$cmd", 0, doc)
		h, err := mongoLegacyHeader(wire)
		require.NoError(t, err)
		r, err := parseMongoLegacyRequest(h, wire[msgHeaderSize:])
		require.NoError(t, err)
		assert.True(t, r.command)
		assert.Equal(t, "count", r.info.OpName)
		assert.Equal(t, "items", r.info.Collection)
		assert.Equal(t, "shop", r.info.DB)
	}
}

func TestMongoLegacyInvalidCommandWrapper(t *testing.T) {
	for _, wrapper := range []string{"$query", "query"} {
		for _, value := range []any{nil, int32(1), "items", bson.D{}} {
			wire := legacyMongoQuery(t, 1, "shop.$cmd", 0, bson.D{{Key: wrapper, Value: value}})
			h, err := mongoLegacyHeader(wire)
			require.NoError(t, err)
			_, err = parseMongoLegacyRequest(h, wire[msgHeaderSize:])
			assert.ErrorIs(t, err, errMongoLegacyFrame, "wrapper=%q value=%T", wrapper, value)
		}
	}
}

func TestMongoLegacyInvalidAggregateTarget(t *testing.T) {
	for _, value := range []any{int32(0), int64(2), float64(1.5), true, bson.D{}, bson.A{}} {
		wire := legacyMongoQuery(t, 1, "admin.$cmd", 0, bson.D{{Key: "aggregate", Value: value}})
		h, err := mongoLegacyHeader(wire)
		require.NoError(t, err)
		_, err = parseMongoLegacyRequest(h, wire[msgHeaderSize:])
		assert.ErrorIs(t, err, errMongoNonStringCollectionType, "value=%v", value)
	}
}

func TestMongoLegacyKillCursorsCommand(t *testing.T) {
	for _, wrapped := range []bool{false, true} {
		t.Run(strconv.FormatBool(wrapped), func(t *testing.T) {
			doc := bson.D{{Key: "killCursors", Value: "items"}, {Key: "cursors", Value: bson.A{int64(42)}}}
			if wrapped {
				doc = bson.D{{Key: "$query", Value: doc}}
			}
			conn := &mongoLegacyConnection{}
			wire := legacyMongoQuery(t, 1, "shop.$cmd", 0, doc)
			require.Empty(t, legacyMongoObserve(conn, directionSend, 100, wire))
			reply := legacyMongoReply(t, 2, 1, 0, 0, bson.D{{Key: "ok", Value: 1.0}})
			spans := legacyMongoObserve(conn, directionRecv, 200, reply)
			require.Len(t, spans, 1)
			assert.Equal(t, "killCursors", spans[0].Method)
			assert.Equal(t, "items", spans[0].Path)
			assert.Equal(t, "shop", spans[0].DBNamespace)
		})
	}
}

func TestMongoLegacyProtocolMatchChunkedHeader(t *testing.T) {
	wire := legacyMongoQuery(t, 1, "shop.items", 0, bson.D{{Key: "payload", Value: strings.Repeat("x", 8192)}})
	chunks := largebuf.NewLargeBuffer()
	chunks.AppendChunk(wire[:8])
	chunks.AppendChunk(wire[8:])
	var buffer largebuf.LargeBuffer
	x := tcpExchange{event: &TCPRequestInfo{}, request: &buffer}
	var matched bool
	allocs := testing.AllocsPerRun(10, func() {
		// Each match sees a buffer that has never materialized its chunks.
		buffer = *chunks
		matched = mongoLegacyProtocol.match(x)
	})
	assert.True(t, matched)
	assert.Zero(t, allocs, "matching must not allocate a contiguous payload")
	for size := range msgHeaderSize {
		x.request = largebuf.NewLargeBufferFrom(wire[:size])
		assert.False(t, mongoLegacyProtocol.match(x), "short header: %d", size)
	}
	x.request = largebuf.NewLargeBufferFrom(wire[:msgHeaderSize])
	assert.True(t, mongoLegacyProtocol.match(x), "a complete header needs no captured body")
	x.event.IsServer = true
	assert.False(t, mongoLegacyProtocol.match(x))
}

func TestMongoLegacyReplyOutcomes(t *testing.T) {
	tests := []struct {
		name, operation string
		command         bool
		flags           int32
		docs            []bson.D
		success         bool
		code            int
		errorText       string
	}{
		{name: "empty batch", operation: "find", success: true},
		{name: "application fields are not command status", operation: "find", docs: []bson.D{{{Key: "ok", Value: 0}, {Key: "errmsg", Value: "private data"}}}, success: true},
		{name: "command double", operation: "find", command: true, docs: []bson.D{{{Key: "ok", Value: 1.0}}}, success: true},
		{name: "command integer", operation: "find", command: true, docs: []bson.D{{{Key: "ok", Value: int32(1)}}}, success: true},
		{name: "query failure", operation: "find", flags: 2, docs: []bson.D{{{Key: "$err", Value: "bad query"}, {Key: "code", Value: int32(2)}}}, code: 2, errorText: "bad query"},
		{name: "cursor not found", operation: "getMore", flags: 1},
		{name: "command error", operation: "find", command: true, docs: []bson.D{{{Key: "ok", Value: 0.0}, {Key: "errmsg", Value: "denied"}, {Key: "code", Value: int32(13)}}}, code: 13, errorText: "denied"},
		{name: "redacted auth error", operation: "authenticate", command: true, flags: 2, docs: []bson.D{{{Key: "$err", Value: "private auth data"}, {Key: "code", Value: int32(18)}}}, code: 18},
		{name: "write acknowledgement error", operation: "getLastError", command: true, docs: []bson.D{{{Key: "ok", Value: 1.0}, {Key: "err", Value: "duplicate key"}, {Key: "code", Value: int32(11000)}}}, code: 11000, errorText: "duplicate key"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			wire := legacyMongoReply(t, 2, 1, tc.flags, 0, tc.docs...)
			h, err := mongoLegacyHeader(wire)
			require.NoError(t, err)
			info, _, err := parseMongoLegacyReply(h, wire[16:], mongoLegacyRequest{info: mongoSpanInfo{OpName: tc.operation, Success: true}, command: tc.command})
			require.NoError(t, err)
			assert.Equal(t, tc.success, info.Success)
			assert.Equal(t, tc.code, info.ErrorCode)
			assert.Equal(t, tc.errorText, info.Error)
		})
	}
}

func legacyMongoObserve(conn *mongoLegacyConnection, direction uint8, at uint64, wire []byte) []request.Span {
	return conn.observe(&TCPRequestInfo{ConnInfo: getConnInfo()}, tcpOperation{
		data: largebuf.NewLargeBufferFrom(wire).NewReader(), length: len(wire), direction: direction, observed: at,
	})
}

func TestMongoLegacySplitFrames(t *testing.T) {
	query := legacyMongoQuery(t, -1, "shop.items", 0, bson.D{{Key: "customerField", Value: "private"}})
	reply := legacyMongoReply(t, -2, -1, 0, 0, bson.D{{Key: "ok", Value: 0}})
	for split := 1; split < len(query); split++ {
		conn := &mongoLegacyConnection{}
		require.Empty(t, legacyMongoObserve(conn, directionSend, 100, query[:split]))
		require.Empty(t, legacyMongoObserve(conn, directionSend, 110, query[split:]))
		spans := legacyMongoObserve(conn, directionRecv, 200, reply)
		require.Len(t, spans, 1, "request split %d", split)
		assert.Equal(t, int64(100), spans[0].Start)
		assert.Equal(t, int64(200), spans[0].End)
		assert.Equal(t, "find", spans[0].Method)
		assert.Equal(t, 0, spans[0].Status)
	}
	for split := 1; split < len(reply); split++ {
		conn := &mongoLegacyConnection{}
		require.Empty(t, legacyMongoObserve(conn, directionSend, 100, query))
		require.Empty(t, legacyMongoObserve(conn, directionRecv, 190, reply[:split]))
		spans := legacyMongoObserve(conn, directionRecv, 200, reply[split:])
		require.Len(t, spans, 1, "response split %d", split)
		assert.Equal(t, int64(200), spans[0].End)
	}
}

func TestMongoLegacyCorrelation(t *testing.T) {
	conn := &mongoLegacyConnection{}
	one := legacyMongoQuery(t, 1, "shop.one", 0, bson.D{})
	two := legacyMongoQuery(t, 2, "shop.two", 0, bson.D{})
	require.Empty(t, legacyMongoObserve(conn, directionSend, 100, append(one, two...)))
	require.Len(t, conn.requests, 2)
	for _, id := range []int32{2, 1} {
		spans := legacyMongoObserve(conn, directionRecv, uint64(200+id), legacyMongoReply(t, id+10, id, 0, 0))
		require.Len(t, spans, 1)
		assert.Equal(t, map[int32]string{1: "one", 2: "two"}[id], spans[0].Path)
	}
	require.Empty(t, conn.requests)
	require.Empty(t, legacyMongoObserve(conn, directionRecv, 300, legacyMongoReply(t, 11, 1, 0, 0)), "duplicate reply")

	conn = &mongoLegacyConnection{}
	for range 3 {
		require.Empty(t, legacyMongoObserve(conn, directionSend, 100, one))
	}
	require.Empty(t, legacyMongoObserve(conn, directionRecv, 200, legacyMongoReply(t, 11, 1, 0, 0)), "ambiguous request ID")

	conn = &mongoLegacyConnection{}
	require.Empty(t, legacyMongoObserve(conn, directionSend, 100, one))
	hello := legacyMongoQuery(t, 1, "admin.$cmd", 0, bson.D{{Key: "ismaster", Value: 1}})
	require.Empty(t, legacyMongoObserve(conn, directionSend, 150, hello))
	require.Empty(t, legacyMongoObserve(conn, directionRecv, 200, legacyMongoReply(t, 2, 1, 0, 0, bson.D{{Key: "ok", Value: 1.0}})), "ignored command reused an outstanding request ID")
}

func TestMongoLegacyRejectedReplyPreservesRequest(t *testing.T) {
	conn := &mongoLegacyConnection{}
	query := legacyMongoQuery(t, 1, "shop.$cmd", 0, bson.D{{Key: "find", Value: "items"}})
	require.Empty(t, legacyMongoObserve(conn, directionSend, 100, query))
	bad := legacyMongoReply(t, 2, 1, 0, 0, bson.D{{Key: "missingOK", Value: 1}})
	require.Empty(t, legacyMongoObserve(conn, directionRecv, 200, bad))
	require.Len(t, conn.requests, 1)
	good := legacyMongoReply(t, 3, 1, 0, 0, bson.D{{Key: "ok", Value: 1.0}})
	require.Len(t, legacyMongoObserve(conn, directionRecv, 300, good), 1)
}

func TestMongoLegacyReplylessMixedFrames(t *testing.T) {
	for _, opcode := range []int32{mongoOpInsert, mongoOpUpdate, mongoOpDelete, mongoOpKillCursors} {
		t.Run(strconv.Itoa(int(opcode)), func(t *testing.T) {
			conn := &mongoLegacyConnection{}
			namespace := []byte("shop.items\x00")
			doc := legacyMongoBSON(t, bson.D{{Key: "x", Value: 1}})
			body := append(legacyMongoInts(0), namespace...)
			switch opcode {
			case mongoOpInsert:
				body = append(body, doc...)
			case mongoOpUpdate:
				body = append(body, legacyMongoInts(0)...)
				body = append(body, doc...)
				body = append(body, doc...)
			case mongoOpDelete:
				body = append(body, legacyMongoInts(0)...)
				body = append(body, doc...)
			case mongoOpKillCursors:
				body = legacyMongoInts(0, 1, 42, 0)
			}
			wire := legacyMongoWire(opcode, 1, 0, body)
			h, err := mongoLegacyHeader(wire)
			require.NoError(t, err)
			_, err = parseMongoLegacyRequest(h, wire[msgHeaderSize:])
			require.NoError(t, err)
			query := legacyMongoQuery(t, 2, "shop.items", 0, bson.D{})
			sent := legacyMongoObserve(conn, directionSend, 100, append(wire, query...))
			require.Len(t, sent, 1)
			assert.Equal(t, map[int32]string{
				mongoOpInsert: "insert", mongoOpUpdate: "update",
				mongoOpDelete: "delete", mongoOpKillCursors: "killCursors",
			}[opcode], sent[0].Method)
			assert.Equal(t, sent[0].Start, sent[0].End)
			assert.Equal(t, 0, sent[0].Status)
			spans := legacyMongoObserve(conn, directionRecv, 200, legacyMongoReply(t, 3, 2, 0, 0))
			require.Len(t, spans, 1)
			assert.Equal(t, "find", spans[0].Method)
			require.Empty(t, conn.requests)
		})
	}
}

func TestMongoLegacyReplyless(t *testing.T) {
	conn := &mongoLegacyConnection{}
	namespace := []byte("shop.items\x00")
	body := append(append(legacyMongoInts(0), namespace...), legacyMongoBSON(t, bson.D{{Key: "x", Value: 1}})...)
	write := legacyMongoWire(2002, 1, 0, body)
	spans := legacyMongoObserve(conn, directionSend, 100, append(write, write...))
	require.Len(t, spans, 2)
	assert.NotEqual(t, spans[0].TraceID, spans[1].TraceID)
	for _, s := range spans {
		assert.Equal(t, "insert", s.Method)
		assert.Equal(t, s.Start, s.End)
		assert.Equal(t, 0, s.Status)
	}
	require.Empty(t, conn.requests)
}

func TestMongoLegacyExhaust(t *testing.T) {
	conn := &mongoLegacyConnection{}
	query := legacyMongoQuery(t, 2, "shop.items", 64, bson.D{})
	require.Empty(t, legacyMongoObserve(conn, directionSend, 200, query))
	require.Empty(t, legacyMongoObserve(conn, directionRecv, 300, legacyMongoReply(t, 3, 2, 0, 42, bson.D{{Key: "x", Value: 1}})))
	spans := legacyMongoObserve(conn, directionRecv, 400, legacyMongoReply(t, 4, 3, 0, 0))
	require.Len(t, spans, 1)
	assert.Equal(t, int64(200), spans[0].Start)
	assert.Equal(t, int64(400), spans[0].End)
}

func TestMongoLegacyCaptureGap(t *testing.T) {
	conn := &mongoLegacyConnection{}
	query := legacyMongoQuery(t, 1, "shop.items", 0, bson.D{{Key: "private", Value: strings.Repeat("x", 8192)}})
	// The wire length accounts for the missing suffix, so the next operation
	// begins at a message boundary rather than inside the uncaptured BSON.
	require.Empty(t, conn.observe(&TCPRequestInfo{}, tcpOperation{
		data: largebuf.NewLargeBufferFrom(query[:64]).NewReader(), length: len(query), direction: directionSend, observed: 100,
	}))
	require.Len(t, conn.requests, 1)
	spans := legacyMongoObserve(conn, directionRecv, 200, legacyMongoReply(t, 2, 1, 0, 0))
	require.Len(t, spans, 1)
	assert.Equal(t, "find", spans[0].Method)
	assert.LessOrEqual(t, cap(conn.streams[directionSend].prefix), 2*mongoLegacyPrefixLimit)
}

func TestMongoLegacyDispatcherContinuations(t *testing.T) {
	ctx, cfg, filter := newTraceDispatcherTestContext()
	t.Cleanup(ctx.Close)
	ctx.tcpMultiplex.protocols = []tcpMultiplexProtocol{mongoLegacyProtocol}
	query := legacyMongoQuery(t, 1, "shop.items", 0, bson.D{})
	record := newTCPTestRecord(directionSend, 100, 101, query, nil)
	record.MongoLegacy = true
	_, ignored, err := ReadBPFTraceAsSpan(ctx, cfg, &ringbuf.Record{RawSample: record.raw()}, filter)
	require.NoError(t, err)
	require.True(t, ignored)
	reply := legacyMongoReply(t, 2, 1, 0, 0)
	_, ignored, err = ReadBPFTraceAsSpan(ctx, cfg, &ringbuf.Record{RawSample: record.continuation(150, reply[:16])}, filter)
	require.NoError(t, err)
	require.True(t, ignored)
	span, ignored, err := ReadBPFTraceAsSpan(ctx, cfg, &ringbuf.Record{RawSample: record.continuation(200, reply[16:])}, filter)
	require.NoError(t, err)
	require.False(t, ignored)
	assert.Equal(t, request.EventTypeMongoClient, span.Type)
	assert.Equal(t, int64(100), span.Start)
	assert.Equal(t, int64(200), span.End)
	assert.Equal(t, "items", span.Path)
}

func TestMongoLegacyDispatcherLargeSend(t *testing.T) {
	payload := bson.D{{Key: "payload", Value: strings.Repeat("x", 16*1024)}}
	insert := append(legacyMongoInts(0), []byte("shop.items\x00")...)
	insert = append(insert, legacyMongoBSON(t, payload)...)
	for _, tc := range []struct {
		name  string
		wire  []byte
		reply []byte
	}{
		{"query", legacyMongoQuery(t, 1, "shop.items", 0, payload), legacyMongoReply(t, 11, 1, 0, 0)},
		{"skipped insert", legacyMongoWire(mongoOpInsert, 1, 0, insert), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cfg, filter := newTraceDispatcherTestContext()
			t.Cleanup(ctx.Close)
			ctx.tcpMultiplex.protocols = []tcpMultiplexProtocol{mongoLegacyProtocol}
			first := newTCPTestRecord(directionSend, 100, 150, tc.wire, tc.reply)
			first.MongoLegacy = true
			_, _, err := ReadBPFTraceAsSpan(ctx, cfg, &ringbuf.Record{RawSample: first.raw()}, filter)
			require.NoError(t, err)

			next := newTCPTestRecord(directionSend, 200, 250,
				legacyMongoQuery(t, 2, "shop.next", 0, bson.D{}), legacyMongoReply(t, 12, 2, 0, 0))
			next.MongoLegacy = true
			next.header.PreviousRecord = first.StartMonotimeNs
			span, ignored, err := ReadBPFTraceAsSpan(ctx, cfg, &ringbuf.Record{RawSample: next.raw()}, filter)
			require.NoError(t, err)
			require.False(t, ignored)
			assert.Equal(t, "find", span.Method)
			assert.Equal(t, "next", span.Path)
			assert.Equal(t, int64(200), span.Start)
			assert.Equal(t, int64(250), span.End)
		})
	}
}

func TestMongoLegacyDispatcherOneByteReceive(t *testing.T) {
	ctx, cfg, filter := newTraceDispatcherTestContext()
	t.Cleanup(ctx.Close)
	ctx.tcpMultiplex.protocols = []tcpMultiplexProtocol{mongoLegacyProtocol}
	queries := append(legacyMongoQuery(t, 1, "shop.first", 0, bson.D{}), legacyMongoQuery(t, 2, "shop.next", 0, bson.D{})...)
	reply := legacyMongoReply(t, 11, 1, 0, 0)
	record := newTCPTestRecord(directionSend, 100, 150, queries, reply[:len(reply)-1])
	record.MongoLegacy = true
	_, ignored, err := ReadBPFTraceAsSpan(ctx, cfg, &ringbuf.Record{RawSample: record.raw()}, filter)
	require.NoError(t, err)
	require.True(t, ignored)
	span, ignored, err := ReadBPFTraceAsSpan(ctx, cfg, &ringbuf.Record{RawSample: record.continuation(200, reply[len(reply)-1:])}, filter)
	require.NoError(t, err)
	require.False(t, ignored)
	assert.Equal(t, "first", span.Path)
	assert.Equal(t, int64(200), span.End)

	span, ignored, err = ReadBPFTraceAsSpan(ctx, cfg, &ringbuf.Record{RawSample: record.continuation(250, legacyMongoReply(t, 12, 2, 0, 0))}, filter)
	require.NoError(t, err)
	require.False(t, ignored)
	assert.Equal(t, "next", span.Path)
	assert.Equal(t, int64(250), span.End)
}

func TestMongoLegacyDispatcherRecoversAfterLostReplyByte(t *testing.T) {
	ctx, cfg, filter := newTraceDispatcherTestContext()
	t.Cleanup(ctx.Close)
	ctx.tcpMultiplex.protocols = []tcpMultiplexProtocol{mongoLegacyProtocol}
	queries := append(legacyMongoQuery(t, 1, "shop.first", 0, bson.D{}), legacyMongoQuery(t, 2, "shop.second", 0, bson.D{})...)
	reply := legacyMongoReply(t, 11, 1, 0, 0)
	first := newTCPTestRecord(directionSend, 100, 150, queries, reply[:len(reply)-1])
	first.MongoLegacy = true
	_, ignored, err := ReadBPFTraceAsSpan(ctx, cfg, &ringbuf.Record{RawSample: first.raw()}, filter)
	require.NoError(t, err)
	require.True(t, ignored)

	// Lose the final byte of the first reply, then receive the next reply.
	_, ignored, err = ReadBPFTraceAsSpan(ctx, cfg, &ringbuf.Record{RawSample: first.continuation(250, legacyMongoReply(t, 12, 2, 0, 0))}, filter)
	require.NoError(t, err)
	require.True(t, ignored)
	key := multiplexKey(first.Pid, first.ConnInfo)
	session, ok := ctx.tcpMultiplex.sessions.Get(key)
	require.True(t, ok)
	conn := session.decoder.(*mongoLegacyConnection)
	require.True(t, conn.streams[directionRecv].broken)

	third := newTCPTestRecord(directionSend, 300, 350,
		legacyMongoQuery(t, 3, "shop.third", 0, bson.D{}), legacyMongoReply(t, 13, 3, 0, 0))
	third.MongoLegacy = true
	third.header.PreviousRecord = first.StartMonotimeNs
	span, ignored, err := ReadBPFTraceAsSpan(ctx, cfg, &ringbuf.Record{RawSample: third.raw()}, filter)
	require.NoError(t, err)
	require.False(t, ignored)
	assert.Equal(t, "third", span.Path)
	assert.Equal(t, int64(300), span.Start)
	assert.Equal(t, int64(350), span.End)
	assert.False(t, conn.streams[directionRecv].broken)
}

func TestMongoLegacyDispatcherLargeReceive(t *testing.T) {
	for _, continuation := range []bool{false, true} {
		t.Run(strconv.FormatBool(continuation), func(t *testing.T) {
			ctx, cfg, filter := newTraceDispatcherTestContext()
			t.Cleanup(ctx.Close)
			ctx.tcpMultiplex.protocols = []tcpMultiplexProtocol{mongoLegacyProtocol}
			queries := append(legacyMongoQuery(t, 1, "shop.items", 0, bson.D{}), legacyMongoQuery(t, 2, "shop.items", 0, bson.D{})...)
			largeReply := legacyMongoReply(t, 11, 1, 0, 0, bson.D{{Key: "payload", Value: strings.Repeat("x", 16*1024)}})
			var initialReply []byte
			if !continuation {
				initialReply = largeReply
			}
			record := newTCPTestRecord(directionSend, 100, 150, queries, initialReply)
			record.MongoLegacy = true
			span, ignored, err := ReadBPFTraceAsSpan(ctx, cfg, &ringbuf.Record{RawSample: record.raw()}, filter)
			require.NoError(t, err)
			if continuation {
				require.True(t, ignored)
				span, ignored, err = ReadBPFTraceAsSpan(ctx, cfg, &ringbuf.Record{RawSample: record.continuation(150, largeReply)}, filter)
				require.NoError(t, err)
			}
			require.False(t, ignored)
			assert.Equal(t, "items", span.Path)
			assert.Equal(t, int64(150), span.End)

			reply := legacyMongoReply(t, 12, 2, 0, 0)
			span, ignored, err = ReadBPFTraceAsSpan(ctx, cfg, &ringbuf.Record{RawSample: record.continuation(200, reply)}, filter)
			require.NoError(t, err)
			require.False(t, ignored)
			assert.Equal(t, "items", span.Path)
			assert.Equal(t, int64(200), span.End)
		})
	}
}

func TestMongoLegacyDispatcherShortSendRetry(t *testing.T) {
	for _, tc := range []struct {
		name          string
		acceptedBytes int
		captureRetry  bool
	}{
		{"readable retry", 35, true},
		{"uncaptured body retry", 128, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cfg, filter := newTraceDispatcherTestContext()
			t.Cleanup(ctx.Close)
			ctx.tcpMultiplex.protocols = []tcpMultiplexProtocol{mongoLegacyProtocol}
			query := legacyMongoQuery(t, 1, "shop.items", 0, bson.D{{Key: "payload", Value: strings.Repeat("x", 16*1024)}})
			acceptedBytes := tc.acceptedBytes
			first := newTCPTestRecord(directionSend, 100, 100, query[:acceptedBytes], nil)
			first.MongoLegacy = true
			_, ignored, err := ReadBPFTraceAsSpan(ctx, cfg, &ringbuf.Record{RawSample: first.raw()}, filter)
			require.NoError(t, err)
			require.True(t, ignored)

			retry := newTCPTestRecord(directionSend, 200, 250, query[acceptedBytes:], legacyMongoReply(t, 11, 1, 0, 0))
			retry.MongoLegacy = true
			if !tc.captureRetry {
				retry.Len = 0
				retry.operations[0].InlineLen = 0
			}
			retry.header.PreviousRecord = first.StartMonotimeNs
			span, ignored, err := ReadBPFTraceAsSpan(ctx, cfg, &ringbuf.Record{RawSample: retry.raw()}, filter)
			require.NoError(t, err)
			require.False(t, ignored)
			assert.Equal(t, "items", span.Path)
			assert.Equal(t, int64(100), span.Start)
			assert.Equal(t, int64(250), span.End)

			next := newTCPTestRecord(directionSend, 300, 350,
				legacyMongoQuery(t, 2, "shop.next", 0, bson.D{}), legacyMongoReply(t, 12, 2, 0, 0))
			next.MongoLegacy = true
			next.header.PreviousRecord = retry.StartMonotimeNs
			span, ignored, err = ReadBPFTraceAsSpan(ctx, cfg, &ringbuf.Record{RawSample: next.raw()}, filter)
			require.NoError(t, err)
			require.False(t, ignored)
			assert.Equal(t, "next", span.Path)
		})
	}
}

func TestMongoLegacyDispatcherLargeSplitHeader(t *testing.T) {
	const openingBytes, capturedAppendBytes = 8, 8 * 1024
	ctx, cfg, filter := newTraceDispatcherTestContext()
	t.Cleanup(ctx.Close)
	ctx.tcpMultiplex.protocols = []tcpMultiplexProtocol{mongoLegacyProtocol}
	query := legacyMongoQuery(t, 1, "shop.items", 0, bson.D{{Key: "payload", Value: strings.Repeat("x", 16*1024)}})
	first := newTCPTestRecord(directionSend, 100, 150, query, legacyMongoReply(t, 11, 1, 0, 0))
	first.MongoLegacy = true
	first.Len = openingBytes + capturedAppendBytes
	// The opening write preceded protocol recognition. Only the large append has a range.
	first.operations[0] = BpfTcpIoRangeT{
		Timestamp: 110, Len: uint32(len(query) - openingBytes), InlineOffset: openingBytes, InlineLen: uint16(len(first.Buf) - openingBytes),
	}
	span, ignored, err := ReadBPFTraceAsSpan(ctx, cfg, &ringbuf.Record{RawSample: first.raw()}, filter)
	require.NoError(t, err)
	require.False(t, ignored)
	assert.Equal(t, "items", span.Path)
	assert.Equal(t, int64(100), span.Start)
	assert.Equal(t, int64(150), span.End)

	next := newTCPTestRecord(directionSend, 200, 250,
		legacyMongoQuery(t, 2, "shop.next", 0, bson.D{}), legacyMongoReply(t, 12, 2, 0, 0))
	next.MongoLegacy = true
	next.header.PreviousRecord = first.StartMonotimeNs
	span, ignored, err = ReadBPFTraceAsSpan(ctx, cfg, &ringbuf.Record{RawSample: next.raw()}, filter)
	require.NoError(t, err)
	require.False(t, ignored)
	assert.Equal(t, "next", span.Path)
	assert.Equal(t, int64(250), span.End)
}

func TestMongoLegacyDispatcherLateHeader(t *testing.T) {
	ctx, cfg, filter := newTraceDispatcherTestContext()
	t.Cleanup(ctx.Close)
	ctx.tcpMultiplex.protocols = []tcpMultiplexProtocol{mongoLegacyProtocol}
	query := legacyMongoQuery(t, 10, "shop.items", 0, bson.D{})
	record := newTCPTestRecord(directionSend, 100, 110, query, nil)
	record.MongoLegacy = true
	// The opening I/O was unclassified; operation capture started on append.
	record.operations[0] = BpfTcpIoRangeT{
		Timestamp: 110, Len: uint32(len(query) - 13), InlineOffset: 13, InlineLen: uint16(len(query) - 13),
	}
	_, ignored, err := ReadBPFTraceAsSpan(ctx, cfg, &ringbuf.Record{RawSample: record.raw()}, filter)
	require.NoError(t, err)
	require.True(t, ignored)
	reply := legacyMongoReply(t, 11, 10, 0, 0)
	_, ignored, err = ReadBPFTraceAsSpan(ctx, cfg, &ringbuf.Record{RawSample: record.continuation(150, reply[:13])}, filter)
	require.NoError(t, err)
	require.True(t, ignored)
	span, ignored, err := ReadBPFTraceAsSpan(ctx, cfg, &ringbuf.Record{RawSample: record.continuation(200, reply[13:])}, filter)
	require.NoError(t, err)
	require.False(t, ignored)
	assert.Equal(t, "items", span.Path)
	assert.Equal(t, int64(100), span.Start)
	assert.Equal(t, int64(200), span.End)
}

func TestMongoLegacySplitOpMsgTransition(t *testing.T) {
	conn := &mongoLegacyConnection{}
	hello := legacyMongoQuery(t, 3, "admin.$cmd", 0, bson.D{{Key: "ismaster", Value: 1}})
	require.Empty(t, legacyMongoObserve(conn, directionSend, 100, hello))
	require.Empty(t, legacyMongoObserve(conn, directionRecv, 150, legacyMongoReply(t, 4, 3, 0, 0, bson.D{{Key: "ok", Value: 1.0}})))
	query := getRequestPayload(nil, 0, sectionTypeBody, nil)
	require.Empty(t, legacyMongoObserve(conn, directionSend, 200, query[:8]))
	require.Empty(t, legacyMongoObserve(conn, directionSend, 210, query[8:]))
	reply := getResponsePayload(nil, 0, sectionTypeBody, nil)
	spans := legacyMongoObserve(conn, directionRecv, 300, reply)
	require.Len(t, spans, 1)
	assert.Equal(t, "find", spans[0].Method)
	assert.Equal(t, "my_collection", spans[0].Path)
	assert.Equal(t, "my_db", spans[0].DBNamespace)
	assert.Equal(t, int64(200), spans[0].Start)
	assert.Equal(t, int64(300), spans[0].End)
}

func TestMongoLegacyPendingLimit(t *testing.T) {
	conn := &mongoLegacyConnection{}
	for id := int32(1); id <= mongoLegacyMaxPending+1; id++ {
		require.Empty(t, legacyMongoObserve(conn, directionSend, uint64(id), legacyMongoQuery(t, id, "shop.items", 0, bson.D{})))
	}
	require.Len(t, conn.requests, mongoLegacyMaxPending)
	require.Empty(t, legacyMongoObserve(conn, directionRecv, 300, legacyMongoReply(t, 200, 1, 0, 0)), "evicted request")
	require.Len(t, legacyMongoObserve(conn, directionRecv, 300, legacyMongoReply(t, 201, mongoLegacyMaxPending+1, 0, 0)), 1)
}

func TestMongoLegacyDispatcherRecordChain(t *testing.T) {
	ctx, cfg, filter := newTraceDispatcherTestContext()
	t.Cleanup(ctx.Close)
	ctx.tcpMultiplex.protocols = []tcpMultiplexProtocol{mongoLegacyProtocol}
	dispatch := func(raw []byte) (request.Span, bool) {
		t.Helper()
		span, ignored, err := ReadBPFTraceAsSpan(ctx, cfg, &ringbuf.Record{RawSample: raw}, filter)
		require.NoError(t, err)
		return span, ignored
	}
	one := newTCPTestRecord(directionSend, 100, 101, legacyMongoQuery(t, 1, "shop.one", 0, bson.D{}), nil)
	one.MongoLegacy = true
	_, ignored := dispatch(one.raw())
	require.True(t, ignored)
	two := newTCPTestRecord(directionSend, 200, 201, legacyMongoQuery(t, 2, "shop.two", 0, bson.D{}), nil)
	two.MongoLegacy, two.header.PreviousRecord = true, 100
	_, ignored = dispatch(two.raw())
	require.True(t, ignored)
	for _, id := range []int32{2, 1} {
		span, ignored := dispatch(two.continuation(300, legacyMongoReply(t, id+10, id, 0, 0)))
		require.False(t, ignored)
		assert.Equal(t, int64(id)*100, span.Start)
		assert.Equal(t, int64(300), span.End)
	}

	// A complete OP_MSG header switches the kernel back to the ordinary path.
	modern := newTCPTestRecord(directionSend, 400, 500, getRequestPayload(nil, 0, sectionTypeBody, nil), getResponsePayload(nil, 0, sectionTypeBody, nil))
	modern.Flags = EventTypeTCP
	span, ignored := dispatch(modern.raw())
	require.False(t, ignored)
	assert.Equal(t, "find", span.Method)
	assert.Equal(t, "my_collection", span.Path)
	assert.Equal(t, int64(400), span.Start)
	assert.Equal(t, int64(500), span.End)
}

func TestMongoLegacyHeaderMessageSizeLimit(t *testing.T) {
	for _, opcode := range []int32{mongoOpQuery, mongoOpReply, opMsg} {
		t.Run(strconv.Itoa(int(opcode)), func(t *testing.T) {
			for _, tc := range []struct {
				name  string
				size  int32
				valid bool
			}{
				{"below default", 47_999_999, true},
				{"at default", 48_000_000, true},
				{"above default", 48_000_001, false},
				{"old binary megabyte bound", 50_331_648, false},
			} {
				t.Run(tc.name, func(t *testing.T) {
					header := legacyMongoInts(tc.size, 1, 0, opcode)
					_, err := mongoLegacyHeader(header)
					if tc.valid {
						require.NoError(t, err)
					} else {
						require.ErrorIs(t, err, errMongoLegacyFrame)
					}
				})
			}
		})
	}
}

func TestMongoLegacyMalformedFrames(t *testing.T) {
	valid := legacyMongoQuery(t, 1, "shop.items", 0, bson.D{})
	for _, offset := range []int{0, 12, 16, 20} {
		wire := append([]byte(nil), valid...)
		binary.LittleEndian.PutUint32(wire[offset:], 0xffffffff)
		h, err := mongoLegacyHeader(wire)
		if err == nil {
			_, err = parseMongoLegacyRequest(h, wire[16:])
		}
		require.Error(t, err, "offset %d", offset)
	}
	for _, count := range []int32{-1, 1, 1000000} {
		wire := legacyMongoWire(2007, 1, 0, legacyMongoInts(0, count))
		h, err := mongoLegacyHeader(wire)
		require.NoError(t, err)
		_, err = parseMongoLegacyRequest(h, wire[16:])
		require.Error(t, err)
	}
}

func FuzzMongoLegacyStream(f *testing.F) {
	f.Add(legacyMongoQuery(f, 1, "shop.items", 0, bson.D{}), uint8(7), uint16(0))
	f.Add(legacyMongoReply(f, 2, 1, 0, 0), uint8(16), uint16(0))
	f.Add(legacyMongoWire(2007, 1, 0, legacyMongoInts(0, 1, 42, 0)), uint8(1), uint16(0))
	f.Fuzz(func(t *testing.T, wire []byte, split uint8, missing uint16) {
		if len(wire) > 8192 {
			return
		}
		conn := &mongoLegacyConnection{}
		cut := min(int(split), len(wire))
		legacyMongoObserve(conn, directionSend, 100, wire[:cut])
		spans := conn.observe(&TCPRequestInfo{}, tcpOperation{
			data: largebuf.NewLargeBufferFrom(wire[cut:]).NewReader(), length: len(wire) - cut + int(missing), observed: 200, direction: directionSend,
		})
		spans = append(spans, legacyMongoObserve(conn, directionRecv, 300, wire)...)
		for _, span := range spans {
			require.GreaterOrEqual(t, span.End, span.Start)
			require.NotEmpty(t, span.Method)
		}
		for _, s := range conn.streams {
			require.LessOrEqual(t, len(s.prefix), mongoLegacyPrefixLimit)
		}
		require.LessOrEqual(t, len(conn.requests), mongoLegacyMaxPending)
	})
}
