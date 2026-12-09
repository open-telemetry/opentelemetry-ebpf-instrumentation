// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon // import "go.opentelemetry.io/obi/pkg/ebpf/common"

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
	"unicode/utf8"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/x/mongo/driver/wiremessage"
)

const (
	mongoOpReply       = 1
	mongoOpUpdate      = 2001
	mongoOpInsert      = 2002
	mongoOpQuery       = 2004
	mongoOpGetMore     = 2005
	mongoOpDelete      = 2006
	mongoOpKillCursors = 2007

	// Use the documented maxMessageSizeBytes default as a fixed framing bound.
	// https://www.mongodb.com/docs/manual/reference/command/hello/#mongodb-data-hello.maxMessageSizeBytes
	mongoMaxMessageSize = 48_000_000
	mongoQueryExhaust   = uint32(wiremessage.Exhaust)
	mongoCursorNotFound = 1
	mongoQueryFailure   = 2
)

// OP_QUERY reserves bit 0 and bits 8–31; senders must leave them zero.
// https://www.mongodb.com/docs/manual/legacy-opcodes/#op_query
const mongoQueryAllowedFlags = uint32(wiremessage.TailableCursor | wiremessage.SecondaryOK |
	wiremessage.OplogReplay | wiremessage.NoCursorTimeout | wiremessage.AwaitData |
	wiremessage.Exhaust | wiremessage.Partial)

// Wire fields: https://www.mongodb.com/docs/manual/legacy-opcodes/
const (
	mongoReservedSize          = int32Size
	mongoFlagsSize             = int32Size
	mongoCursorIDSize          = 8
	mongoStartingFromSize      = int32Size
	mongoNumberReturnedSize    = int32Size
	mongoNumberToSkipSize      = int32Size
	mongoNumberToReturnSize    = int32Size
	mongoNumberOfCursorIDsSize = int32Size
	mongoMinNamespaceSize      = len("a.b\x00")
	mongoMinDocumentSize       = int32Size + len("\x00")

	mongoReplyBodySize = mongoFlagsSize + mongoCursorIDSize + mongoStartingFromSize + mongoNumberReturnedSize
)

var errMongoLegacyFrame = errors.New("invalid legacy MongoDB frame")

type mongoLegacyRequest struct {
	info    mongoSpanInfo
	command bool
	noreply bool
	exhaust bool
}

func mongoLegacyHeader(buf []byte) (msgHeader, error) {
	if len(buf) < msgHeaderSize {
		return msgHeader{}, errMongoLegacyFrame
	}
	h := msgHeader{
		MessageLength: int32(binary.LittleEndian.Uint32(buf)),
		RequestID:     int32(binary.LittleEndian.Uint32(buf[4:])),
		ResponseTo:    int32(binary.LittleEndian.Uint32(buf[8:])),
		OpCode:        int32(binary.LittleEndian.Uint32(buf[12:])),
	}
	minimum := msgHeaderSize
	switch h.OpCode {
	case mongoOpReply:
		minimum += mongoReplyBodySize
	case mongoOpUpdate:
		minimum += mongoReservedSize + mongoMinNamespaceSize + mongoFlagsSize + 2*mongoMinDocumentSize
	case mongoOpInsert:
		minimum += mongoFlagsSize + mongoMinNamespaceSize + mongoMinDocumentSize
	case mongoOpQuery:
		minimum += mongoFlagsSize + mongoMinNamespaceSize + mongoNumberToSkipSize + mongoNumberToReturnSize + mongoMinDocumentSize
	case mongoOpGetMore:
		minimum += mongoReservedSize + mongoMinNamespaceSize + mongoNumberToReturnSize + mongoCursorIDSize
	case mongoOpDelete:
		minimum += mongoReservedSize + mongoMinNamespaceSize + mongoFlagsSize + mongoMinDocumentSize
	case mongoOpKillCursors:
		minimum += mongoReservedSize + mongoNumberOfCursorIDsSize
	case opMsg:
		minimum = minOpMsgSize
	default:
		return msgHeader{}, errMongoUnsupportedOpCode
	}
	if int(h.MessageLength) < minimum || h.MessageLength > mongoMaxMessageSize || h.OpCode != mongoOpReply && h.OpCode != opMsg && h.ResponseTo != 0 {
		return msgHeader{}, errMongoLegacyFrame
	}
	return h, nil
}

func mongoLegacyNamespace(buf []byte) (string, string, int, error) {
	end := bytes.IndexByte(buf, 0)
	if end < 0 || !utf8.Valid(buf[:end]) {
		return "", "", 0, errMongoLegacyFrame
	}
	db, collection, ok := strings.Cut(string(buf[:end]), ".")
	if !ok || db == "" || collection == "" {
		return "", "", 0, errMongoLegacyFrame
	}
	return db, collection, end + 1, nil
}

// wireLen includes any uncaptured suffix; only complete leading BSON elements
// are decoded when the capture budget cuts through a document.
func mongoLegacyDocument(buf []byte, wireLen int) (bson.D, int, error) {
	if len(buf) < int32Size {
		return nil, 0, errMongoLegacyFrame
	}
	size := int(int32(binary.LittleEndian.Uint32(buf)))
	if size < int32Size+1 || size > wireLen {
		return nil, 0, errMongoLegacyFrame
	}
	if size > len(buf) {
		return parseLeadingElements(buf[int32Size:]), size, nil
	}
	var doc bson.D
	if err := bson.Unmarshal(buf[:size], &doc); err != nil {
		return nil, 0, errMongoLegacyFrame
	}
	return doc, size, nil
}

func mongoLegacyDocuments(buf []byte, wireLen, count int) error {
	for wireLen > 0 && count != 0 {
		if len(buf) < int32Size {
			if wireLen < int32Size+1 || count > wireLen/(int32Size+1) {
				return errMongoLegacyFrame
			}
			return nil
		}
		_, size, err := mongoLegacyDocument(buf, wireLen)
		if err != nil {
			return err
		}
		wireLen -= size
		count--
		buf = buf[min(size, len(buf)):]
	}
	if wireLen != 0 || count > 0 {
		return errMongoLegacyFrame
	}
	return nil
}

func parseMongoLegacyRequest(h msgHeader, body []byte) (mongoLegacyRequest, error) {
	r := mongoLegacyRequest{info: mongoSpanInfo{Success: true}}
	if h.OpCode == opMsg {
		return mongoLegacyOpMsgRequest(h, body)
	}
	if len(body) < int32Size {
		return r, errMongoLegacyFrame
	}
	flags := binary.LittleEndian.Uint32(body)
	wireLen := int(h.MessageLength) - msgHeaderSize
	if h.OpCode == mongoOpKillCursors {
		if flags != 0 || len(body) < 2*int32Size {
			return r, errMongoLegacyFrame
		}
		count := int(int32(binary.LittleEndian.Uint32(body[int32Size:])))
		if count < 0 || count != (wireLen-2*int32Size)/8 || (wireLen-2*int32Size)%8 != 0 {
			return r, errMongoLegacyFrame
		}
		r.info.OpName, r.noreply = "killCursors", true
		return r, nil
	}
	db, collection, n, err := mongoLegacyNamespace(body[int32Size:])
	if err != nil {
		return r, err
	}
	r.info.DB, r.info.Collection = db, collection
	offset := int32Size + n
	if offset > wireLen {
		return r, errMongoLegacyFrame
	}
	remaining := body[offset:]
	switch h.OpCode {
	case mongoOpQuery:
		if flags&^mongoQueryAllowedFlags != 0 || len(remaining) < 2*int32Size {
			return r, errMongoLegacyFrame
		}
		r.exhaust = flags&mongoQueryExhaust != 0
		offset += 2 * int32Size
		doc, size, err := mongoLegacyDocument(body[offset:], wireLen-offset)
		if err != nil {
			return r, err
		}
		if wireLen-offset-size != 0 {
			selector := body[min(offset+size, len(body)):]
			if err := mongoLegacyDocuments(selector, wireLen-offset-size, 1); err != nil {
				return r, err
			}
		}
		r.info.OpName = commFind
		if collection == "$cmd" {
			return mongoLegacyCommand(r, doc)
		}
	case mongoOpInsert:
		if flags & ^uint32(1) != 0 || wireLen == offset {
			return r, errMongoLegacyFrame
		}
		if err := mongoLegacyDocuments(remaining, wireLen-offset, -1); err != nil {
			return r, err
		}
		r.info.OpName, r.noreply = commInsert, true
	case mongoOpUpdate, mongoOpDelete:
		if flags != 0 || len(remaining) < int32Size {
			return r, errMongoLegacyFrame
		}
		opFlags := binary.LittleEndian.Uint32(remaining)
		allowed, count := uint32(3), 2
		r.info.OpName = commUpdate
		if h.OpCode == mongoOpDelete {
			allowed, count = 1, 1
			r.info.OpName = commDelete
		}
		if opFlags & ^allowed != 0 {
			return r, errMongoLegacyFrame
		}
		offset += int32Size
		if err := mongoLegacyDocuments(body[offset:], wireLen-offset, count); err != nil {
			return r, err
		}
		r.noreply = true
	case mongoOpGetMore:
		if flags != 0 || wireLen-offset != int32Size+8 || len(remaining) < int32Size+8 {
			return r, errMongoLegacyFrame
		}
		r.info.OpName = "getMore"
	default:
		return r, errMongoUnsupportedOpCode
	}
	return r, nil
}

func mongoLegacyCommand(r mongoLegacyRequest, doc bson.D) (mongoLegacyRequest, error) {
	if len(doc) > 0 && (doc[0].Key == "$query" || doc[0].Key == "query") {
		var valid bool
		doc, valid = doc[0].Value.(bson.D)
		if !valid {
			return r, errMongoLegacyFrame
		}
	}
	if len(doc) == 0 {
		return r, errMongoLegacyFrame
	}
	if doc[0].Key == "ismaster" {
		return r, errMongoHeartbeatIgnored
	}
	op, collection, err := parseFirstField(doc[0])
	if err != nil {
		return r, err
	}
	switch op {
	case "getMore":
		collection, _ = findStringInBson(doc, "collection")
	case "killCursors":
		collection, _ = doc[0].Value.(string)
	}
	r.info.OpName, r.info.Collection, r.command = op, collection, true
	return r, nil
}

func parseMongoLegacyReply(h msgHeader, body []byte, req mongoLegacyRequest) (mongoSpanInfo, int64, error) {
	info := req.info
	if len(body) < mongoReplyBodySize {
		return info, 0, errMongoLegacyFrame
	}
	flags := binary.LittleEndian.Uint32(body)
	cursor := int64(binary.LittleEndian.Uint64(body[4:]))
	startingFrom := int32(binary.LittleEndian.Uint32(body[12:]))
	count := int(int32(binary.LittleEndian.Uint32(body[16:])))
	wireLen := int(h.MessageLength) - msgHeaderSize - mongoReplyBodySize
	if startingFrom < 0 || count < 0 || count > wireLen/5 || count == 0 && wireLen != 0 {
		return info, 0, errMongoLegacyFrame
	}
	if flags&mongoCursorNotFound != 0 {
		if count != 0 {
			return info, 0, errMongoLegacyFrame
		}
		info.Success, info.ErrorCodeName = false, "CursorNotFound"
		return info, cursor, nil
	}
	if !req.command && flags&mongoQueryFailure == 0 {
		if err := mongoLegacyDocuments(body[mongoReplyBodySize:], wireLen, count); err != nil {
			return info, 0, err
		}
		return info, cursor, nil
	}
	if count != 1 {
		return info, 0, errMongoLegacyFrame
	}
	doc, size, err := mongoLegacyDocument(body[mongoReplyBodySize:], wireLen)
	if err != nil || size != wireLen {
		return info, 0, errMongoLegacyFrame
	}
	info, err = mongoLegacyCommandStatus(info, doc, flags&mongoQueryFailure != 0)
	return info, cursor, err
}

func mongoLegacyCommandStatus(info mongoSpanInfo, doc bson.D, queryFailure bool) (mongoSpanInfo, error) {
	if queryFailure {
		info.Success, info.ErrorCodeName = false, "QueryFailure"
	} else {
		ok, found := mongoLegacyOK(doc)
		if !found {
			return info, errMongoNoOkField
		}
		info.Success = ok
	}
	if info.Success && strings.EqualFold(info.OpName, "getLastError") {
		if message, _ := findStringInBson(doc, "err"); message != "" {
			info.Success, info.Error = false, message
		}
	}
	if !info.Success {
		if message, ok := findStringInBson(doc, "$err"); ok {
			info.Error = message
		} else if message, ok := findStringInBson(doc, "errmsg"); ok {
			info.Error = message
		}
		info.ErrorCode, _ = findIntInBson(doc, "code")
		if name, ok := findStringInBson(doc, "codeName"); ok {
			info.ErrorCodeName = name
		}
		if isSecuritySensitive(info.OpName) {
			info.Error = ""
		}
	}
	return info, nil
}

// A driver can switch from a legacy handshake to OP_MSG with the new header
// split across writes. Keep that transition in the established stream decoder.
func mongoLegacyOpMsgRequest(h msgHeader, body []byte) (mongoLegacyRequest, error) {
	wire := make([]byte, msgHeaderSize, msgHeaderSize+len(body))
	wire = append(wire, body...)
	value, _, err := parseOpMessage(wire, 0, false, nil, len(wire) < int(h.MessageLength))
	if err != nil {
		return mongoLegacyRequest{}, err
	}
	info, err := getMongoInfo(value)
	if err != nil {
		return mongoLegacyRequest{}, err
	}
	return mongoLegacyRequest{
		info: *info, command: true, noreply: value.Flags&flagMoreToCome != 0, exhaust: value.Flags&flagExhaustAllowed != 0,
	}, nil
}

func mongoLegacyOK(doc bson.D) (bool, bool) {
	value, ok := findInBson(doc, "ok")
	if !ok {
		return false, false
	}
	switch v := value.(type) {
	case float64:
		return v == 1, true
	case int32:
		return v == 1, true
	case int64:
		return v == 1, true
	default:
		return false, false
	}
}
