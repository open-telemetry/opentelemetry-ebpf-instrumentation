// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
	"unsafe"

	"github.com/hashicorp/golang-lru/v2/expirable"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/v2/bson"

	"go.opentelemetry.io/obi/pkg/ebpf/ringbuf"
)

var requests = expirable.NewLRU[MongoRequestKey, *MongoRequestValue](1000, nil, 0)

const (
	StartTime     = 1000
	EndTime       = 2000
	MessageLength = 65
	PreBodyLength = 21 // 16 for header + 5 for flags and section type
	RequestID     = 1
)

func getConnInfo() BpfConnectionInfoT {
	return BpfConnectionInfoT{
		S_addr: [16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 168, 0, 1},
		D_addr: [16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 8, 8, 8, 8},
		S_port: 27017,
		D_port: 27017,
	}
}

var (
	defaultRequestData  = bson.D{bson.E{Key: commFind, Value: "my_collection"}, bson.E{Key: "$db", Value: "my_db"}}
	defaultResponseData = bson.D{bson.E{Key: "ok", Value: 1.0}}
)

func getRequestPayload(hdr *msgHeader, flags uint32, section SectionType, body *bson.D) []byte {
	if body == nil {
		body = &defaultRequestData
	}
	bsonBytes, _ := bson.Marshal(*body)
	if hdr == nil {
		hdr = &msgHeader{
			MessageLength: PreBodyLength + int32(len(bsonBytes)),
			RequestID:     RequestID,
			ResponseTo:    0,
			OpCode:        opMsg,
		}
	}
	byteBuffer := new(bytes.Buffer)
	_ = binary.Write(byteBuffer, binary.LittleEndian, hdr)
	_ = binary.Write(byteBuffer, binary.LittleEndian, flags) // empty flags
	_ = binary.Write(byteBuffer, binary.LittleEndian, section)
	_ = binary.Write(byteBuffer, binary.LittleEndian, bsonBytes)
	return byteBuffer.Bytes()
}

func getResponsePayload(hdr *msgHeader, flags uint32, section SectionType, data *bson.D) []byte {
	if data == nil {
		data = &defaultResponseData
	}
	bsonBytes, _ := bson.Marshal(*data)
	if hdr == nil {
		hdr = &msgHeader{
			MessageLength: PreBodyLength + int32(len(bsonBytes)),
			RequestID:     RequestID + 1,
			ResponseTo:    RequestID,
			OpCode:        opMsg,
		}
	}
	byteBuffer := new(bytes.Buffer)
	_ = binary.Write(byteBuffer, binary.LittleEndian, hdr)
	_ = binary.Write(byteBuffer, binary.LittleEndian, flags) // empty flags
	_ = binary.Write(byteBuffer, binary.LittleEndian, section)
	_ = binary.Write(byteBuffer, binary.LittleEndian, bsonBytes)
	return byteBuffer.Bytes()
}

func TestProcessMongoEventFailIfPayloadShorterThenHeader(t *testing.T) {
	defer requests.Purge()
	connInfo := getConnInfo()
	_, _, err := ProcessMongoEvent([]uint8{0x00, 0x00, 0x00, 0x00}, StartTime, EndTime, connInfo, requests)
	assert.Error(t, err, "Expected error for short buffer")
}

func TestProcessMongoEventFailIfHdrMessageLengthLessThenHeaderLength(t *testing.T) {
	defer requests.Purge()
	connInfo := getConnInfo()
	shortHdr := msgHeader{
		MessageLength: 3,
		RequestID:     RequestID,
		ResponseTo:    0,
		OpCode:        opMsg,
	}
	payload := getRequestPayload(&shortHdr, 0, sectionTypeBody, nil)
	_, _, err := ProcessMongoEvent(payload, StartTime, EndTime, connInfo, requests)
	assert.Error(t, err, "Expected error for message length less than header length")
}

func TestProcessMongoEventFailOnUnknownOp(t *testing.T) {
	defer requests.Purge()
	connInfo := getConnInfo()
	invalidOpHdr := msgHeader{
		MessageLength: MessageLength,
		RequestID:     RequestID,
		ResponseTo:    0,
		OpCode:        42,
	}
	payload := getRequestPayload(&invalidOpHdr, 0, sectionTypeBody, nil)
	_, _, err := ProcessMongoEvent(payload, StartTime, EndTime, connInfo, requests)
	assert.Error(t, err, "Expected error for unknown opcode")
}

func TestProcessMongoEventFailOnInvalidFlags(t *testing.T) {
	defer requests.Purge()
	connInfo := getConnInfo()
	payload := getRequestPayload(nil, 0|0x08, sectionTypeBody, nil)
	_, _, err := ProcessMongoEvent(payload, StartTime, EndTime, connInfo, requests)
	assert.Error(t, err, "Expected error for invalid flags")
}

func TestProcessMongoEventFailOnInvalidSectionType(t *testing.T) {
	defer requests.Purge()
	connInfo := getConnInfo()
	payload := getRequestPayload(nil, 0|0x08, 6, nil)
	_, _, err := ProcessMongoEvent(payload, StartTime, EndTime, connInfo, requests)
	assert.Error(t, err, "Expected error for invalid section type")
}

func TestProcessMongoEventFailIfResponseHasNoMatchingRequest(t *testing.T) {
	defer requests.Purge()
	connInfo := getConnInfo()
	payload := getResponsePayload(nil, 0, sectionTypeBody, nil)
	_, _, err := ProcessMongoEvent(payload, StartTime, EndTime, connInfo, requests)
	assert.Error(t, err, "Expected error response without matching request")
}

func TestProcessMongoEventFailIfResponseToDoesNotMatchRequest(t *testing.T) {
	defer requests.Purge()
	connInfo := getConnInfo()
	requestPayload := getRequestPayload(nil, 0, sectionTypeBody, nil)
	_, moreToCome, err := ProcessMongoEvent(requestPayload, StartTime, EndTime, connInfo, requests)
	require.NoError(t, err, "Expected no error for valid MongoDB event")
	assert.True(t, moreToCome)
	response := bson.D{bson.E{Key: "ok", Value: 1.0}}
	responsePayload := getResponsePayload(&msgHeader{
		MessageLength: PreBodyLength + int32(len(response)),
		RequestID:     RequestID + 1,
		ResponseTo:    RequestID + 5,
		OpCode:        opMsg,
	}, 0, sectionTypeBody, &response)
	// send the same request again, the connection should be expecting a response
	_, _, err = ProcessMongoEvent(responsePayload, StartTime, EndTime, connInfo, requests)
	assert.Error(t, err, "Expected error, responseTo does not match request ID")
}

func TestProcessMongoEventFailNoAdditionalRequestIfNoMoreToComeInRequest(t *testing.T) {
	defer requests.Purge()
	connInfo := getConnInfo()
	payload := getRequestPayload(nil, 0, sectionTypeBody, nil)
	_, moreToCome, err := ProcessMongoEvent(payload, StartTime, EndTime, connInfo, requests)
	require.NoError(t, err, "Expected no error for valid MongoDB event")
	assert.True(t, moreToCome)

	// send the same request again, the connection should be expecting a response
	_, _, err = ProcessMongoEvent(payload, StartTime, EndTime, connInfo, requests)
	assert.Error(t, err, "Expected error when not expecting more request data but receiving it")
}

func TestProcessMongoEventFailExpectsMoreRequestToComeButGotResponse(t *testing.T) {
	defer requests.Purge()
	connInfo := getConnInfo()
	requestPayload := getRequestPayload(nil, 0|flagMoreToCome, sectionTypeBody, nil)
	_, moreToCome, err := ProcessMongoEvent(requestPayload, StartTime, EndTime, connInfo, requests)
	require.NoError(t, err, "Expected no error for valid MongoDB event")
	assert.True(t, moreToCome)

	responsePayload := getResponsePayload(nil, 0, sectionTypeBody, nil)
	// send the same request again, the connection should be expecting a response
	_, _, err = ProcessMongoEvent(responsePayload, StartTime, EndTime, connInfo, requests)
	assert.Error(t, err, "Expected error when not expecting more request data but receiving it")
}

func TestProcessMongoEventFailIfMultiResponseSentButNoExhaustAllowed(t *testing.T) {
	defer requests.Purge()
	connInfo := getConnInfo()
	requestPayload := getRequestPayload(nil, 0, sectionTypeBody, nil)
	_, moreToCome, err := ProcessMongoEvent(requestPayload, StartTime, EndTime, connInfo, requests)
	require.NoError(t, err, "Expected no error for valid MongoDB event")
	assert.True(t, moreToCome)

	responsePayload := getResponsePayload(nil, 0|flagMoreToCome, sectionTypeBody, nil)
	_, _, err = ProcessMongoEvent(responsePayload, StartTime, EndTime, connInfo, requests)
	assert.Error(t, err, "Expected error if multi-response sent but no exhaust allowed")
}

func TestProcessMongoEventFailSendRequestAfterResponse(t *testing.T) {
	defer requests.Purge()
	connInfo := getConnInfo()
	requestPayload := getRequestPayload(nil, 0|flagExhaustAllowed, sectionTypeBody, nil)
	_, moreToCome, err := ProcessMongoEvent(requestPayload, StartTime, EndTime, connInfo, requests)
	require.NoError(t, err, "Expected no error for valid MongoDB event")
	assert.True(t, moreToCome)

	responsePayload := getResponsePayload(nil, 0|flagMoreToCome, sectionTypeBody, nil)
	_, moreToCome, err = ProcessMongoEvent(responsePayload, StartTime, EndTime, connInfo, requests)
	require.NoError(t, err, "Expected no error for valid MongoDB event")
	assert.True(t, moreToCome)
	// send the same request again, the connection should be expecting a response
	_, _, err = ProcessMongoEvent(requestPayload, StartTime, EndTime, connInfo, requests)
	assert.Error(t, err, "Expected error when sending request after response")
}

func TestProcessMongoEventSuccessParsingSingleRequestResponse(t *testing.T) {
	defer requests.Purge()
	connInfo := getConnInfo()
	requestPayload := getRequestPayload(nil, 0, sectionTypeBody, nil)
	_, moreToCome, err := ProcessMongoEvent(requestPayload, StartTime, EndTime, connInfo, requests)
	require.NoError(t, err, "Expected no error for valid MongoDB event")
	assert.True(t, moreToCome)

	responsePayload := getResponsePayload(nil, 0, sectionTypeBody, nil)
	// send the same request again, the connection should be expecting a response
	mongoRequestValue, moreToCome, err := ProcessMongoEvent(responsePayload, StartTime, EndTime, connInfo, requests)
	require.NoError(t, err, "Expected no error for valid MongoDB event")
	assert.False(t, moreToCome, "Expected no more data to come after response")
	assert.NotNil(t, mongoRequestValue, "Expected MongoRequestValue to be returned")
	assert.Len(t, mongoRequestValue.RequestSections, 1, "Expected one request section")
	firstRequestSection := mongoRequestValue.RequestSections[0]
	assert.Equal(t, sectionTypeBody, firstRequestSection.Type, "Expected first section type to be sectionTypeBody")
	assert.Equal(t, defaultRequestData, firstRequestSection.Body, "Expected first section body to match request data")
	assert.Len(t, mongoRequestValue.ResponseSections, 1, "Expected one response section")
	firstResponseSection := mongoRequestValue.ResponseSections[0]
	assert.Equal(t, sectionTypeBody, firstResponseSection.Type, "Expected first section type to be sectionTypeBody")
	assert.Equal(t, defaultResponseData, firstResponseSection.Body, "Expected first section body to match request data")
}

func TestProcessMongoEventSuccessParsingMultiRequestSingleResponse(t *testing.T) {
	defer requests.Purge()
	connInfo := getConnInfo()
	insertComm := bson.D{bson.E{Key: commInsert, Value: "my_collection"}, bson.E{Key: "$db", Value: "my_db"}}
	requestPayload := getRequestPayload(nil, 0|flagMoreToCome, sectionTypeBody, &insertComm)
	_, moreToCome, err := ProcessMongoEvent(requestPayload, StartTime, EndTime, connInfo, requests)
	require.NoError(t, err, "Expected no error for valid MongoDB event")
	assert.True(t, moreToCome)
	data := bson.D{bson.E{Key: "Name", Value: "Alice"}}
	dataRequestPayload := getRequestPayload(nil, 0, sectionTypeDocumentSequence, &data)
	_, moreToCome, err = ProcessMongoEvent(dataRequestPayload, StartTime, EndTime, connInfo, requests)
	require.NoError(t, err, "Expected no error for valid MongoDB event")
	assert.True(t, moreToCome)

	responsePayload := getResponsePayload(nil, 0, sectionTypeBody, nil)
	// send the same request again, the connection should be expecting a response
	mongoRequestValue, moreToCome, err := ProcessMongoEvent(responsePayload, StartTime, EndTime, connInfo, requests)
	require.NoError(t, err, "Expected no error for valid MongoDB event")
	assert.False(t, moreToCome, "Expected no more data to come after response")
	assert.NotNil(t, mongoRequestValue, "Expected MongoRequestValue to be returned")

	assert.Len(t, mongoRequestValue.RequestSections, 2, "Expected one request section")

	firstRequestSection := mongoRequestValue.RequestSections[0]
	assert.Equal(t, sectionTypeBody, firstRequestSection.Type, "Expected first section type to be sectionTypeBody")
	assert.Equal(t, insertComm, firstRequestSection.Body, "Expected first section body to match request data")

	secondRequestSection := mongoRequestValue.RequestSections[1]
	assert.Equal(t, sectionTypeDocumentSequence, secondRequestSection.Type, "Expected first section type to be sectionTypeBody")

	assert.Len(t, mongoRequestValue.ResponseSections, 1, "Expected one response section")
	firstResponseSection := mongoRequestValue.ResponseSections[0]
	assert.Equal(t, sectionTypeBody, firstResponseSection.Type, "Expected first section type to be sectionTypeBody")
	assert.Equal(t, defaultResponseData, firstResponseSection.Body, "Expected first section body to match request data")
}

func TestProcessMongoEventSuccessParsingSingleRequestMultiResponse(t *testing.T) {
	defer requests.Purge()
	connInfo := getConnInfo()
	requestPayload := getRequestPayload(nil, 0|flagExhaustAllowed, sectionTypeBody, nil)
	_, moreToCome, err := ProcessMongoEvent(requestPayload, StartTime, EndTime, connInfo, requests)
	require.NoError(t, err, "Expected no error for valid MongoDB event")
	assert.True(t, moreToCome)

	responsePayload := getResponsePayload(nil, 0|flagMoreToCome, sectionTypeBody, nil)
	// send the same request again, the connection should be expecting a response
	_, moreToCome, err = ProcessMongoEvent(responsePayload, StartTime, EndTime, connInfo, requests)
	require.NoError(t, err, "Expected no error for valid MongoDB event")
	assert.True(t, moreToCome, "Expected no more data to come after response")

	data := bson.D{bson.E{Key: "Name", Value: "Alice"}}
	dataRequestPayload := getResponsePayload(nil, 0, sectionTypeDocumentSequence, &data)
	mongoRequestValue, moreToCome, err := ProcessMongoEvent(dataRequestPayload, StartTime, EndTime, connInfo, requests)
	require.NoError(t, err, "Expected no error for valid MongoDB event")
	assert.False(t, moreToCome)
	assert.NotNil(t, mongoRequestValue, "Expected MongoRequestValue to be returned")

	assert.Len(t, mongoRequestValue.RequestSections, 1, "Expected one request section")
	requestSection := mongoRequestValue.RequestSections[0]
	assert.Equal(t, sectionTypeBody, requestSection.Type, "Expected first section type to be sectionTypeBody")
	assert.Equal(t, defaultRequestData, requestSection.Body, "Expected first section body to match request data")

	assert.Len(t, mongoRequestValue.ResponseSections, 2, "Expected one response section")

	firstResponseSection := mongoRequestValue.ResponseSections[0]
	assert.Equal(t, sectionTypeBody, firstResponseSection.Type, "Expected first section type to be sectionTypeBody")
	assert.Equal(t, defaultResponseData, firstResponseSection.Body, "Expected first section body to match request data")
	secondResponseSection := mongoRequestValue.ResponseSections[1]
	assert.Equal(t, sectionTypeDocumentSequence, secondResponseSection.Type, "Expected first section type to be sectionTypeBody")
}

func TestProcessMongoEventSuccessWhenResponseOnlyContainsHeader(t *testing.T) {
	defer requests.Purge()
	connInfo := getConnInfo()
	requestPayload := getRequestPayload(nil, 0, sectionTypeBody, nil)
	_, moreToCome, err := ProcessMongoEvent(requestPayload, StartTime, EndTime, connInfo, requests)
	require.NoError(t, err, "Expected no error for valid MongoDB event")
	assert.True(t, moreToCome)

	hdr := &msgHeader{
		MessageLength: PreBodyLength + 50,
		RequestID:     RequestID + 1,
		ResponseTo:    RequestID,
		OpCode:        opMsg,
	}
	// includes only header, no body
	byteBuffer := new(bytes.Buffer)
	_ = binary.Write(byteBuffer, binary.LittleEndian, hdr)

	// send the same request again, the connection should be expecting a response
	mongoRequestValue, moreToCome, err := ProcessMongoEvent(byteBuffer.Bytes(), StartTime, EndTime, connInfo, requests)
	require.NoError(t, err, "Expected no error for valid MongoDB event")
	assert.False(t, moreToCome, "Expected no more data to come after response")
	assert.NotNil(t, mongoRequestValue, "Expected MongoRequestValue to be returned")
	assert.Len(t, mongoRequestValue.RequestSections, 1, "Expected one request section")
	firstRequestSection := mongoRequestValue.RequestSections[0]
	assert.Equal(t, sectionTypeBody, firstRequestSection.Type, "Expected first section type to be sectionTypeBody")
	assert.Equal(t, defaultRequestData, firstRequestSection.Body, "Expected first section body to match request data")
	assert.Empty(t, mongoRequestValue.ResponseSections, "Expected zero response section")
}

func TestProcessMongoEventSuccessWhenCannotParseBsonInRequest(t *testing.T) {
	defer requests.Purge()
	connInfo := getConnInfo()
	bsonBytes, _ := bson.Marshal(defaultRequestData)
	hdr := msgHeader{
		MessageLength: PreBodyLength + int32(len(bsonBytes)),
		RequestID:     RequestID,
		ResponseTo:    0,
		OpCode:        opMsg,
	}
	byteBuffer := new(bytes.Buffer)
	_ = binary.Write(byteBuffer, binary.LittleEndian, hdr)
	_ = binary.Write(byteBuffer, binary.LittleEndian, int32(0))
	_ = binary.Write(byteBuffer, binary.LittleEndian, sectionTypeBody)
	_ = binary.Write(byteBuffer, binary.LittleEndian, bsonBytes[:len(bsonBytes)-4]) // truncate last bytes to make it invalid BSON
	requestPayload := byteBuffer.Bytes()
	_, moreToCome, err := ProcessMongoEvent(requestPayload, StartTime, EndTime, connInfo, requests)
	require.NoError(t, err, "Expected no error for valid MongoDB event")
	assert.True(t, moreToCome)

	responsePayload := getResponsePayload(nil, 0, sectionTypeBody, nil)
	// send the same request again, the connection should be expecting a response
	mongoRequestValue, moreToCome, err := ProcessMongoEvent(responsePayload, StartTime, EndTime, connInfo, requests)
	require.NoError(t, err, "Expected no error for valid MongoDB event")
	assert.False(t, moreToCome, "Expected no more data to come after response")
	assert.NotNil(t, mongoRequestValue, "Expected MongoRequestValue to be returned")
	assert.Len(t, mongoRequestValue.RequestSections, 1, "Expected one request section")
	firstRequestSection := mongoRequestValue.RequestSections[0]
	assert.Equal(t, sectionTypeBody, firstRequestSection.Type, "Expected first section type to be sectionTypeBody")
	assert.Equal(t, defaultRequestData[:1], firstRequestSection.Body, "Expected first section body to keep the complete leading elements")
	assert.Len(t, mongoRequestValue.ResponseSections, 1, "Expected one response section")
	firstResponseSection := mongoRequestValue.ResponseSections[0]
	assert.Equal(t, sectionTypeBody, firstResponseSection.Type, "Expected first section type to be sectionTypeBody")
	assert.Equal(t, defaultResponseData, firstResponseSection.Body, "Expected first section body to match request data")
}

// getMongoInfo

func TestGetMongoInfoFindRequest(t *testing.T) {
	mongoRequest := MongoRequestValue{
		RequestSections: []mongoSection{
			{
				Type: sectionTypeBody,
				Body: bson.D{bson.E{Key: commFind, Value: "my_collection"}, bson.E{Key: "$db", Value: "my_db"}},
			},
		},
		ResponseSections: []mongoSection{
			{
				Type: sectionTypeBody,
				Body: bson.D{bson.E{Key: "ok", Value: float64(1)}},
			},
		},
	}
	res, err := getMongoInfo(&mongoRequest)
	require.NoError(t, err, "Expected no error when mongodb failed")
	assert.Equal(t, "my_db", res.DB, "Expected DB to be 'my_db'")
	assert.Equal(t, "my_collection", res.Collection, "Expected Collection to be 'my_collection'")
	assert.Equal(t, commFind, res.OpName, "Expected Operation to be 'find'")
	assert.True(t, res.Success, "Expected Response to be 'ok'")
	assert.Empty(t, res.Error, "Expected Error to be empty in successful request")
	assert.Empty(t, res.ErrorCode, "Expected ErrorCode to be empty in successful request")
	assert.Empty(t, res.ErrorCodeName, "Expected ErrorCodeName to be empty in successful request")
}

func TestGetMongoInfoErrorRequest(t *testing.T) {
	mongoRequest := MongoRequestValue{
		RequestSections: []mongoSection{
			{
				Type: sectionTypeBody,
				Body: bson.D{bson.E{Key: commFind, Value: "my_collection"}, bson.E{Key: "$db", Value: "my_db"}},
			},
		},
		ResponseSections: []mongoSection{
			{
				Type: sectionTypeBody,
				// Use int32 as bson.Unmarshal produces int32 for MongoDB int32 fields,
				// not plain Go int. Using plain int here would bypass the real code path.
				Body: bson.D{bson.E{Key: "ok", Value: float64(0)}, bson.E{Key: "errmsg", Value: "some error"}, bson.E{Key: "code", Value: int32(12345)}, bson.E{Key: "codeName", Value: "SomeError"}},
			},
		},
	}
	res, err := getMongoInfo(&mongoRequest)
	require.NoError(t, err, "Expected no error when mongodb failed")
	assert.Equal(t, "my_db", res.DB, "Expected DB to be 'my_db'")
	assert.Equal(t, "my_collection", res.Collection, "Expected Collection to be 'my_collection'")
	assert.Equal(t, commFind, res.OpName, "Expected Operation to be 'find'")
	assert.False(t, res.Success, "Expected Response to not be 'ok'")
	assert.Equal(t, "some error", res.Error, "Expected Error to be 'some error'")
	assert.Equal(t, 12345, res.ErrorCode, "Expected ErrorCode to be 12345")
	assert.Equal(t, "SomeError", res.ErrorCodeName, "Expected ErrorCodeName to be 'SomeError'")
}

// TestGetMongoInfoErrorCodeFromBsonRoundTrip verifies that error codes are correctly
// parsed when the BSON body comes from a real marshal/unmarshal round-trip, as happens
// in production (parseBodySection calls bson.Unmarshal which yields int32, not int).
// With the old findIntInBson (value.(int)), this test silently produced ErrorCode=0.
func TestGetMongoInfoErrorCodeFromBsonRoundTrip(t *testing.T) {
	// Simulate the production path: marshal a document with an integer code field,
	// then unmarshal it back into bson.D. bson.Unmarshal stores MongoDB int32 as
	// Go int32, so the result is bson.E{Key: "code", Value: int32(11000)}, not int.
	raw, err := bson.Marshal(bson.D{
		{Key: "ok", Value: float64(0)},
		{Key: "errmsg", Value: "E11000 duplicate key error"},
		{Key: "code", Value: int32(11000)},
		{Key: "codeName", Value: "DuplicateKey"},
	})
	require.NoError(t, err)

	var body bson.D
	require.NoError(t, bson.Unmarshal(raw, &body))

	mongoRequest := MongoRequestValue{
		RequestSections: []mongoSection{
			{Type: sectionTypeBody, Body: bson.D{{Key: commInsert, Value: "col"}, {Key: "$db", Value: "db"}}},
		},
		ResponseSections: []mongoSection{
			{Type: sectionTypeBody, Body: body},
		},
	}

	res, err := getMongoInfo(&mongoRequest)
	require.NoError(t, err)
	assert.False(t, res.Success)
	assert.Equal(t, "E11000 duplicate key error", res.Error)
	assert.Equal(t, 11000, res.ErrorCode, "error code must be parsed from int32 BSON value")
	assert.Equal(t, "DuplicateKey", res.ErrorCodeName)
}

func TestParseOpMessageShortBufferReturnsError(t *testing.T) {
	buf := make([]byte, msgHeaderSize) // header only, missing flagBits

	request, moreToCome, err := parseOpMessage(buf, 0, false, nil, false, false)

	require.Error(t, err)
	require.EqualError(t, err, "packet too short for MongoDB flag bits")
	assert.Nil(t, request)
	assert.False(t, moreToCome)
}

func TestParseSectionsDocSequenceShortReturnsError(t *testing.T) {
	// Include the section type byte, but not enough bytes for the document sequence length.
	buf := []byte{byte(sectionTypeDocumentSequence), 0x01, 0x02, 0x03}

	sections, err := parseSections(buf, false, false)

	require.Error(t, err)
	require.EqualError(t, err, "not enough data for MongoDB section length")
	assert.Nil(t, sections)
}

func TestParseFirstFieldTypeAssertionReturnsError(t *testing.T) {
	field := bson.E{Key: commInsert, Value: int32(5)}

	comm, collection, err := parseFirstField(field)

	require.Error(t, err)
	require.EqualError(t, err, "MongoDB command has non-string collection type")
	assert.Empty(t, comm)
	assert.Empty(t, collection)
}

func TestGetMongoInfoNoResponseSectionShouldBeSuccess(t *testing.T) {
	mongoRequest := MongoRequestValue{
		RequestSections: []mongoSection{
			{
				Type: sectionTypeBody,
				Body: bson.D{bson.E{Key: commFind, Value: "my_collection"}, bson.E{Key: "$db", Value: "my_db"}},
			},
		},
		ResponseSections: []mongoSection{},
	}
	res, err := getMongoInfo(&mongoRequest)
	require.NoError(t, err, "Expected no error when mongodb failed")
	assert.Equal(t, "my_db", res.DB, "Expected DB to be 'my_db'")
	assert.Equal(t, "my_collection", res.Collection, "Expected Collection to be 'my_collection'")
	assert.Equal(t, commFind, res.OpName, "Expected Operation to be 'find'")
	assert.True(t, res.Success, "Expected Response to be 'ok'")
	assert.Empty(t, res.Error, "Expected Error to be empty in successful request")
	assert.Empty(t, res.ErrorCode, "Expected ErrorCode to be empty in successful request")
	assert.Empty(t, res.ErrorCodeName, "Expected ErrorCodeName to be empty in successful request")
}

func TestGetMongoInfoFailWhenHealthCommand(t *testing.T) {
	mongoRequest := MongoRequestValue{
		RequestSections: []mongoSection{
			{
				Type: sectionTypeBody,
				Body: bson.D{bson.E{Key: commHello}},
			},
		},
		ResponseSections: []mongoSection{
			{
				Type: sectionTypeBody,
				Body: bson.D{bson.E{Key: "ok", Value: float64(1)}},
			},
		},
	}
	_, err := getMongoInfo(&mongoRequest)
	assert.Error(t, err, "Expected error when processing health command")
}

var mongoUserNotFoundReply = bson.D{
	{Key: "ok", Value: float64(0)},
	{Key: "errmsg", Value: "Could not find user \"app\" for db \"admin\""},
	{Key: "code", Value: int32(11)},
	{Key: "codeName", Value: "UserNotFound"},
}

func TestGetMongoInfoRedactsSecuritySensitiveCommands(t *testing.T) {
	commands := []string{
		commAuthenticate, commSaslStart, commSaslContinue, commGetNonce, commCreateUser, commUpdateUser,
		commCopyDBGetNonce, commCopyDBSaslStart, commCopyDB,
	}
	for _, comm := range commands {
		t.Run(comm, func(t *testing.T) {
			mongoRequest := MongoRequestValue{
				RequestSections: []mongoSection{
					{Type: sectionTypeBody, Body: bson.D{{Key: comm, Value: int32(1)}, {Key: "$db", Value: "admin"}}},
				},
				ResponseSections: []mongoSection{
					{Type: sectionTypeBody, Body: mongoUserNotFoundReply},
				},
			}
			res, err := getMongoInfo(&mongoRequest)
			require.NoError(t, err)
			assert.Equal(t, comm, res.OpName)
			assert.Equal(t, "admin", res.DB)
			assert.False(t, res.Success)
			assert.Empty(t, res.Error, "the server error message must be redacted")
			assert.Equal(t, 11, res.ErrorCode)
			assert.Equal(t, "UserNotFound", res.ErrorCodeName)

			span := TCPToMongoToSpan(&TCPRequestInfo{}, res)
			assert.Equal(t, "11", span.DBError.ErrorCode)
			assert.Equal(t, "UserNotFound", span.DBError.Description)
		})
	}
}

func TestGetMongoInfoKeepsErrorMessageOfOtherCommands(t *testing.T) {
	mongoRequest := MongoRequestValue{
		RequestSections: []mongoSection{
			{Type: sectionTypeBody, Body: bson.D{{Key: commFind, Value: "items"}, {Key: "$db", Value: "conformance"}}},
		},
		ResponseSections: []mongoSection{
			{Type: sectionTypeBody, Body: mongoUserNotFoundReply},
		},
	}
	res, err := getMongoInfo(&mongoRequest)
	require.NoError(t, err)

	span := TCPToMongoToSpan(&TCPRequestInfo{}, res)
	assert.Equal(t, `UserNotFound: Could not find user "app" for db "admin"`, span.DBError.Description)
}

// A createUser request longer than the inline TCP capture must still be
// recognized, so its failure is redacted.
func TestProcessMongoEventRedactsTruncatedSecuritySensitiveRequest(t *testing.T) {
	defer requests.Purge()
	connInfo := getConnInfo()
	createUser := bson.D{
		{Key: commCreateUser, Value: "app"},
		{Key: "pwd", Value: strings.Repeat("x", 200)},
		{Key: "roles", Value: bson.A{bson.D{{Key: "role", Value: "readWrite"}, {Key: "db", Value: "conformance"}}}},
		{Key: "$db", Value: "admin"},
	}
	requestPayload := getRequestPayload(nil, 0, sectionTypeBody, &createUser)
	inlineCapture := len(TCPRequestInfo{}.Buf)
	require.Greater(t, len(requestPayload), inlineCapture)

	_, moreToCome, err := ProcessMongoEvent(requestPayload[:inlineCapture], StartTime, EndTime, connInfo, requests)
	require.NoError(t, err)
	assert.True(t, moreToCome)

	reply := bson.D{
		{Key: "ok", Value: float64(0)},
		{Key: "errmsg", Value: "User \"app@admin\" already exists"},
		{Key: "code", Value: int32(51003)},
		{Key: "codeName", Value: "Location51003"},
	}
	mongoRequest, _, err := ProcessMongoEvent(getResponsePayload(nil, 0, sectionTypeBody, &reply), StartTime, EndTime, connInfo, requests)
	require.NoError(t, err)

	res, err := getMongoInfo(mongoRequest)
	require.NoError(t, err)
	assert.Equal(t, commCreateUser, res.OpName)
	assert.False(t, res.Success)
	assert.Empty(t, res.Error)
	assert.Equal(t, 51003, res.ErrorCode)
}

func TestGetMongoInfoWithUnknownCommand(t *testing.T) {
	mongoRequest := MongoRequestValue{
		RequestSections: []mongoSection{
			{
				Type: sectionTypeBody,
				Body: bson.D{bson.E{Key: "createIndexes", Value: "my_collection"}},
			},
		},
		ResponseSections: []mongoSection{},
	}
	res, err := getMongoInfo(&mongoRequest)
	require.NoError(t, err, "Expected no error when mongodb failed")
	assert.Empty(t, res.DB, "Expected DB to be empty for unknown command")
	assert.Empty(t, res.Collection, "Expected Collection to be empty for unknown command")
	assert.Equal(t, "createIndexes", res.OpName, "Expected Operation to be 'createIndexes'")
	assert.True(t, res.Success, "Expected Response to be 'ok'")
	assert.Empty(t, res.Error, "Expected Error to be empty in successful request")
	assert.Empty(t, res.ErrorCode, "Expected ErrorCode to be empty in successful request")
	assert.Empty(t, res.ErrorCodeName, "Expected ErrorCodeName to be empty in successful request")
}

func TestGetMongoInfoFailForCollectionCommandWithNonStringCollection(t *testing.T) {
	mongoRequest := MongoRequestValue{
		RequestSections: []mongoSection{
			{
				Type: sectionTypeBody,
				Body: bson.D{bson.E{Key: commFind, Value: int32(123)}},
			},
		},
		ResponseSections: []mongoSection{},
	}

	_, err := getMongoInfo(&mongoRequest)
	require.Error(t, err)
	assert.EqualError(t, err, "MongoDB command has non-string collection type")
}

func TestGetMongoInfoOperationUnknownForEmptyRequestSection(t *testing.T) {
	mongoRequest := MongoRequestValue{
		RequestSections: []mongoSection{
			{
				Type: sectionTypeBody,
				Body: bson.D{},
			},
		},
		ResponseSections: []mongoSection{},
	}
	res, err := getMongoInfo(&mongoRequest)
	require.NoError(t, err, "Expected no error when mongodb failed")
	assert.Empty(t, res.DB, "Expected DB to be empty for unknown command")
	assert.Empty(t, res.Collection, "Expected Collection to be empty for unknown command")
	assert.Equal(t, "*", res.OpName, "Expected Operation to be 'find'")
	assert.True(t, res.Success, "Expected Response to be 'ok'")
	assert.Empty(t, res.Error, "Expected Error to be empty in successful request")
	assert.Empty(t, res.ErrorCode, "Expected ErrorCode to be empty in successful request")
	assert.Empty(t, res.ErrorCodeName, "Expected ErrorCodeName to be empty in successful request")
}

func TestOpAndCollectionFromEvent(t *testing.T) {
	tests := []struct {
		name     string
		event    GoMongoClientInfo
		wantOp   string
		wantColl string
	}{
		{
			name: "db and coll set",
			event: GoMongoClientInfo{
				Db:   [32]byte{'m', 'y', 'd', 'b'},
				Coll: [32]byte{'m', 'y', 'c', 'o', 'l', 'l'},
				Op:   [32]byte{'f', 'i', 'n', 'd'},
			},
			wantOp:   "find",
			wantColl: "mydb.mycoll",
		},
		{
			name: "db set, coll empty",
			event: GoMongoClientInfo{
				Db:   [32]byte{'m', 'y', 'd', 'b'},
				Coll: [32]byte{},
				Op:   [32]byte{'i', 'n', 's', 'e', 'r', 't'},
			},
			wantOp:   "insert",
			wantColl: "mydb",
		},
		{
			name: "db empty, coll set",
			event: GoMongoClientInfo{
				Db:   [32]byte{},
				Coll: [32]byte{'c', 'o', 'l', 'l'},
				Op:   [32]byte{'u', 'p', 'd', 'a', 't', 'e'},
			},
			wantOp:   "update",
			wantColl: "coll",
		},
		{
			name: "db and coll empty",
			event: GoMongoClientInfo{
				Db:   [32]byte{},
				Coll: [32]byte{},
				Op:   [32]byte{'d', 'e', 'l', 'e', 't', 'e'},
			},
			wantOp:   "delete",
			wantColl: "",
		},
		{
			name: "op empty",
			event: GoMongoClientInfo{
				Db:   [32]byte{'d', 'b'},
				Coll: [32]byte{'c', 'o', 'l', 'l'},
				Op:   [32]byte{},
			},
			wantOp:   "",
			wantColl: "db.coll",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotOp, gotColl := opAndCollectionFromEvent(&tt.event)
			assert.Equal(t, tt.wantOp, gotOp)
			assert.Equal(t, tt.wantColl, gotColl)
		})
	}
}

func TestReadGoMongoRequestIntoSpanHostname(t *testing.T) {
	tests := []struct {
		name         string
		hostname     string
		wantHostName string
	}{
		{name: "configured DNS hostname", hostname: "mongo:27017", wantHostName: "mongo"},
		{name: "bracketed IPv6", hostname: "[2001:db8::1]:27017", wantHostName: "2001:db8::1"},
		{name: "empty hostname"},
		{name: "missing port", hostname: "mongo"},
		{name: "malformed IPv6", hostname: "[2001:db8::1:27017"},
		{name: "truncated hostname", hostname: strings.Repeat("a", len(GoMongoClientInfo{}.Hostname)) + ":27017"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			event := GoMongoClientInfo{Conn: getConnInfo()}
			copy(event.Op[:], "find")
			copy(event.Hostname[:], tt.hostname)
			event.Conn.S_port = 40000

			sample := make([]byte, int(unsafe.Sizeof(event)))
			copy(sample, unsafe.Slice((*byte)(unsafe.Pointer(&event)), len(sample)))
			span, ignore, err := ReadGoMongoRequestIntoSpan(&ringbuf.Record{RawSample: sample})

			require.NoError(t, err)
			assert.False(t, ignore)
			assert.Equal(t, "8.8.8.8", span.Host)
			assert.Equal(t, tt.wantHostName, span.HostName)
			assert.Equal(t, "192.168.0.1", span.Peer)
			assert.Equal(t, 27017, span.HostPort)
		})
	}
}

func TestParseLeadingElementsStopsAtCut(t *testing.T) {
	doc, err := bson.Marshal(mongoUserNotFoundReply)
	require.NoError(t, err)

	assert.Empty(t, parseLeadingElements(doc[int32Size:int32Size+3]))
	assert.Equal(t, mongoUserNotFoundReply[:1], parseLeadingElements(doc[int32Size:int32Size+12]))
	assert.Equal(t, mongoUserNotFoundReply, parseLeadingElements(doc[int32Size:]))
}
