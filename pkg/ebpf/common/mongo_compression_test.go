// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon

import (
	"encoding/binary"
	"hash/crc32"
	"strings"
	"testing"

	"github.com/hashicorp/golang-lru/v2/expirable"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/x/mongo/driver"
	"go.mongodb.org/mongo-driver/v2/x/mongo/driver/wiremessage"

	"go.opentelemetry.io/obi/pkg/internal/largebuf"
)

func compressedMongoPayload(tb testing.TB, message []byte, compressor wiremessage.CompressorID) []byte {
	tb.Helper()
	body, err := driver.CompressPayload(message[msgHeaderSize:], driver.CompressionOpts{
		Compressor: compressor,
		ZlibLevel:  6,
		ZstdLevel:  3,
	})
	require.NoError(tb, err)
	buf := make([]byte, mongoCompressedHeaderSize+len(body))
	copy(buf, message[:msgHeaderSize])
	binary.LittleEndian.PutUint32(buf[:4], uint32(len(buf)))
	binary.LittleEndian.PutUint32(buf[12:16], opCompressed)
	binary.LittleEndian.PutUint32(buf[16:20], opMsg)
	binary.LittleEndian.PutUint32(buf[20:24], uint32(len(message)-msgHeaderSize))
	buf[24] = byte(compressor)
	copy(buf[mongoCompressedHeaderSize:], body)
	return buf
}

func TestMongoCompressedExchange(t *testing.T) {
	for _, compressor := range []wiremessage.CompressorID{
		wiremessage.CompressorNoOp, wiremessage.CompressorSnappy, wiremessage.CompressorZLib, wiremessage.CompressorZstd,
	} {
		t.Run(compressor.String(), func(t *testing.T) {
			for _, compressedRequest := range []bool{false, true} {
				for _, compressedResponse := range []bool{false, true} {
					for _, failed := range []bool{false, true} {
						cache := expirable.NewLRU[MongoRequestKey, *MongoRequestValue](4, nil, 0)
						requestBody := append(append(bson.D(nil), defaultRequestData...), bson.E{Key: "filter", Value: bson.D{{Key: "large", Value: strings.Repeat("x", 8192)}}})
						responseBody := bson.D{{Key: "ok", Value: 1.0}, {Key: "cursor", Value: bson.D{{Key: "firstBatch", Value: bson.A{strings.Repeat("y", 8192)}}}}}
						if failed {
							responseBody = bson.D{{Key: "ok", Value: 0.0}, {Key: "code", Value: int32(26)}, {Key: "codeName", Value: "NamespaceNotFound"}, {Key: "errmsg", Value: "missing collection"}}
						}
						requestPayload := getRequestPayload(nil, 0, sectionTypeBody, &requestBody)
						responsePayload := getResponsePayload(nil, 0, sectionTypeBody, &responseBody)
						if compressedRequest {
							requestPayload = compressedMongoPayload(t, requestPayload, compressor)
						}
						if compressedResponse {
							responsePayload = compressedMongoPayload(t, responsePayload, compressor)
						}
						event := &TCPRequestInfo{Direction: directionSend, ConnInfo: getConnInfo(), StartMonotimeNs: StartTime, EndMonotimeNs: EndTime}
						info := mongoInfoFromEvent(event, largebuf.NewLargeBufferFrom(requestPayload), largebuf.NewLargeBufferFrom(responsePayload), cache)
						require.NotNil(t, info, "request compressed=%v response compressed=%v failed=%v", compressedRequest, compressedResponse, failed)
						assert.Equal(t, "find", info.OpName)
						assert.Equal(t, "my_collection", info.Collection)
						assert.Equal(t, "my_db", info.DB)
						assert.Equal(t, !failed, info.Success)
						if failed {
							assert.Equal(t, 26, info.ErrorCode)
							assert.Equal(t, "NamespaceNotFound", info.ErrorCodeName)
							assert.Equal(t, "missing collection", info.Error)
						}
					}
				}
			}
		})
	}
}

func TestMongoCompressedRejectsInvalidFrames(t *testing.T) {
	for _, compressor := range []wiremessage.CompressorID{
		wiremessage.CompressorNoOp, wiremessage.CompressorSnappy, wiremessage.CompressorZLib, wiremessage.CompressorZstd,
	} {
		t.Run(compressor.String(), func(t *testing.T) {
			response := mongoResponseForRequestID(7)
			valid := compressedMongoPayload(t, response, compressor)
			accepted, _ := runMongoParser(valid, true)
			require.Empty(t, accepted.error)
			for prefix := range len(valid) {
				outcome, initial := runMongoParser(valid[:prefix], true)
				require.NotEmpty(t, outcome.error, "accepted prefix %d", prefix)
				require.True(t, outcome.pendingPresent)
				require.Equal(t, initial, outcome.pending)
			}
			for _, test := range []struct {
				name   string
				mutate func([]byte)
			}{
				{"nested compression", func(b []byte) { binary.LittleEndian.PutUint32(b[16:20], opCompressed) }},
				{"legacy opcode", func(b []byte) { binary.LittleEndian.PutUint32(b[16:20], 2004) }},
				{"unknown compressor", func(b []byte) { b[24] = 255 }},
				{"negative size", func(b []byte) { binary.LittleEndian.PutUint32(b[20:24], ^uint32(0)) }},
				{"oversized", func(b []byte) { binary.LittleEndian.PutUint32(b[20:24], maxMongoDecompressedBytes+1) }},
				{"zero size", func(b []byte) { binary.LittleEndian.PutUint32(b[20:24], 0) }},
				{"smaller size", func(b []byte) {
					binary.LittleEndian.PutUint32(b[20:24], uint32(len(response)-msgHeaderSize-1))
				}},
				{"larger size", func(b []byte) {
					binary.LittleEndian.PutUint32(b[20:24], uint32(len(response)-msgHeaderSize+1))
				}},
				{"declared truncated stream", func(b []byte) { binary.LittleEndian.PutUint32(b[:4], uint32(len(b)-1)) }},
			} {
				t.Run(test.name, func(t *testing.T) {
					payload := append([]byte(nil), valid...)
					test.mutate(payload)
					outcome, initial := runMongoParser(payload, true)
					require.NotEmpty(t, outcome.error)
					require.True(t, outcome.pendingPresent)
					require.Equal(t, initial, outcome.pending)
				})
			}
		})
	}
}

func TestMongoCompressedCorruptStream(t *testing.T) {
	for _, compressor := range []wiremessage.CompressorID{wiremessage.CompressorSnappy, wiremessage.CompressorZLib, wiremessage.CompressorZstd} {
		t.Run(compressor.String(), func(t *testing.T) {
			payload := compressedMongoPayload(t, mongoResponseForRequestID(7), compressor)
			clear(payload[mongoCompressedHeaderSize:])
			outcome, initial := runMongoParser(payload, true)
			require.NotEmpty(t, outcome.error)
			require.Equal(t, initial, outcome.pending)
		})
	}
}

func TestMongoCompressedExpansionLimit(t *testing.T) {
	body := bson.D{{Key: "find", Value: "c"}, {Key: "blob", Value: strings.Repeat("x", maxMongoDecompressedBytes)}}
	for _, compressor := range []wiremessage.CompressorID{wiremessage.CompressorSnappy, wiremessage.CompressorZLib, wiremessage.CompressorZstd} {
		payload := compressedMongoPayload(t, getRequestPayload(nil, 0, sectionTypeBody, &body), compressor)
		// A lying size must not let the codec allocate the actual expanded size.
		binary.LittleEndian.PutUint32(payload[20:24], 32)
		_, err := decompressMongoMessage(payload, false)
		require.Error(t, err)
	}
}

func TestMongoCompressedPreservesPublicSections(t *testing.T) {
	cache := expirable.NewLRU[MongoRequestKey, *MongoRequestValue](4, nil, 0)
	body := bson.D{{Key: "find", Value: "c"}, {Key: "filter", Value: bson.D{{Key: "n", Value: int32(3)}}}}
	request := compressedMongoPayload(t, getRequestPayload(nil, 0, sectionTypeBody, &body), wiremessage.CompressorSnappy)
	_, _, err := ProcessMongoEvent(request, StartTime, EndTime, getConnInfo(), cache)
	require.NoError(t, err)
	result, _, err := ProcessMongoEvent(mongoResponseForRequestID(RequestID), StartTime, EndTime, getConnInfo(), cache)
	require.NoError(t, err)
	require.Equal(t, body, result.RequestSections[0].Body)
	require.Equal(t, defaultResponseData, result.ResponseSections[0].Body)
}

func TestMongoSignedRequestIDs(t *testing.T) {
	for _, requestID := range []int32{-1, -1 << 31} {
		for _, compressor := range []wiremessage.CompressorID{wiremessage.CompressorNoOp, wiremessage.CompressorSnappy, wiremessage.CompressorZLib, wiremessage.CompressorZstd} {
			cache := expirable.NewLRU[MongoRequestKey, *MongoRequestValue](4, nil, 0)
			request := getRequestPayload(nil, 0, sectionTypeBody, nil)
			response := getResponsePayload(nil, 0, sectionTypeBody, nil)
			binary.LittleEndian.PutUint32(request[4:8], uint32(requestID))
			binary.LittleEndian.PutUint32(response[4:8], uint32(requestID))
			binary.LittleEndian.PutUint32(response[8:12], uint32(requestID))
			for _, compressed := range []bool{false, true} {
				req, resp := request, response
				if compressed {
					req = compressedMongoPayload(t, request, compressor)
					resp = compressedMongoPayload(t, response, compressor)
				}
				cache.Purge()
				_, _, err := ProcessMongoEvent(req, StartTime, EndTime, getConnInfo(), cache)
				require.NoError(t, err)
				result, more, err := ProcessMongoEvent(resp, StartTime, EndTime, getConnInfo(), cache)
				require.NoError(t, err, "requestID=%d compressor=%v compressed=%v", requestID, compressor, compressed)
				require.NotNil(t, result)
				require.False(t, more)
			}
		}
	}
}

func mongoResponseForRequestID(id int32) []byte {
	response := getResponsePayload(nil, 0, sectionTypeBody, nil)
	binary.LittleEndian.PutUint32(response[8:12], uint32(id))
	return response
}

func TestMongoCompressedFlagsAndChecksum(t *testing.T) {
	for _, checksum := range []bool{false, true} {
		cache := expirable.NewLRU[MongoRequestKey, *MongoRequestValue](4, nil, 0)
		request := getRequestPayload(nil, flagExhaustAllowed, sectionTypeBody, nil)
		_, _, err := ProcessMongoEvent(compressedMongoPayload(t, request, wiremessage.CompressorZLib), StartTime, EndTime, getConnInfo(), cache)
		require.NoError(t, err)
		for _, more := range []bool{true, false} {
			var flags uint32
			if more {
				flags |= flagMoreToCome
			}
			if checksum {
				flags |= flagCheckSumPreset
			}
			response := getResponsePayload(nil, flags, sectionTypeBody, nil)
			if checksum {
				response = append(response, 0, 0, 0, 0)
				binary.LittleEndian.PutUint32(response[:4], uint32(len(response)))
				end := len(response) - int32Size
				binary.LittleEndian.PutUint32(response[end:], crc32.Checksum(response[:end], crc32.MakeTable(crc32.Castagnoli)))
			}
			_, moreToCome, err := ProcessMongoEvent(compressedMongoPayload(t, response, wiremessage.CompressorZLib), StartTime, EndTime, getConnInfo(), cache)
			require.NoError(t, err)
			require.Equal(t, more, moreToCome)
		}
	}
}

func TestMongoCompressedSizeBoundary(t *testing.T) {
	body := bson.D{{Key: "find", Value: "c"}, {Key: "blob", Value: ""}}
	message := getRequestPayload(nil, 0, sectionTypeBody, &body)
	body[1].Value = strings.Repeat("x", maxMongoDecompressedBytes-(len(message)-msgHeaderSize))
	message = getRequestPayload(nil, 0, sectionTypeBody, &body)
	require.Len(t, message, msgHeaderSize+maxMongoDecompressedBytes)
	for _, compressor := range []wiremessage.CompressorID{wiremessage.CompressorNoOp, wiremessage.CompressorSnappy, wiremessage.CompressorZLib, wiremessage.CompressorZstd} {
		t.Run(compressor.String(), func(t *testing.T) {
			decoded, err := decompressMongoMessage(compressedMongoPayload(t, message, compressor), false)
			require.NoError(t, err)
			require.Equal(t, message, decoded)
		})
	}
}

func TestMongoCompressedSecurityRedaction(t *testing.T) {
	cache := expirable.NewLRU[MongoRequestKey, *MongoRequestValue](4, nil, 0)
	requestBody := bson.D{{Key: "saslStart", Value: int32(1)}, {Key: "$db", Value: "admin"}}
	responseBody := bson.D{{Key: "ok", Value: 0.0}, {Key: "code", Value: int32(18)}, {Key: "codeName", Value: "AuthenticationFailed"}, {Key: "errmsg", Value: "sensitive details"}}
	requestPayload := getRequestPayload(nil, 0, sectionTypeBody, &requestBody)
	responsePayload := compressedMongoPayload(t, getResponsePayload(nil, 0, sectionTypeBody, &responseBody), wiremessage.CompressorZLib)
	event := &TCPRequestInfo{Direction: directionSend, ConnInfo: getConnInfo()}
	info := mongoInfoFromEvent(event, largebuf.NewLargeBufferFrom(requestPayload), largebuf.NewLargeBufferFrom(responsePayload), cache)
	require.NotNil(t, info)
	require.False(t, info.Success)
	require.Empty(t, info.Error)
	require.Equal(t, 18, info.ErrorCode)
	require.Equal(t, "AuthenticationFailed", info.ErrorCodeName)
}

func TestMongoMetadataOwnsRetainedValues(t *testing.T) {
	cache := expirable.NewLRU[MongoRequestKey, *MongoRequestValue](4, nil, 0)
	requestPayload := getRequestPayload(nil, 0, sectionTypeBody, nil)
	_, _, err := processMongoEvent(requestPayload, StartTime, EndTime, getConnInfo(), cache, true)
	require.NoError(t, err)
	clear(requestPayload)
	result, _, err := processMongoEvent(getResponsePayload(nil, 0, sectionTypeBody, nil), StartTime, EndTime, getConnInfo(), cache, true)
	require.NoError(t, err)
	info, err := getMongoInfo(result)
	require.NoError(t, err)
	require.Equal(t, "find", info.OpName)
	require.Equal(t, "my_collection", info.Collection)
	require.Equal(t, "my_db", info.DB)
}

func TestMongoMetadataMatchesFullDecode(t *testing.T) {
	for _, payload := range [][]byte{
		getRequestPayload(nil, 0, sectionTypeBody, nil),
		getRequestPayload(nil, 0, sectionTypeBody, &bson.D{{Key: "saslStart", Value: 1}, {Key: "$db", Value: "admin"}, {Key: "payload", Value: strings.Repeat("x", 4096)}}),
		getRequestPayload(nil, 0, sectionTypeBody, &bson.D{{Key: "find", Value: 42}}),
		getResponsePayload(nil, 0, sectionTypeBody, &bson.D{{Key: "ok", Value: 0.0}, {Key: "code", Value: int64(26)}, {Key: "codeName", Value: "missing"}, {Key: "errmsg", Value: "secret"}}),
	} {
		for prefix := msgHeaderSize + int32Size + 1; prefix <= len(payload); prefix++ {
			body := payload[msgHeaderSize+int32Size+1 : prefix]
			full, _, fullErr := parseBodySection(body, prefix < len(payload), false)
			metadata, _, metadataErr := parseBodySection(body, prefix < len(payload), true)
			require.Equal(t, fullErr, metadataErr)
			if len(full) == 0 {
				require.Empty(t, metadata)
				continue
			}
			require.Equal(t, full[0].Key, metadata[0].Key)
			for _, key := range []string{"$db", "ok", "code", "codeName", "errmsg"} {
				want, wantOK := findInBson(full, key)
				got, gotOK := findInBson(metadata, key)
				require.Equal(t, wantOK, gotOK)
				require.Equal(t, want, got)
			}
		}
	}
}

func BenchmarkMongoBodyDecode(b *testing.B) {
	body, err := bson.Marshal(bson.D{{Key: "find", Value: "c"}, {Key: "$db", Value: "db"}, {Key: "filter", Value: bson.D{{Key: "blob", Value: strings.Repeat("x", 32<<10)}}}})
	require.NoError(b, err)
	for _, metadataOnly := range []bool{false, true} {
		name := "full"
		if metadataOnly {
			name = "metadata"
		}
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				_, _, err := parseBodySection(body, false, metadataOnly)
				if err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkMongoCompressedDecode(b *testing.B) {
	body := bson.D{{Key: "find", Value: "c"}, {Key: "$db", Value: "db"}, {Key: "filter", Value: bson.D{{Key: "blob", Value: strings.Repeat("x", 32<<10)}}}}
	for _, compressor := range []wiremessage.CompressorID{wiremessage.CompressorSnappy, wiremessage.CompressorZLib, wiremessage.CompressorZstd} {
		payload := compressedMongoPayload(b, getRequestPayload(nil, 0, sectionTypeBody, &body), compressor)
		b.Run(compressor.String(), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				message, err := decompressMongoMessage(payload, false)
				if err != nil {
					b.Fatal(err)
				}
				_, _, err = parseOpMessage(message, 0, false, nil, false, true)
				if err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
