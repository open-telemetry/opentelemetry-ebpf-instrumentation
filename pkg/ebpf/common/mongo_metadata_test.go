// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon

import (
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/golang-lru/v2/expirable"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/x/bsonx/bsoncore"
)

func mongoNestedBSON(tb testing.TB, depth int, kind bsoncore.Type) []byte {
	tb.Helper()
	index, document := bsoncore.AppendDocumentStart(nil)
	indexes := []int32{index}
	for range depth {
		document = bsoncore.AppendHeader(document, kind, "0")
		index, document = bsoncore.AppendDocumentStart(document)
		indexes = append(indexes, index)
	}
	for _, index := range slices.Backward(indexes) {
		var err error
		document, err = bsoncore.AppendDocumentEnd(document, index)
		require.NoError(tb, err)
	}
	return document
}

func TestMongoMetadataSkipsNestedValues(t *testing.T) {
	for _, kind := range []bsoncore.Type{bsoncore.TypeEmbeddedDocument, bsoncore.TypeArray, bsoncore.TypeCodeWithScope} {
		t.Run(kind.String(), func(t *testing.T) {
			var shallowAllocs float64
			for _, depth := range []int{1, 4096} {
				container := kind
				if kind == bsoncore.TypeCodeWithScope {
					container = bsoncore.TypeEmbeddedDocument
				}
				nested := mongoNestedBSON(t, depth, container)
				var element []byte
				if kind == bsoncore.TypeCodeWithScope {
					element = bsoncore.AppendCodeWithScopeElement(nil, "payload", "", nested)
				} else {
					element = bsoncore.AppendValueElement(nil, "payload", bsoncore.Value{Type: kind, Data: nested})
				}
				body := bsoncore.BuildDocument(nil,
					bsoncore.AppendStringElement(nil, "find", "c"),
					element,
					bsoncore.AppendStringElement(nil, "$db", "db"),
				)
				for _, partial := range []bool{false, true} {
					capture := body
					if partial {
						capture = body[:len(body)-1]
					}
					doc, _, err := parseBodySection(capture, partial, true)
					require.NoError(t, err)
					require.Equal(t, bson.D{{Key: "find", Value: "c"}, {Key: "$db", Value: "db"}}, doc)
				}
				allocs := testing.AllocsPerRun(10, func() {
					_, _, _ = parseBodySection(body, false, true)
				})
				if depth == 1 {
					shallowAllocs = allocs
				} else {
					require.LessOrEqual(t, allocs, shallowAllocs, "allocations grew with BSON nesting depth")
				}
				prefix := body[:len(body)/2]
				doc, _, err := parseBodySection(prefix, true, true)
				require.NoError(t, err)
				require.Equal(t, bson.D{{Key: "find", Value: "c"}}, doc)
			}
		})
	}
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

func TestMongoMetadataPreservesPublicSections(t *testing.T) {
	cache := expirable.NewLRU[MongoRequestKey, *MongoRequestValue](4, nil, 0)
	body := bson.D{{Key: "find", Value: "c"}, {Key: "filter", Value: bson.D{{Key: "n", Value: int32(3)}}}}
	_, _, err := ProcessMongoEvent(getRequestPayload(nil, 0, sectionTypeBody, &body), StartTime, EndTime, getConnInfo(), cache)
	require.NoError(t, err)
	result, _, err := ProcessMongoEvent(getResponsePayload(nil, 0, sectionTypeBody, nil), StartTime, EndTime, getConnInfo(), cache)
	require.NoError(t, err)
	require.NotNil(t, result)
	require.Equal(t, body, result.RequestSections[0].Body)
	require.Equal(t, defaultResponseData, result.ResponseSections[0].Body)
}
