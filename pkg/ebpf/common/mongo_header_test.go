// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon

import (
	"encoding/binary"
	"testing"

	"github.com/hashicorp/golang-lru/v2/expirable"
	"github.com/stretchr/testify/require"
)

func TestMongoSignedRequestIDs(t *testing.T) {
	for _, requestID := range []int32{-1, -1 << 31} {
		cache := expirable.NewLRU[MongoRequestKey, *MongoRequestValue](4, nil, 0)
		request := getRequestPayload(nil, 0, sectionTypeBody, nil)
		response := getResponsePayload(nil, 0, sectionTypeBody, nil)
		binary.LittleEndian.PutUint32(request[4:8], uint32(requestID))
		binary.LittleEndian.PutUint32(response[4:8], uint32(requestID))
		binary.LittleEndian.PutUint32(response[8:12], uint32(requestID))

		_, _, err := ProcessMongoEvent(request, StartTime, EndTime, getConnInfo(), cache)
		require.NoError(t, err)
		result, more, err := ProcessMongoEvent(response, StartTime, EndTime, getConnInfo(), cache)
		require.NoError(t, err, "requestID=%d", requestID)
		require.NotNil(t, result)
		require.False(t, more)
		require.Equal(t, defaultRequestData, result.RequestSections[0].Body)
		require.Equal(t, defaultResponseData, result.ResponseSections[0].Body)
	}
}
