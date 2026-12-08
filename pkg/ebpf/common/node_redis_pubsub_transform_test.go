// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/otel/trace"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
)

func TestNodeRedisPubSubHandoff(t *testing.T) {
	for _, failed := range []bool{false, true} {
		rec := nodeSpanRecord{Name: "process", TraceID: "5b8efff798038103d269b633813fc60c", SpanID: "eee19b7ec3c1b174", DurNs: "500", Redis: &nodeRedisPubSubRecord{Channel: "orders.eu", BodySize: 3, Failed: failed}}
		payload, err := json.Marshal(rec)
		require.NoError(t, err)
		event := NodeSpanEvent{EndKtime: 1000, HasParentCtx: 1}
		event.ParentTraceId[0] = 1
		event.ParentSpanId[0] = 2
		span, ignore, err := ReadNodeSpanEventIntoSpan(nodeSpanRecordBytes(t, &event, string(payload)))
		require.NoError(t, err)
		require.False(t, ignore)
		assert.Equal(t, request.EventTypeRedisPubSub, span.Type)
		assert.Equal(t, request.MessagingProcess, span.Method)
		assert.Equal(t, "orders.eu", span.Path)
		assert.Equal(t, int64(3), span.ContentLength)
		assert.Equal(t, int64(500), span.Start)
		assert.Equal(t, int64(1000), span.End)
		assert.Equal(t, rec.TraceID, span.TraceID.String())
		assert.Equal(t, trace.SpanID{}, span.ParentSpanID)
		assert.Empty(t, span.Statement)
		assert.Equal(t, failed, request.SpanStatusCode(&span) == request.StatusCodeError)
	}
}

func TestNodeRedisPubSubRejectsInvalidMetadata(t *testing.T) {
	for _, payload := range []string{
		`{"name":"process","tid":"5b8efff798038103d269b633813fc60c","sid":"eee19b7ec3c1b174","durNs":"500","redis":{"channel":"` + strings.Repeat("a", 257) + `"}}`,
		`{"name":"process","tid":"invalid","sid":"eee19b7ec3c1b174","durNs":"500","redis":{}}`,
		`{"name":"process","tid":"5b8efff798038103d269b633813fc60c","sid":"eee19b7ec3c1b174","durNs":"1001","redis":{}}`,
		`{"name":"process","tid":"5b8efff798038103d269b633813fc60c","sid":"eee19b7ec3c1b174","durNs":"500","redis":{"bodySize":18446744073709551615}}`,
	} {
		_, ignore, err := ReadNodeSpanEventIntoSpan(nodeSpanRecordBytes(t, &NodeSpanEvent{EndKtime: 1000}, payload))
		require.Error(t, err)
		assert.True(t, ignore)
	}
}
