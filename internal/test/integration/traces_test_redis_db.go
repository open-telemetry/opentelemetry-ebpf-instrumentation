// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package integration // import "go.opentelemetry.io/obi/internal/test/integration"

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/internal/test/integration/components/jaeger"
	ti "go.opentelemetry.io/obi/pkg/test/integration"
)

// The endpoint uses a new connection and one opened before OBI attached, whose database is unknown.
func testTracesRedisDefaultDB(t *testing.T) {
	ti.DoHTTPGet(t, "http://localhost:8381/redis-default-db", 200)

	var newConn, earlyConn []jaeger.Span
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		resp, err := getJaeger(jaegerQueryURL + "?service=main&operation=GET%20%2Fredis-default-db")
		require.NoError(ct, err)
		require.NotNil(ct, resp)
		require.Equal(ct, http.StatusOK, resp.StatusCode)

		var tq jaeger.TracesQuery
		require.NoError(ct, json.NewDecoder(resp.Body).Decode(&tq))
		require.NotEmpty(ct, tq.Data)

		newConn = tq.Data[0].FindByOperationName("STRLEN", "client")
		earlyConn = tq.Data[0].FindByOperationName("GETRANGE", "client")
		require.Len(ct, newConn, 1)
		require.Len(ct, earlyConn, 1)
	}, testTimeout, 100*time.Millisecond)

	db, found := jaeger.FindIn(newConn[0].Tags, "db.namespace")
	require.True(t, found)
	assert.Equal(t, "0", db.Value)

	_, found = jaeger.FindIn(earlyConn[0].Tags, "db.namespace")
	assert.False(t, found, "the database of an already open connection is unknown")
}
