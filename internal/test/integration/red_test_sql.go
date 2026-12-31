// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package integration // import "go.opentelemetry.io/obi/internal/test/integration"

import (
	"encoding/json"
	"fmt"
	"net/http"
	neturl "net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/internal/test/integration/components/jaeger"
	ti "go.opentelemetry.io/obi/pkg/test/integration"
)

func testSQLNewConnection(t *testing.T, comm, url, db, namespace, table string) {
	t.Helper()

	dbOperation := "SELECT " + table

	params := neturl.Values{}
	params.Add("service", comm)
	params.Add("operation", dbOperation)
	fullURL := fmt.Sprintf("%s?%s", jaegerQueryURL, params.Encode())

	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		ti.DoHTTPGet(ct, url, 200)

		resp, err := getJaeger(fullURL)
		require.NoError(ct, err)
		require.NotNil(ct, resp)
		assert.Equal(ct, http.StatusOK, resp.StatusCode)

		var tq jaeger.TracesQuery
		require.NoError(ct, json.NewDecoder(resp.Body).Decode(&tq))
		traces := tq.FindBySpan(jaeger.Tag{Key: "db.collection.name", Type: "string", Value: table})
		require.NotEmpty(ct, traces)
		// The driver's own setup queries share the trace.
		spans := traces[len(traces)-1].FindByOperationName(dbOperation, "client")
		require.NotEmpty(ct, spans)
		span := spans[0]

		tag, found := jaeger.FindIn(span.Tags, "db.system.name")
		assert.True(ct, found)
		assert.Equal(ct, db, tag.Value)

		tag, found = jaeger.FindIn(span.Tags, "db.namespace")
		assert.True(ct, found)
		assert.Equal(ct, namespace, tag.Value)
	}, testTimeout, 100*time.Millisecond)
}
