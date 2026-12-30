// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package integration // import "go.opentelemetry.io/obi/internal/test/integration"

import (
	"encoding/json"
	"fmt"
	"net/http"
	neturl "net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/internal/test/integration/components/jaeger"
	"go.opentelemetry.io/obi/internal/test/integration/components/promtest"
	ti "go.opentelemetry.io/obi/pkg/test/integration"
)

func assertHTTPRequests(t *testing.T, comm, urlPath string) {
	t.Helper()

	pq := promtest.Client{HostPort: prometheusHostPort}

	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		results, err := pq.Query(`db_client_operation_duration_seconds_count{` +
			`db_operation_name="SELECT",` +
			`service_namespace="integration-test"}`)
		require.NoError(ct, err)
		enoughPromResults(ct, results)
		val := totalPromCount(ct, results)
		assert.LessOrEqual(ct, 1, val)
	}, testTimeout, 100*time.Millisecond)

	results, err := pq.Query(`http_server_request_duration_seconds_count{}`)
	require.NoError(t, err, "failed to query prometheus for http_server_request_duration_seconds_count")
	require.Empty(t, results, "expected no HTTP requests, got %d", len(results))

	params := neturl.Values{}
	params.Add("service", comm)
	params.Add("operation", "GET "+urlPath)
	fullURL := fmt.Sprintf("%s?%s", jaegerQueryURL, params.Encode())

	resp, err := getJaeger(fullURL)
	require.NoError(t, err, "failed to query jaeger for HTTP traces")
	if resp == nil {
		return
	}
	require.Equal(t, http.StatusOK, resp.StatusCode)

	var tq jaeger.TracesQuery
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&tq))
	traces := tq.FindBySpan(jaeger.Tag{Key: "url.path", Type: "string", Value: urlPath})
	require.Empty(t, traces, "expected no HTTP traces, got %d", len(traces))
}

//nolint:unparam // reason: reserve the posibility to use op != "SELECT" in future tests
func assertSQLOperation(t *testing.T, comm, op, table, db string) {
	t.Helper()

	dbOperation := fmt.Sprintf("%s %s", op, table)

	params := neturl.Values{}
	params.Add("service", comm)
	params.Add("operation", dbOperation)
	fullURL := fmt.Sprintf("%s?%s", jaegerQueryURL, params.Encode())

	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		resp, err := getJaeger(fullURL)
		require.NoError(ct, err)
		assert.NotNil(ct, resp)
		assert.Equal(ct, http.StatusOK, resp.StatusCode)

		var tq jaeger.TracesQuery
		require.NoError(ct, json.NewDecoder(resp.Body).Decode(&tq))
		traces := tq.FindBySpan(jaeger.Tag{Key: "db.operation.name", Type: "string", Value: op})
		require.NotEmpty(ct, traces)
		lastTrace := traces[len(traces)-1]
		span := lastTrace.Spans[0]

		assert.Equal(ct, dbOperation, span.OperationName)

		tag, found := jaeger.FindIn(span.Tags, "db.query.text")
		assert.True(ct, found)
		assert.True(ct, strings.HasPrefix(tag.Value.(string), "SELECT * FROM "+table))

		tag, found = jaeger.FindIn(span.Tags, "db.system.name")
		assert.True(ct, found)
		assert.Equal(ct, db, tag.Value)

		// The summary names the span, so it must match the queried operation.
		tag, found = jaeger.FindIn(span.Tags, "db.query.summary")
		assert.True(ct, found, "expected db.query.summary on the SQL span")
		assert.Equal(ct, dbOperation, tag.Value)

		_, found = jaeger.FindIn(span.Tags, "db.response.status_code")
		assert.False(ct, found)

		tag, found = jaeger.FindIn(span.Tags, "db.collection.name")
		assert.True(ct, found)
		assert.Equal(ct, table, tag.Value)

		// "sqltest" is the dbname in the test server's StartupMessage
		tag, found = jaeger.FindIn(span.Tags, "db.namespace")
		switch db {
		case "postgresql":
			assert.True(ct, found)
			assert.Equal(ct, "sqltest", tag.Value)
		case "mysql":
			if found {
				assert.Equal(ct, "sakila", tag.Value)
			}
		default:
			assert.False(ct, found)
		}
	}, testTimeout, 100*time.Millisecond)
}

func assertSQLOperationErrored(t *testing.T, comm, op, table, db string) {
	t.Helper()

	dbOperation := fmt.Sprintf("%s %s", op, table)

	expectedData := map[string]map[string]string{
		"mysql": {
			"db.response.status_code": "1049",
			"error.type":              "#42000",
			"otel.status_description": "SQL Server errored for command 'COM_QUERY': error_code=1049 sql_state=#42000 message=Unknown database 'obi'",
		},
		"postgresql": {
			// the postgres protocol carries no vendor error code, so the
			// SQLSTATE is reported (matching error.type, per semconv)
			"db.response.status_code": "42P01",
			"error.type":              "42P01",
			"otel.status_description": "SQL Server errored for command 'COM_QUERY': error_code=NA sql_state=42P01 message=relation \"obi.nonexisting\" does not exist",
		},
		"microsoft.sql_server": {
			"db.response.status_code": "208",
			"error.type":              "1",
			"otel.status_description": "SQL Server errored for command 'COM_SQL_BATCH': error_code=208 sql_state=1 message=Invalid object name 'obi.nonexisting'.",
		},
	}

	params := neturl.Values{}
	params.Add("service", comm)
	params.Add("operation", dbOperation)
	fullURL := fmt.Sprintf("%s?%s", jaegerQueryURL, params.Encode())

	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		resp, err := getJaeger(fullURL)
		require.NoError(ct, err)
		require.NotNil(ct, resp)
		require.Equal(ct, http.StatusOK, resp.StatusCode)

		var tq jaeger.TracesQuery
		require.NoError(ct, json.NewDecoder(resp.Body).Decode(&tq))
		traces := tq.FindBySpan(jaeger.Tag{Key: "db.collection.name", Type: "string", Value: table})
		require.GreaterOrEqual(ct, len(traces), 1)

		lastTrace := traces[len(traces)-1]
		span := lastTrace.Spans[0]

		assert.Equal(ct, dbOperation, span.OperationName)

		tag, found := jaeger.FindIn(span.Tags, "db.query.text")
		assert.True(ct, found)
		assert.Equal(ct, "SELECT * FROM obi.nonexisting", tag.Value)

		tag, found = jaeger.FindIn(span.Tags, "db.system.name")
		assert.True(ct, found)
		assert.Equal(ct, db, tag.Value)

		tag, found = jaeger.FindIn(span.Tags, "db.collection.name")
		assert.True(ct, found)
		assert.Equal(ct, table, tag.Value)

		tag, found = jaeger.FindIn(span.Tags, "db.response.status_code")
		assert.True(ct, found)
		assert.Equal(ct, expectedData[db]["db.response.status_code"], tag.Value)

		tag, found = jaeger.FindIn(span.Tags, "error.type")
		assert.True(ct, found)
		assert.Equal(ct, expectedData[db]["error.type"], tag.Value)

		tag, found = jaeger.FindIn(span.Tags, "otel.status_description")
		assert.True(ct, found)
		assert.Equal(ct, expectedData[db]["otel.status_description"], tag.Value)

		tag, found = jaeger.FindIn(span.Tags, "db.namespace")
		switch db {
		case "postgresql":
			assert.True(ct, found)
			assert.Equal(ct, "sqltest", tag.Value)
		case "mysql":
			if found {
				assert.Equal(ct, "sakila", tag.Value)
			}
		default:
			assert.False(ct, found)
		}
	}, testTimeout, 100*time.Millisecond)
}

func testPythonSQLQuery(t *testing.T, comm, url, table, db string) {
	t.Helper()

	urlPath := "/query"
	ti.DoHTTPGet(t, url+urlPath, 200)

	assertSQLOperation(t, comm, "SELECT", table, db)
}

func testPythonSQLPreparedStatements(t *testing.T, comm, url, table, db string) {
	t.Helper()

	urlPath := "/prepquery"
	ti.DoHTTPGet(t, url+urlPath, 200)

	assertSQLOperation(t, comm, "SELECT", table, db)
}

func assertSQLStatement(t *testing.T, comm, spanName, queryText string, tags map[string]string) {
	t.Helper()

	params := neturl.Values{}
	params.Add("service", comm)
	params.Add("operation", spanName)
	fullURL := fmt.Sprintf("%s?%s", jaegerQueryURL, params.Encode())

	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		resp, err := getJaeger(fullURL)
		require.NoError(ct, err)
		require.NotNil(ct, resp)
		defer resp.Body.Close()
		require.Equal(ct, http.StatusOK, resp.StatusCode)

		var tq jaeger.TracesQuery
		require.NoError(ct, json.NewDecoder(resp.Body).Decode(&tq))
		traces := tq.FindBySpan(jaeger.Tag{Key: "db.query.text", Type: "string", Value: queryText})
		require.Len(ct, traces, 1)
		require.Len(ct, traces[0].Spans, 1)
		span := traces[0].Spans[0]

		assert.Equal(ct, spanName, span.OperationName)
		for key, expected := range tags {
			tag, found := jaeger.FindIn(span.Tags, key)
			assert.True(ct, found, "expected %s on the %s span", key, spanName)
			assert.Equal(ct, expected, tag.Value)
		}

		_, isCall := tags["db.stored_procedure.name"]
		_, hasCollection := jaeger.FindIn(span.Tags, "db.collection.name")
		assert.NotEqual(ct, isCall, hasCollection, "a stored procedure is not a collection")
	}, testTimeout, 100*time.Millisecond)
}

// testPythonSQLStoredProcedure expects calls to be the number of CALL statements
// executed so far, this one included.
func testPythonSQLStoredProcedure(t *testing.T, url, procedure, queryText, db string, calls int) {
	t.Helper()

	ti.DoHTTPGet(t, url, 200)

	assertSQLStatement(t, "main", "CALL "+procedure, queryText, map[string]string{
		"db.system.name":           db,
		"db.operation.name":        "CALL",
		"db.query.summary":         "CALL " + procedure,
		"db.stored_procedure.name": procedure,
	})

	pq := promtest.Client{HostPort: prometheusHostPort}
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		results, err := pq.Query(`db_client_operation_duration_seconds_count{` +
			`db_operation_name="CALL",` +
			`db_system_name="` + db + `",` +
			`service_namespace="integration-test"}`)
		require.NoError(ct, err)
		enoughPromResults(ct, results)
		assert.Equal(ct, calls, totalPromCount(ct, results))
	}, testTimeout, 100*time.Millisecond)
}

func testPythonSQLShowCreate(t *testing.T, comm, url, table, db string) {
	t.Helper()

	ti.DoHTTPGet(t, url+"/showcreate", 200)

	assertSQLStatement(t, comm, "SHOW "+table, "SHOW CREATE TABLE "+table, map[string]string{
		"db.system.name":     db,
		"db.operation.name":  "SHOW",
		"db.query.summary":   "SHOW " + table,
		"db.collection.name": table,
	})
}

func testPythonSQLError(t *testing.T, comm, url, db string) {
	t.Helper()

	urlPath := "/error"
	ti.DoHTTPGet(t, url+urlPath, 200)

	assertSQLOperationErrored(t, comm, "SELECT", "obi.nonexisting", db)
}

func testPythonSQLQueryAfterHeaders(t *testing.T, comm, url, table string) {
	t.Helper()

	const requestCount = 4

	urlPath := "/query_after_headers"
	queryText := "SELECT * FROM " + table + " WHERE id = 2"
	for range requestCount {
		ti.DoHTTPGet(t, url+urlPath, 200)
	}

	sqlParams := neturl.Values{}
	sqlParams.Add("service", comm)
	sqlParams.Add("operation", "SELECT "+table)
	sqlParams.Add("limit", "1000")
	sqlURL := fmt.Sprintf("%s?%s", jaegerQueryURL, sqlParams.Encode())

	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		sqlResp, err := getJaeger(sqlURL)
		require.NoError(ct, err)
		require.NotNil(ct, sqlResp)
		defer sqlResp.Body.Close()
		require.Equal(ct, http.StatusOK, sqlResp.StatusCode)

		var sqlQuery jaeger.TracesQuery
		require.NoError(ct, json.NewDecoder(sqlResp.Body).Decode(&sqlQuery))

		totalSQL := 0
		sqlPerHTTPSpan := map[string]int{}
		var orphaned []string
		for _, trace := range sqlQuery.FindBySpan(jaeger.Tag{Key: "db.operation.name", Type: "string", Value: "SELECT"}) {
			for _, span := range trace.FindByOperationName("SELECT "+table, "") {
				tag, ok := jaeger.FindIn(span.Tags, "db.query.text")
				if !ok || tag.Value != queryText {
					continue
				}

				totalSQL++
				httpSpanID := ""
				current := span
				// walk up the parent chain, bounded by the span count to
				// guard against malformed reference cycles
				for range trace.Spans {
					parent, ok := trace.ParentOf(&current)
					if !ok {
						break
					}

					pathTag, ok := jaeger.FindIn(parent.Tags, "url.path")
					if parent.OperationName == "GET "+urlPath && ok && pathTag.Value == urlPath {
						httpSpanID = parent.SpanID
						break
					}
					current = parent
				}
				if httpSpanID == "" {
					orphaned = append(orphaned, fmt.Sprintf(
						"SQL span %s in trace %s (references %+v)", span.SpanID, trace.TraceID, span.References))
					continue
				}
				sqlPerHTTPSpan[httpSpanID]++
			}
		}

		require.GreaterOrEqual(ct, totalSQL, requestCount, "expected at least %d SQL spans for %q", requestCount, queryText)
		assert.Empty(ct, orphaned, "expected every SQL span to descend from an HTTP span GET %s", urlPath)
		for httpSpanID, count := range sqlPerHTTPSpan {
			assert.Equal(ct, 1, count,
				"HTTP span %s has %d SQL descendants: a stale server thread trace mis-parents SQL from later requests",
				httpSpanID, count)
		}
	}, testTimeout, 100*time.Millisecond)
}

// testPythonSQLPipeline exercises the regression from issue #1464: the
// /pipeline endpoint batches several extended-protocol statements into one TCP
// segment (more than k_pg_messages_in_packet_max Postgres messages), which the
// eBPF classifier used to reject. accounting.invoices is only queried by this
// endpoint, so finding its span proves the multi-message connection was
// classified as Postgres.
func testPythonSQLPipeline(t *testing.T, comm, url, db string) {
	t.Helper()

	urlPath := "/pipeline"
	ti.DoHTTPGet(t, url+urlPath, 200)

	assertSQLOperation(t, comm, "SELECT", "accounting.invoices", db)
}

func testPythonPostgres(t *testing.T) {
	testCaseURL := "http://localhost:8381"
	comm := "main"
	table := "accounting.contacts"
	db := "postgresql"

	waitForSQLTestComponentsWithDB(t, testCaseURL, "/query", db)

	assertHTTPRequests(t, comm, "/query")
	testPythonSQLQuery(t, comm, testCaseURL, table, db)
	testPythonSQLPreparedStatements(t, comm, testCaseURL, table, db)
	testPythonSQLPipeline(t, comm, testCaseURL, db)
	testPythonSQLStoredProcedure(t, testCaseURL+"/call", "accounting.archive_invoices", "CALL accounting.archive_invoices(1)", db, 1)
	testPythonSQLStoredProcedure(t, testCaseURL+"/prepcall", "accounting.archive_invoices", "CALL accounting.archive_invoices($1)", db, 2)
	testPythonSQLError(t, comm, testCaseURL, db)
}

func testPythonPostgresAfterHeaders(t *testing.T, testCaseURL string) {
	comm := "main_sync"
	table := "accounting.contacts"
	db := "postgresql"

	waitForSQLTestComponentsWithDB(t, testCaseURL, "/query", db)
	testPythonSQLQueryAfterHeaders(t, comm, testCaseURL, table)
}

func testPythonSQLBigQuery(t *testing.T, comm, url, table, db string) {
	t.Helper()

	urlPath := "/bigquery"
	ti.DoHTTPGet(t, url+urlPath, 200)

	dbOperation := "SELECT " + table

	params := neturl.Values{}
	params.Add("service", comm)
	params.Add("operation", dbOperation)
	fullURL := fmt.Sprintf("%s?%s", jaegerQueryURL, params.Encode())

	queryPrefix := "SELECT * FROM actor WHERE actor_id IN (1, 2, 3,"

	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		resp, err := getJaeger(fullURL)
		require.NoError(ct, err)
		assert.NotNil(ct, resp)
		assert.Equal(ct, http.StatusOK, resp.StatusCode)

		var tq jaeger.TracesQuery
		require.NoError(ct, json.NewDecoder(resp.Body).Decode(&tq))
		traces := tq.FindBySpan(jaeger.Tag{Key: "db.operation.name", Type: "string", Value: "SELECT"})
		assert.GreaterOrEqual(ct, len(traces), 1)

		var found bool
		for _, trace := range traces {
			span := trace.Spans[0]
			tag, ok := jaeger.FindIn(span.Tags, "db.query.text")
			if !ok {
				continue
			}
			queryText, _ := tag.Value.(string)
			if !strings.HasPrefix(queryText, queryPrefix) {
				continue
			}
			found = true

			assert.Equal(ct, dbOperation, span.OperationName)
			assert.Len(ct, queryText, 5000, "expected query of 5000 chars, got %d chars", len(queryText))

			tag, ok = jaeger.FindIn(span.Tags, "db.system.name")
			assert.True(ct, ok)
			assert.Equal(ct, db, tag.Value)

			tag, ok = jaeger.FindIn(span.Tags, "db.collection.name")
			assert.True(ct, ok)
			assert.Equal(ct, table, tag.Value)
			break
		}
		assert.True(ct, found, "no trace found with large query text starting with %q", queryPrefix)
	}, testTimeout, 100*time.Millisecond)
}

func testPythonMySQL(t *testing.T) {
	testCaseURL := "http://localhost:8381"
	comm := "main"
	table := "actor"
	db := "mysql"

	waitForSQLTestComponentsWithDB(t, testCaseURL, "/query", db)

	assertHTTPRequests(t, comm, "/query")
	testPythonSQLQuery(t, comm, testCaseURL, table, db)
	testPythonSQLPreparedStatements(t, comm, testCaseURL, table, db)
	testPythonSQLBigQuery(t, comm, testCaseURL, table, db)
	testPythonSQLStoredProcedure(t, testCaseURL+"/call", "film_in_stock", "CALL film_in_stock(1, 1, @film_count)", db, 1)
	testPythonSQLStoredProcedure(t, testCaseURL+"/prepcall", "film_in_stock", "CALL film_in_stock(?, ?, @film_count)", db, 2)
	testPythonSQLShowCreate(t, comm, testCaseURL, table, db)
	testPythonSQLError(t, comm, testCaseURL, db)
	// caching_sha2_password accepts a plaintext login only after a TLS login has cached the password.
	testPythonMySQLNewConnection(t, comm, testCaseURL+"/newconnquery_tls", "film")
	testPythonMySQLNewConnection(t, comm, testCaseURL+"/newconnquery", "category")
	testPythonMySQLCallError(t, comm, testCaseURL)
}

func testPythonMySQLCallError(t *testing.T, comm, url string) {
	t.Helper()

	ti.DoHTTPGet(t, url+"/callerror", 200)

	assertSQLStatement(t, comm, "CALL missing_procedure", "CALL missing_procedure()", map[string]string{
		"db.system.name":           "mysql",
		"db.operation.name":        "CALL",
		"db.stored_procedure.name": "missing_procedure",
		"db.response.status_code":  "1305",
		"error.type":               "#42000",
	})
}

func testPythonMySQLNewConnection(t *testing.T, comm, url, table string) {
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
		span := traces[len(traces)-1].Spans[0]

		assert.Equal(ct, dbOperation, span.OperationName)

		tag, found := jaeger.FindIn(span.Tags, "db.system.name")
		assert.True(ct, found)
		assert.Equal(ct, "mysql", tag.Value)

		tag, found = jaeger.FindIn(span.Tags, "db.namespace")
		assert.True(ct, found)
		assert.Equal(ct, "sakila", tag.Value)
	}, testTimeout, 100*time.Millisecond)
}

func testREDMetricsForPythonSQLSSL(t *testing.T, url, comm, namespace string) {
	urlPath := "/query"

	// Call 3 times the instrumented service, forcing it to:
	// - take a large JSON file
	// - returning a 200 code
	for range 4 {
		ti.DoHTTPGet(t, url+urlPath, 200)
	}

	// Eventually, Prometheus would make this query visible
	pq := promtest.Client{HostPort: prometheusHostPort}
	var results []promtest.Result
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		var err error
		results, err = pq.Query(`db_client_operation_duration_seconds_count{` +
			`db_operation_name="SELECT",` +
			`service_namespace="` + namespace + `"}`)
		require.NoError(ct, err)
		enoughPromResults(ct, results)
		val := totalPromCount(ct, results)
		assert.LessOrEqual(ct, 3, val)
	}, testTimeout, 100*time.Millisecond)

	// Look for a trace with SELECT accounting.contacts
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		resp, err := getJaeger(jaegerQueryURL + "?service=" + comm + "&operation=SELECT%20accounting.contacts")
		require.NoError(ct, err)
		if resp == nil {
			return
		}
		require.Equal(ct, http.StatusOK, resp.StatusCode)
		var tq jaeger.TracesQuery
		require.NoError(ct, json.NewDecoder(resp.Body).Decode(&tq))
		traces := tq.FindBySpan(jaeger.Tag{Key: "db.operation.name", Type: "string", Value: "SELECT"})
		assert.LessOrEqual(ct, 1, len(traces))
	}, testTimeout, 100*time.Millisecond)

	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		resp, err := getJaeger(jaegerQueryURL + "?service=" + comm + "&operation=GET%20%2Fquery")
		require.NoError(ct, err)
		if resp == nil {
			return
		}
		require.Equal(ct, http.StatusOK, resp.StatusCode)
		var tq jaeger.TracesQuery
		require.NoError(ct, json.NewDecoder(resp.Body).Decode(&tq))
		traces := tq.FindBySpan(jaeger.Tag{Key: "url.path", Type: "string", Value: "/query"})
		require.LessOrEqual(ct, 1, len(traces))
		trace := traces[0]
		// Check the information of the parent span
		res := trace.FindByOperationName("GET /query", "")
		require.Len(ct, res, 1)
	}, testTimeout, 100*time.Millisecond)
}

func testREDMetricsPythonSQLSSL(t *testing.T) {
	for _, testCaseURL := range []string{
		"https://localhost:8381",
	} {
		t.Run(testCaseURL, func(t *testing.T) {
			waitForTestComponentsSub(t, testCaseURL, "/query")
			testREDMetricsForPythonSQLSSL(t, testCaseURL, "main_ssl", "integration-test")
		})
	}
}

func testPythonSQLMultiPacketResponse(t *testing.T, comm, url, table, db string) {
	t.Helper()

	ti.DoHTTPGet(t, url+"/largeresult", 200)

	assertSQLOperation(t, comm, "SELECT", table, db)
}

func testPythonMSSQL(t *testing.T) {
	testCaseURL := "http://localhost:8381"
	comm := "main"
	table := "actor"
	db := "microsoft.sql_server"

	waitForSQLTestComponentsWithDB(t, testCaseURL, "/query", db)

	assertHTTPRequests(t, comm, "/query")
	testPythonSQLQuery(t, comm, testCaseURL, table, db)
	testPythonSQLPreparedStatements(t, comm, testCaseURL, table, db)
	testPythonSQLError(t, comm, testCaseURL, db)
	testPythonSQLMultiPacketResponse(t, comm, testCaseURL, "bulk_actor", db)
}
