// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package integration // import "go.opentelemetry.io/obi/internal/test/integration"

import (
	"fmt"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/internal/test/integration/components/promtest"
	ti "go.opentelemetry.io/obi/pkg/test/integration"
)

func testREDMetricsForPythonHTTPLibrary(t *testing.T, url, comm, namespace string) {
	urlPath := "/greeting"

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
		results, err = pq.Query(`http_server_request_duration_seconds_count{` +
			`http_request_method="GET",` +
			`http_response_status_code="200",` +
			`service_namespace="` + namespace + `",` +
			`service_name="` + comm + `",` +
			`http_route="` + urlPath + `"}`)
		require.NoError(ct, err)
		enoughPromResults(ct, results)
		val := totalPromCount(ct, results)
		assert.LessOrEqual(ct, 3, val)
		if len(results) > 0 {
			res := results[0]
			addr := res.Metric["client_address"]
			assert.NotNil(ct, addr)
		}
	}, testTimeout, 100*time.Millisecond)
}

func testREDMetricsForPythonRoutes(t *testing.T, url, comm, namespace string) {
	tests := []struct {
		path  string
		route string
	}{
		{path: "/api/customers/42", route: "/api/customers/<customer_id>"},
		{path: "/files/a/b/c/d", route: "/files/<path:files>"},
	}
	for _, tc := range tests {
		t.Run(tc.path, func(t *testing.T) {
			for range 4 {
				ti.DoHTTPGet(t, url+tc.path, 200)
			}

			pq := promtest.Client{HostPort: prometheusHostPort}
			var results []promtest.Result
			require.EventuallyWithT(t, func(ct *assert.CollectT) {
				var err error
				results, err = pq.Query(`http_server_request_duration_seconds_count{` +
					`http_request_method="GET",` +
					`http_response_status_code="200",` +
					`service_namespace="` + namespace + `",` +
					`service_name="` + comm + `",` +
					`http_route="` + tc.route + `"}`)
				require.NoError(ct, err)
				enoughPromResults(ct, results)
				assert.LessOrEqual(ct, 3, totalPromCount(ct, results))
			}, testTimeout, 100*time.Millisecond)
		})
	}
}

func testREDMetricsTimeoutForPythonHTTPLibrary(t *testing.T, url, comm, namespace string) {
	urlPath := "/black_hole"

	doHTTPGetWithTimeout(t, url+urlPath, 3*time.Second)

	// Eventually, Prometheus would make this query visible
	pq := promtest.Client{HostPort: prometheusHostPort}
	var results []promtest.Result
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		var err error
		results, err = pq.Query(`http_server_request_duration_seconds_count{` +
			`http_request_method="GET",` +
			`http_response_status_code="408",` +
			`service_namespace="` + namespace + `",` +
			`service_name="` + comm + `",` +
			`http_route="` + urlPath + `"}`)
		require.NoError(ct, err)
		enoughPromResults(ct, results)
		val := totalPromCount(ct, results)
		assert.LessOrEqual(ct, 1, val)
		if len(results) > 0 {
			res := results[0]
			addr := res.Metric["client_address"]
			assert.NotNil(ct, addr)
		}
	}, testTimeout, 100*time.Millisecond)
}

func testREDMetricsDNSForPython(t *testing.T, url, comm, namespace string) {
	for range 4 {
		ti.DoHTTPGet(t, url+"/ok_dns", 200)
		ti.DoHTTPGet(t, url+"/bad_dns", 200)
	}

	// Eventually, Prometheus would make this query visible
	pq := promtest.Client{HostPort: prometheusHostPort}
	var results []promtest.Result
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		var err error
		results, err = pq.Query(`dns_lookup_duration_seconds_count{` +
			`dns_question_name="opentelemetry.io.",` +
			`service_namespace="` + namespace + `",` +
			`service_name="` + comm + `"}`)
		require.NoError(ct, err)
		enoughPromResults(ct, results)
		val := totalPromCount(ct, results)
		assert.LessOrEqual(ct, 1, val)

		results, err = pq.Query(`dns_lookup_duration_seconds_count{` +
			`dns_question_name="www.opentelemetry.invalid.",` +
			`error_type="NXDomain",` +
			`service_namespace="` + namespace + `",` +
			`service_name="` + comm + `"}`)
		require.NoError(ct, err)
		enoughPromResults(ct, results)
		val = totalPromCount(ct, results)
		assert.LessOrEqual(ct, 1, val)
	}, testTimeout, 100*time.Millisecond)
}

func testResponseBodySizeForPython(t *testing.T, url, comm string) {
	ti.DoHTTPGet(t, url+"/fetch_chunks", 200)

	pq := promtest.Client{HostPort: prometheusHostPort}
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		server := averagePerResponse(ct, pq, "http_server_response_body_size_bytes",
			`service_name="`+comm+`",http_route="/chunks"`)
		client := averagePerResponse(ct, pq, "http_client_response_body_size_bytes",
			`service_name="`+comm+`",url_template="/chunks"`)

		// Five 1000 byte chunks and their framing are 5040 bytes, headers come on top.
		assert.GreaterOrEqual(ct, server, 5040.0)
		assert.Less(ct, server, 6000.0)
		// Both sides see the same bytes, however the client splits its reads.
		assert.InDelta(ct, server, client, 1)
	}, testTimeout, 100*time.Millisecond)
}

func averagePerResponse(ct *assert.CollectT, pq promtest.Client, metric, selector string) float64 {
	results, err := pq.Query(fmt.Sprintf("sum(%[1]s_sum{%[2]s}) / sum(%[1]s_count{%[2]s})", metric, selector))
	require.NoError(ct, err)
	enoughPromResults(ct, results)
	value, err := strconv.ParseFloat(fmt.Sprint(results[0].Value[1]), 64)
	require.NoError(ct, err)
	return value
}

func testREDMetricsPythonHTTP(t *testing.T) {
	for _, testCaseURL := range []string{
		"http://localhost:8381",
	} {
		t.Run(testCaseURL, func(t *testing.T) {
			waitForTestComponents(t, testCaseURL)
			testREDMetricsForPythonHTTPLibrary(t, testCaseURL, "python-testserver", "integration-test")
			testREDMetricsForPythonRoutes(t, testCaseURL, "python-testserver", "integration-test")
			testResponseBodySizeForPython(t, testCaseURL, "python-testserver")
		})
	}
}

func testREDMetricsTimeoutPythonHTTP(t *testing.T) {
	for _, testCaseURL := range []string{
		"http://localhost:8381",
	} {
		t.Run(testCaseURL, func(t *testing.T) {
			waitForTestComponents(t, testCaseURL)
			testREDMetricsTimeoutForPythonHTTPLibrary(t, testCaseURL, "python-testserver", "integration-test")
		})
	}
}

func testREDMetricsDNSPython(t *testing.T) {
	for _, testCaseURL := range []string{
		"http://localhost:8381",
	} {
		t.Run(testCaseURL, func(t *testing.T) {
			waitForTestComponents(t, testCaseURL)
			testREDMetricsDNSForPython(t, testCaseURL, "python-testserver", "integration-test")
		})
	}
}

func testREDMetricsPythonHTTPS(t *testing.T) {
	for _, testCaseURL := range []string{
		"https://localhost:8381",
	} {
		t.Run(testCaseURL, func(t *testing.T) {
			waitForTestComponents(t, testCaseURL)
			testREDMetricsForPythonHTTPLibrary(t, testCaseURL, "python-testserver", "integration-test")
		})
	}
}

func checkReportedPythonEvents(t *testing.T, comm, namespace string, numEvents int) {
	urlPath := "/greeting"

	// Eventually, Prometheus would make this query visible
	pq := promtest.Client{HostPort: prometheusHostPort}
	var results []promtest.Result
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		var err error
		results, err = pq.Query(`http_server_request_duration_seconds_count{` +
			`http_request_method="GET",` +
			`http_response_status_code="200",` +
			`service_namespace="` + namespace + `",` +
			`service_name="` + comm + `",` +
			`http_route="` + urlPath + `"}`)
		require.NoError(ct, err)
		enoughPromResults(ct, results)
		val := totalPromCount(ct, results)
		assert.LessOrEqual(ct, val, numEvents)
		if len(results) > 0 {
			res := results[0]
			addr := res.Metric["client_address"]
			assert.NotNil(ct, addr)
		}
	}, testTimeout, 100*time.Millisecond)
}

// forked children exit before discovery sees them; calls after exec wait for discovery
func testForkedChildrenPython(t *testing.T) {
	const (
		url  = "http://localhost:8381"
		jobs = 5
	)
	waitForTestComponents(t, url)

	ti.DoHTTPGet(t, url+"/fork/"+strconv.Itoa(jobs), 200)
	ti.DoHTTPGet(t, url+"/exec/"+strconv.Itoa(jobs), 200)

	pq := promtest.Client{HostPort: prometheusHostPort}
	count := func(ct require.TestingT, metric, status string) int {
		results, err := pq.Query(metric + `{http_response_status_code="` + status + `",` +
			`service_namespace="integration-test",service_name="python-testserver"}`)
		require.NoError(ct, err)
		return totalPromCount(ct, results)
	}

	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		assert.Equal(ct, jobs, count(ct, "http_client_request_duration_seconds_count", "230"),
			"each forked child's call")
		// the exec'd program's own calls had time to be reported
		assert.Equal(ct, jobs, count(ct, "http_server_request_duration_seconds_count", "231"),
			"the requests of the exec'd program")
	}, testTimeout, 100*time.Millisecond)

	assert.Never(t, func() bool {
		results, err := pq.Query(`http_client_request_duration_seconds_count{http_response_status_code="231"}`)
		return err != nil || len(results) > 0
	}, 5*time.Second, 500*time.Millisecond, "calls after exec wait for discovery to evaluate the new program")
}
