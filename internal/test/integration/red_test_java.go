// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package integration // import "go.opentelemetry.io/obi/internal/test/integration"

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/internal/test/integration/components/promtest"
	ti "go.opentelemetry.io/obi/pkg/test/integration"
)

// does a smoke test to verify that all the components that started
// asynchronously for the Java test are up and communicating properly
func waitForJavaTestComponents(t *testing.T, url string) {
	waitForTestComponentsSub(t, url, "/greeting")
}

func testREDMetricsForJavaHTTPLibrary(t *testing.T, urls []string, comm, namespace string) {
	path := "/greeting"

	// Call 3 times the instrumented service, forcing it to:
	// - take at least 30ms to respond
	// - returning a 204 code
	for range 4 {
		for _, url := range urls {
			ti.DoHTTPGet(t, url+path+"?delay=30&response=204", 204)
		}
	}

	commMatch := `service_name="` + comm + `",`
	if comm == "" {
		commMatch = ""
	}
	namespaceMatch := `service_namespace="` + namespace + `",`
	if namespace == "" {
		namespaceMatch = ""
	}

	// Eventually, Prometheus would make this query visible
	pq := promtest.Client{HostPort: prometheusHostPort}
	var results []promtest.Result
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		var err error
		results, err = pq.Query(`http_server_request_duration_seconds_count{` +
			`http_request_method="GET",` +
			`http_response_status_code="204",` +
			namespaceMatch +
			commMatch +
			`http_route="` + path + `"}`)
		require.NoError(ct, err)
		// check duration_count has 3 calls and all the arguments
		enoughPromResults(ct, results)
		if len(results) > 0 {
			val := totalPromCount(ct, results)
			assert.LessOrEqual(ct, 3, val)

			res := results[0]
			addr := res.Metric["client_address"]
			assert.NotNil(ct, addr)
		}
	}, testTimeout, 100*time.Millisecond)
}

func testREDMetricsJavaHTTP(t *testing.T, serviceName, namespace string) {
	t.Run("http://localhost:8086", func(t *testing.T) {
		waitForJavaTestComponents(t, "http://localhost:8086")
		testREDMetricsForJavaHTTPLibrary(t, []string{"http://localhost:8086"}, serviceName, namespace)
	})
}

// The test JAR is a Spring Boot application with the Maven groupId de.fstab.demo
// and no spring.application.group, so OBI infers the "fstab" namespace.
func testJavaInferredServiceNamespace(t *testing.T) {
	testREDMetricsJavaHTTP(t, "greeting-service", "fstab")

	pq := promtest.Client{HostPort: prometheusHostPort}
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		results, err := pq.Query(`http_server_request_duration_seconds_count{` +
			`job="fstab/greeting-service",` +
			`http_route="/greeting"}`)
		require.NoError(ct, err)
		assert.NotEmpty(ct, results)
	}, testTimeout, 100*time.Millisecond)
}
