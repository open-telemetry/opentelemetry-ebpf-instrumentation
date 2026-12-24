// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"encoding/json"
	"net/http"
	"path"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/internal/test/integration/components/docker"
	"go.opentelemetry.io/obi/internal/test/integration/components/jaeger"
	ti "go.opentelemetry.io/obi/pkg/test/integration"
)

func testNestedTraces(t *testing.T) {
	var traceID string

	waitForTestComponents(t, "http://localhost:5000")
	waitForTestComponents(t, "http://localhost:5002")
	waitForTestComponents(t, "http://localhost:5003")

	// give enough time for the NodeJS injector to finish
	// TODO: once we implement the instrumentation status query API, replace
	// this with  a proper check to see if the target process has finished
	// being instrumented
	t.Log("checking instrumentation status")
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		ti.DoHTTPGet(ct, "http://localhost:5000/a", 200)

		resp, err := getJaeger(jaegerQueryURL + "?service=service-a&limit=1")
		require.NoError(ct, err)
		require.NotNil(ct, resp)
		require.Equal(ct, http.StatusOK, resp.StatusCode)

		var tq jaeger.TracesQuery
		require.NoError(ct, json.NewDecoder(resp.Body).Decode(&tq))
		require.NotEmpty(ct, tq.Data)
	}, 2*time.Minute, 1*time.Second)
	t.Log("instrumentation ready")

	// Add and check for specific trace ID
	// Run couple of requests to make sure we flush out any transactions that might be
	// stuck because of our tracking of full request times
	for range 10 {
		ti.DoHTTPGet(t, "http://localhost:5000/a", 200)
	}

	routes := []struct {
		path string
		port int
	}{
		{"/a", 5000},
		{"/c", 5002},
		{"/d", 5003},
	}

	// Jaeger can return the root before the downstream spans arrive.
	var multipleTraces []jaeger.Trace
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		resp, err := getJaeger(jaegerQueryURL + "?service=service-a&operation=GET%20%2Fa")
		require.NoError(ct, err)
		require.NotNil(ct, resp)
		defer resp.Body.Close()
		require.Equal(ct, http.StatusOK, resp.StatusCode)
		var tq jaeger.TracesQuery
		require.NoError(ct, json.NewDecoder(resp.Body).Decode(&tq))
		traces := tq.FindBySpan(jaeger.Tag{Key: "url.path", Type: "string", Value: "/a"})
		require.GreaterOrEqual(ct, len(traces), 5)
		for _, trace := range traces {
			for _, route := range routes {
				operation := "GET " + route.path
				require.NotEmpty(ct, trace.FindByOperationName(operation, "server"),
					"missing %s server span in trace %s", operation, trace.TraceID)
			}
		}
		multipleTraces = traces
	}, testTimeout, 500*time.Millisecond)

	checkTrace := func(trace *jaeger.Trace, route string, port int, status int) {
		res := trace.FindByOperationName("GET "+route, "server")
		require.Len(t, res, 1)
		parent := res[0]
		require.NotEmpty(t, parent.TraceID)

		if traceID == "" {
			traceID = parent.TraceID
		} else {
			require.Equal(t, traceID, parent.TraceID)
		}

		require.NotEmpty(t, parent.SpanID)

		// check duration is at least 2us
		assert.Less(t, (2 * time.Microsecond).Microseconds(), parent.Duration)

		sd := parent.Diff(
			jaeger.Tag{Key: "http.request.method", Type: "string", Value: "GET"},
			jaeger.Tag{Key: "http.response.status_code", Type: "int64", Value: float64(status)},
			jaeger.Tag{Key: "url.path", Type: "string", Value: route},
			jaeger.Tag{Key: "server.port", Type: "int64", Value: float64(port)},
			jaeger.Tag{Key: "http.route", Type: "string", Value: route},
			jaeger.Tag{Key: "span.kind", Type: "string", Value: "server"},
		)
		assert.Empty(t, sd, sd.String())
	}

	for _, trace := range multipleTraces {
		traceID = ""
		for _, route := range routes {
			checkTrace(&trace, route.path, route.port, http.StatusOK)
		}
	}
}

func TestNodeJSMultiProc(t *testing.T) {
	compose, err := docker.ComposeSuite("docker-compose-nodemultiproc.yml", path.Join(pathOutput, "test-suite-node-multiproc.log"))
	require.NoError(t, err)

	// we are going to setup discovery directly in the configuration file
	compose.Env = append(compose.Env, `OTEL_EBPF_EXECUTABLE_PATH=`, `OTEL_EBPF_OPEN_PORT=`)
	require.NoError(t, compose.Up())

	t.Run("Nested traces", testNestedTraces)

	runWeaverValidation(t)

	require.NoError(t, compose.Close())
}

func TestNodeJSMultiProcNode12(t *testing.T) {
	compose, err := docker.ComposeSuite("docker-compose-nodemultiproc.yml", path.Join(pathOutput, "test-suite-node-multiproc-node12.log"))
	require.NoError(t, err)

	compose.Env = append(compose.Env, `OTEL_EBPF_EXECUTABLE_PATH=`, `OTEL_EBPF_OPEN_PORT=`,
		`NODEMULTIPROC_DOCKERFILE=internal/test/integration/components/nodemultiproc/Dockerfile_node12`,
		`NODEMULTIPROC_IMAGE=nodemultiproc-node12`)
	require.NoError(t, compose.Up())

	t.Run("Nested traces", testNestedTraces)

	runWeaverValidation(t)

	require.NoError(t, compose.Close())
}
