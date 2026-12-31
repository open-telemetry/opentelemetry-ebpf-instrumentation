// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	json "github.com/goccy/go-json"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/internal/test/integration/components/jaeger"
	grpcclient "go.opentelemetry.io/obi/internal/test/integration/components/testserver/grpc/client"
	ti "go.opentelemetry.io/obi/pkg/test/integration"
)

func testHTTPTracesNoTraceID(t *testing.T) {
	testHTTPTracesCommon(t, false, 200)
}

func testHTTPTraces(t *testing.T) {
	testHTTPTracesCommon(t, true, 500)
}

func testHTTPTracesCommon(t *testing.T, doTraceID bool, httpCode int) {
	var traceID string
	var parentID string

	ti.DoHTTPGet(t, instrumentedServiceStdURL+"/metrics", 200)
	ti.DoHTTPGet(t, instrumentedServiceStdURL+"/metrics", 200)

	slug := "create-trace"
	if doTraceID {
		slug = "create-trace-with-id"
		// Add and check for specific trace ID
		traceID = createTraceID()
		parentID = createParentID()
		traceparent := createTraceparent(traceID, parentID)
		doHTTPGetWithTraceparent(t, fmt.Sprintf("%s/%s?delay=10ms&status=%d", instrumentedServiceStdURL, slug, httpCode), httpCode, traceparent)
	} else {
		ti.DoHTTPGet(t, fmt.Sprintf("%s/%s?delay=10ms&status=%d", instrumentedServiceStdURL, slug, httpCode), httpCode)
	}

	var trace jaeger.Trace
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		resp, err := getJaeger(jaegerQueryURL + "?service=testserver&operation=GET%20%2F" + slug)
		require.NoError(ct, err)
		if resp == nil {
			return
		}
		require.Equal(ct, http.StatusOK, resp.StatusCode)
		var tq jaeger.TracesQuery
		require.NoError(ct, json.NewDecoder(resp.Body).Decode(&tq))
		traces := tq.FindBySpan(jaeger.Tag{Key: "url.path", Type: "string", Value: "/" + slug})
		require.Len(ct, traces, 1)
		trace = traces[0]
		require.Len(ct, trace.Spans, 3) // parent - in queue - processing
	}, testTimeout, 100*time.Millisecond)

	// Check the information of the parent span
	res := trace.FindByOperationName("GET /"+slug, "server")
	require.Len(t, res, 1)
	parent := res[0]
	require.NotEmpty(t, parent.TraceID)
	if doTraceID {
		require.Equal(t, traceID, parent.TraceID)
		// Validate that "parent" is a CHILD_OF the traceparent's "parent-id"
		childOfPID := trace.ChildrenOf(parentID)
		require.Len(t, childOfPID, 1)
	}
	require.NotEmpty(t, parent.SpanID)
	// check duration is at least 10ms
	assert.Less(t, (10 * time.Millisecond).Microseconds(), parent.Duration)
	// check span attributes
	sd := parent.Diff(
		jaeger.Tag{Key: "http.request.method", Type: "string", Value: "GET"},
		jaeger.Tag{Key: "network.protocol.version", Type: "string", Value: "1.1"},
		jaeger.Tag{Key: "http.response.status_code", Type: "int64", Value: float64(httpCode)},
		jaeger.Tag{Key: "url.path", Type: "string", Value: "/" + slug},
		jaeger.Tag{Key: "server.address", Type: "string", Value: "localhost"},
		jaeger.Tag{Key: "server.port", Type: "int64", Value: float64(8080)},
		jaeger.Tag{Key: "http.route", Type: "string", Value: "/" + slug},
		jaeger.Tag{Key: "span.kind", Type: "string", Value: "server"},
		jaeger.Tag{Key: "otel.scope.name", Type: "string", Value: "go.opentelemetry.io/obi"},
	)
	assert.Empty(t, sd, sd.String())

	// Assigned by the compose network, so only presence can be asserted.
	peerAddr, ok := jaeger.FindIn(parent.Tags, "network.peer.address")
	require.True(t, ok, "expected network.peer.address on the server span")
	assert.NotEmpty(t, peerAddr.Value)

	peerPort, ok := jaeger.FindIn(parent.Tags, "network.peer.port")
	require.True(t, ok, "expected network.peer.port on the server span")
	assert.Positive(t, peerPort.Value)

	if httpCode >= 500 {
		sd := parent.Diff(
			jaeger.Tag{Key: "otel.status_code", Type: "string", Value: "ERROR"},
		)
		assert.Empty(t, sd, sd.String())
	}

	// Check the information of the "in queue" span
	res = trace.FindByOperationName("in queue", "internal")
	require.Len(t, res, 1)
	queue := res[0]
	// Check parenthood
	p, ok := trace.ParentOf(&queue)
	require.True(t, ok)
	assert.Equal(t, parent.TraceID, p.TraceID)
	assert.Equal(t, parent.SpanID, p.SpanID)
	// check reasonable start and end times
	assert.GreaterOrEqual(t, queue.StartTime, parent.StartTime)
	assert.LessOrEqual(t,
		queue.StartTime+queue.Duration,
		parent.StartTime+parent.Duration+1) // adding 1 to tolerate inaccuracies from rounding from ns to ms
	// check span attributes
	// check span attributes
	sd = queue.Diff(
		jaeger.Tag{Key: "span.kind", Type: "string", Value: "internal"},
	)
	assert.Empty(t, sd, sd.String())

	// Check the information of the "processing" span
	res = trace.FindByOperationName("processing", "internal")
	require.Len(t, res, 1)
	processing := res[0]
	// Check parenthood
	p, ok = trace.ParentOf(&processing)
	require.True(t, ok)
	assert.Equal(t, parent.TraceID, p.TraceID)
	assert.Equal(t, parent.SpanID, p.SpanID)
	// check reasonable start and end times
	assert.GreaterOrEqual(t, processing.StartTime, queue.StartTime+queue.Duration)
	assert.LessOrEqual(t,
		processing.StartTime+processing.Duration,
		parent.StartTime+parent.Duration+1)
	sd = queue.Diff(
		jaeger.Tag{Key: "span.kind", Type: "string", Value: "internal"},
	)
	assert.Empty(t, sd, sd.String())

	// check process ID
	require.Contains(t, trace.Processes, parent.ProcessID)
	assert.Equal(t, parent.ProcessID, queue.ProcessID)
	assert.Equal(t, parent.ProcessID, processing.ProcessID)

	process := trace.Processes[parent.ProcessID]
	assert.Equal(t, "testserver", process.ServiceName)

	serviceInstance, ok := jaeger.FindIn(process.Tags, "service.instance.id")
	require.Truef(t, ok, "service.instance.id not found in tags: %v", process.Tags)
	assert.Regexp(t, `^obi:\d+$$`, serviceInstance.Value)

	jaeger.Diff([]jaeger.Tag{
		{Key: "telemetry.sdk.language", Type: "string", Value: "go"},
		{Key: "telemetry.sdk.name", Type: "string", Value: "opentelemetry"},
		{Key: "telemetry.distro.name", Type: "string", Value: "opentelemetry-ebpf-instrumentation"},
		{Key: "service.namespace", Type: "string", Value: "integration-test"},
		serviceInstance,
	}, process.Tags)
	assert.Empty(t, sd, sd.String())

	// Check that /metrics is missing from Jaeger at the same time
	resp, err := getJaeger(jaegerQueryURL + "?service=testserver&operation=GET%20%2Fmetrics")
	require.NoError(t, err)
	if resp == nil {
		return
	}
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var tq jaeger.TracesQuery
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&tq))
	traces := tq.FindBySpan(jaeger.Tag{Key: "url.path", Type: "string", Value: "/metrics"})
	require.Empty(t, traces)
}

func testHTTPTracesURLQuery(t *testing.T) {
	// Ensure OBI is attached before sending the single marker request; this
	// subtest may run first (e.g. filtered runs), without prior warm-up.
	waitForTestComponents(t, instrumentedServiceStdURL)

	// Use a unique marker value to avoid matching stale traces from earlier requests.
	// "sig" is in the default redact list, so its value must appear as REDACTED.
	ti.DoHTTPGet(t, instrumentedServiceStdURL+"/query-trace?obi_urlquery_test=1&sig=secret123", 200)

	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		resp, err := getJaeger(jaegerQueryURL + "?service=testserver&operation=GET%20%2Fquery-trace")
		require.NoError(ct, err)
		if resp == nil {
			return
		}
		defer resp.Body.Close()
		require.Equal(ct, http.StatusOK, resp.StatusCode)
		var tq jaeger.TracesQuery
		require.NoError(ct, json.NewDecoder(resp.Body).Decode(&tq))

		traces := tq.FindBySpan(jaeger.Tag{Key: "url.query", Type: "string", Value: "obi_urlquery_test=1&sig=REDACTED"})
		require.GreaterOrEqual(ct, len(traces), 1)

		spans := traces[0].FindByOperationName("GET /query-trace", "server")
		require.GreaterOrEqual(ct, len(spans), 1)
		tag, ok := jaeger.FindIn(spans[0].Tags, "url.query")
		require.True(ct, ok, "url.query tag missing from Go server span")
		assert.Equal(ct, "obi_urlquery_test=1&sig=REDACTED", tag.Value)
	}, testTimeout, 100*time.Millisecond)
}

func testHTTPTracesRestfulRoutes(t *testing.T) {
	waitForHTTPServerTrace(t, instrumentedServiceStdURL)

	const route = "/api/rolldice/{id}"

	for _, requestPath := range []string{"/api/rolldice/4", "/api/rolldice/42"} {
		t.Run(requestPath, func(t *testing.T) {
			traceID := createTraceID()
			doHTTPGetWithTraceparent(t,
				instrumentedServiceRestfulURL+requestPath,
				http.StatusOK,
				createTraceparent(traceID, createParentID()),
			)

			require.EventuallyWithT(t, func(ct *assert.CollectT) {
				resp, err := getJaeger(jaegerQueryURL + "/" + traceID)
				require.NoError(ct, err)
				defer resp.Body.Close()

				require.Equal(ct, http.StatusOK, resp.StatusCode)

				var tq jaeger.TracesQuery
				require.NoError(ct, json.NewDecoder(resp.Body).Decode(&tq))
				require.Len(ct, tq.Data, 1)

				spans := tq.Data[0].FindByOperationNameServiceAndKind(
					"GET "+route, "testserver", "server",
				)
				require.Len(ct, spans, 1)

				diff := spans[0].Diff(
					jaeger.Tag{Key: "http.route", Type: "string", Value: route},
					jaeger.Tag{Key: "url.path", Type: "string", Value: requestPath},
				)
				assert.Empty(ct, diff, diff.String())
			}, testTimeout, 100*time.Millisecond)
		})
	}
}

func testHTTPTracesEchoRoutes(t *testing.T) {
	testHTTPTracesEchoRoutesAt(t, instrumentedServiceEchoURL)
}

func testHTTPTracesEchoV4Routes(t *testing.T) {
	testHTTPTracesEchoRoutesAt(t, instrumentedServiceEchoV4URL)
}

func testHTTPTracesEchoRoutesAt(t *testing.T, baseURL string) {
	t.Helper()
	waitForHTTPServerTrace(t, instrumentedServiceStdURL)
	for _, tc := range []struct {
		method, path, route string
		status              int
	}{
		{"GET", "/api/rolldice/4", "/api/rolldice/:id", http.StatusOK},
		{"GET", "/api/rolldice/42", "/api/rolldice/:id", http.StatusOK},
		{"GET", "/api/health", "/api/health", http.StatusOK},
		{"GET", "/api/files/a/b", "/api/files/*", http.StatusOK},
		{"GET", "/api/lookup/42", "/api/lookup/:id", http.StatusOK},
		{"GET", "/api/prelookup/42", "/api/prelookup/:id", http.StatusOK},
		{"GET", "/api/with-context/42", "/api/with-context/42", http.StatusOK},
		{"GET", "/api/clone/42", "/api/clone/42", http.StatusOK},
		{"POST", "/api/rolldice/42", "/api/rolldice/:id", http.StatusMethodNotAllowed},
		{"GET", "/missing-after-match", "/missing-after-match", http.StatusNotFound},
	} {
		t.Run(tc.method+tc.path, func(t *testing.T) {
			traceID := createTraceID()
			req, err := http.NewRequest(tc.method, baseURL+tc.path, nil)
			require.NoError(t, err)
			req.Header.Set("Traceparent", createTraceparent(traceID, createParentID()))
			resp, err := testHTTPClient.Do(req)
			require.NoError(t, err)
			require.NoError(t, resp.Body.Close())
			require.Equal(t, tc.status, resp.StatusCode)
			require.EventuallyWithT(t, func(ct *assert.CollectT) {
				resp, err := getJaeger(jaegerQueryURL + "/" + traceID)
				require.NoError(ct, err)
				defer resp.Body.Close()
				require.Equal(ct, http.StatusOK, resp.StatusCode)
				var tq jaeger.TracesQuery
				require.NoError(ct, json.NewDecoder(resp.Body).Decode(&tq))
				require.Len(ct, tq.Data, 1)
				spans := tq.Data[0].FindByOperationNameServiceAndKind(tc.method+" "+tc.route, "testserver", "server")
				require.Len(ct, spans, 1)
				diff := spans[0].Diff(
					jaeger.Tag{Key: "http.route", Type: "string", Value: tc.route},
					jaeger.Tag{Key: "url.path", Type: "string", Value: tc.path},
				)
				assert.Empty(ct, diff, diff.String())
			}, testTimeout, 100*time.Millisecond)
		})
	}
}

func testGRPCTraces(t *testing.T) {
	testGRPCTracesForServiceName(t, "testserver")
}

func testGRPCTracesForServiceName(t *testing.T, svcName string) {
	require.Error(t, grpcclient.Debug(10*time.Millisecond, true)) // this call doesn't add anything, the Go SDK will generate traceID and contextID

	var trace jaeger.Trace
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		resp, err := getJaeger(jaegerQueryURL + "?service=" + svcName + "&operation=routeguide.RouteGuide%2FDebug")
		require.NoError(ct, err)
		require.Equal(ct, http.StatusOK, resp.StatusCode)
		var tq jaeger.TracesQuery
		require.NoError(ct, json.NewDecoder(resp.Body).Decode(&tq))
		traces := tq.FindBySpan(jaeger.Tag{Key: "rpc.method", Type: "string", Value: "routeguide.RouteGuide/Debug"})
		require.Len(ct, traces, 1)
		trace = traces[0]
		require.Len(ct, trace.Spans, 1) // parent
	}, testTimeout, 100*time.Millisecond)

	// Check the information of the parent span
	res := trace.FindByOperationName("routeguide.RouteGuide/Debug", "server")
	require.Len(t, res, 1)
	parent := res[0]
	require.NotEmpty(t, parent.TraceID)
	require.NotEmpty(t, parent.SpanID)
	// check duration is at least 10ms (10,000 microseconds)
	assert.Less(t, (10 * time.Millisecond).Microseconds(), parent.Duration)
	// check span attributes
	sd := parent.Diff(
		jaeger.Tag{Key: "server.port", Type: "int64", Value: float64(5051)},
		jaeger.Tag{Key: "rpc.response.status_code", Type: "string", Value: "UNKNOWN"},
		jaeger.Tag{Key: "rpc.method", Type: "string", Value: "routeguide.RouteGuide/Debug"},
		jaeger.Tag{Key: "rpc.system.name", Type: "string", Value: "grpc"},
		jaeger.Tag{Key: "span.kind", Type: "string", Value: "server"},
	)
	assert.Empty(t, sd, sd.String())

	// check process ID
	require.Contains(t, trace.Processes, parent.ProcessID)
	process := trace.Processes[parent.ProcessID]
	assert.Equal(t, svcName, process.ServiceName)

	serviceInstance, ok := jaeger.FindIn(process.Tags, "service.instance.id")
	require.Truef(t, ok, "service.instance.id not found in tags: %v", process.Tags)
	assert.Regexp(t, `^obi:\d+$$`, serviceInstance.Value)

	jaeger.Diff([]jaeger.Tag{
		{Key: "telemetry.sdk.language", Type: "string", Value: "go"},
		{Key: "service.namespace", Type: "string", Value: "integration-test"},
		serviceInstance,
	}, process.Tags)
	assert.Empty(t, sd, sd.String())

	require.NoError(t, grpcclient.List()) // this call adds traceparent manually to the headers, simulates existing traceparent

	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		resp, err := getJaeger(jaegerQueryURL + "?service=" + svcName + "&operation=routeguide.RouteGuide%2FListFeatures")
		require.NoError(ct, err)
		require.Equal(ct, http.StatusOK, resp.StatusCode)
		var tq jaeger.TracesQuery
		require.NoError(ct, json.NewDecoder(resp.Body).Decode(&tq))
		traces := tq.FindBySpan(jaeger.Tag{Key: "rpc.method", Type: "string", Value: "routeguide.RouteGuide/ListFeatures"})
		require.Len(ct, traces, 1)
		trace = traces[0]
	}, testTimeout, 100*time.Millisecond)

	// Check the information of the parent span
	res = trace.FindByOperationName("routeguide.RouteGuide/ListFeatures", "server")
	require.Len(t, res, 1)
	parent = res[0]
	require.NotEmpty(t, parent.TraceID)
	require.NotEmpty(t, parent.SpanID)

	/*
	 The code for grpc Ping() generates spans like these:
	 00-000000000000038b0000000000000000-000000000000038b-01

	 The traceID and spanID increase by one in tandem and it loops forever.
	 We check that the traceID has that 16 character 0 suffix and then we
	 use the first 16 characters for looking up by Parent span.

	 Finding a traceID like the custom pattern means that our traceparent
	 extraction in eBPF works.
	*/
	require.NotEmpty(t, parent.TraceID)
	require.True(t, strings.HasSuffix(parent.TraceID, "0000000000000000"))

	pparent := parent.TraceID[:16]
	childOfPID := trace.ChildrenOf(pparent)
	require.Len(t, childOfPID, 1)
	childSpan := childOfPID[0]
	require.Equal(t, childSpan.TraceID, parent.TraceID)
	require.Equal(t, childSpan.SpanID, parent.SpanID)
}

func testGRPCKProbeTraces(t *testing.T) {
	svcName := "testserver"
	require.Error(t, grpcclient.Debug(10*time.Millisecond, true)) // this call doesn't add anything, the Go SDK will generate traceID and contextID

	var trace jaeger.Trace
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		resp, err := getJaeger(jaegerQueryURL + "?service=" + svcName + "&operation=routeguide.RouteGuide%2FDebug")
		require.NoError(ct, err)
		require.Equal(ct, http.StatusOK, resp.StatusCode)
		var tq jaeger.TracesQuery
		require.NoError(ct, json.NewDecoder(resp.Body).Decode(&tq))
		traces := tq.FindBySpan(jaeger.Tag{Key: "rpc.method", Type: "string", Value: "routeguide.RouteGuide/Debug"})
		require.Len(ct, traces, 1)
		trace = traces[0]
		require.Len(ct, trace.Spans, 1) // single span for kprobes, we don't track goroutines
	}, testTimeout, 100*time.Millisecond)

	// Check the information of the parent span
	res := trace.FindByOperationName("routeguide.RouteGuide/Debug", "server")
	require.Len(t, res, 1)
	parent := res[0]
	require.NotEmpty(t, parent.TraceID)
	require.NotEmpty(t, parent.SpanID)
	// check duration is at least 10ms (10,000 microseconds)
	assert.Less(t, (10 * time.Millisecond).Microseconds(), parent.Duration)
	// check span attributes
	sd := parent.Diff(
		jaeger.Tag{Key: "server.port", Type: "int64", Value: float64(5051)},
		jaeger.Tag{Key: "rpc.response.status_code", Type: "string", Value: "UNKNOWN"},
		jaeger.Tag{Key: "rpc.method", Type: "string", Value: "routeguide.RouteGuide/Debug"},
		jaeger.Tag{Key: "rpc.system.name", Type: "string", Value: "grpc"},
		jaeger.Tag{Key: "span.kind", Type: "string", Value: "server"},
	)
	assert.Empty(t, sd, sd.String())
}

func testHTTPTracesKProbes(t *testing.T, serviceName string, validateInstanceID bool, sdkLanguage string) {
	var traceID string
	var parentID string

	waitForTestComponents(t, "http://localhost:3031")

	// Add and check for specific trace ID
	traceID = createTraceID()
	parentID = createParentID()
	traceparent := createTraceparent(traceID, parentID)
	doHTTPGetWithTraceparent(t, "http://localhost:3031/bye", 200, traceparent)

	var trace jaeger.Trace
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		resp, err := getJaeger(jaegerQueryURL + "?service=" + serviceName + "&operation=GET%20%2Fbye")
		require.NoError(ct, err)
		if resp == nil {
			return
		}
		require.Equal(ct, http.StatusOK, resp.StatusCode)
		var tq jaeger.TracesQuery
		require.NoError(ct, json.NewDecoder(resp.Body).Decode(&tq))
		traces := tq.FindBySpan(jaeger.Tag{Key: "url.path", Type: "string", Value: "/bye"})
		require.Len(ct, traces, 1)
		trace = traces[0]
	}, testTimeout, 100*time.Millisecond)

	// Check the information of the parent span
	res := trace.FindByOperationName("GET /bye", "server")
	require.Len(t, res, 1)
	parent := res[0]
	require.NotEmpty(t, parent.TraceID)
	require.Equal(t, traceID, parent.TraceID)

	// Validate that "parent" is a CHILD_OF the traceparent's "parent-id"
	childOfPID := trace.ChildrenOf(parentID)
	require.Len(t, childOfPID, 1)

	require.NotEmpty(t, parent.SpanID)
	// check duration is at least 2us
	assert.Less(t, (2 * time.Microsecond).Microseconds(), parent.Duration)
	// check span attributes
	sd := parent.Diff(
		jaeger.Tag{Key: "http.request.method", Type: "string", Value: "GET"},
		jaeger.Tag{Key: "http.response.status_code", Type: "int64", Value: float64(200)},
		jaeger.Tag{Key: "url.path", Type: "string", Value: "/bye"},
		jaeger.Tag{Key: "server.port", Type: "int64", Value: float64(3030)},
		jaeger.Tag{Key: "http.route", Type: "string", Value: "/bye"},
		jaeger.Tag{Key: "span.kind", Type: "string", Value: "server"},
	)
	assert.Empty(t, sd, sd.String())

	process := trace.Processes[parent.ProcessID]
	assert.Equal(t, serviceName, process.ServiceName)

	serviceInstance, ok := jaeger.FindIn(process.Tags, "service.instance.id")
	require.Truef(t, ok, "service.instance.id not found in tags: %v", process.Tags)
	if validateInstanceID {
		assert.Regexp(t, `^integration-test\.`+serviceName+`\.`, serviceInstance.Value)
	}

	pd := jaeger.Diff([]jaeger.Tag{
		{Key: "telemetry.sdk.language", Type: "string", Value: sdkLanguage},
		{Key: "telemetry.sdk.name", Type: "string", Value: "opentelemetry"},
		{Key: "telemetry.distro.name", Type: "string", Value: "opentelemetry-ebpf-instrumentation"},
		{Key: "service.namespace", Type: "string", Value: "integration-test"},
		serviceInstance,
	}, process.Tags)
	assert.Empty(t, pd, pd.String())
}

func testHTTPTracesNestedCalls(t *testing.T) {
	var traceID string
	var parentID string

	waitForTestComponents(t, "http://localhost:8082")

	// Add and check for specific trace ID
	traceID = createTraceID()
	parentID = createParentID()
	traceparent := createTraceparent(traceID, parentID)
	doHTTPGetWithTraceparent(t, "http://localhost:8082/echo", 203, traceparent)
	// Do some requests to make sure we see all events
	for range 10 {
		ti.DoHTTPGet(t, "http://localhost:8082/metrics", 200)
	}

	var trace jaeger.Trace
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		resp, err := getJaeger(jaegerQueryURL + "?service=testserver&operation=GET%20%2Fecho")
		require.NoError(ct, err)
		if resp == nil {
			return
		}
		require.Equal(ct, http.StatusOK, resp.StatusCode)
		var tq jaeger.TracesQuery
		require.NoError(ct, json.NewDecoder(resp.Body).Decode(&tq))
		traces := tq.FindBySpan(jaeger.Tag{Key: "url.path", Type: "string", Value: "/echo"})
		require.Len(ct, traces, 1)
		trace = traces[0]
	}, testTimeout, 100*time.Millisecond)

	// Check the information of the parent span
	res := trace.FindByOperationName("GET /echo", "server")
	require.Len(t, res, 1)
	server := res[0]
	require.NotEmpty(t, server.TraceID)
	require.Equal(t, traceID, server.TraceID)
	// Validate that "server" is a CHILD_OF the traceparent's "parent-id"
	childOfPID := trace.ChildrenOf(parentID)
	require.Len(t, childOfPID, 1)
	require.NotEmpty(t, server.SpanID)

	// check span attributes
	sd := server.Diff(
		jaeger.Tag{Key: "http.request.method", Type: "string", Value: "GET"},
		jaeger.Tag{Key: "http.response.status_code", Type: "int64", Value: float64(203)},
		jaeger.Tag{Key: "url.path", Type: "string", Value: "/echo"},
		jaeger.Tag{Key: "server.port", Type: "int64", Value: float64(8082)},
		jaeger.Tag{Key: "http.route", Type: "string", Value: "/echo"},
		jaeger.Tag{Key: "span.kind", Type: "string", Value: "server"},
		jaeger.Tag{Key: "span.metrics.skip", Type: "bool", Value: bool(true)},
	)
	assert.Empty(t, sd, sd.String())

	// Check the information of the "in queue" span
	res = trace.FindByOperationName("in queue", "internal")
	require.GreaterOrEqual(t, len(res), 1)

	var queue *jaeger.Span

	for i := range res {
		r := &res[i]
		// Check parenthood
		p, ok := trace.ParentOf(r)

		if ok {
			if p.TraceID == server.TraceID && p.SpanID == server.SpanID {
				queue = r
				break
			}
		}
	}
	require.NotNil(t, queue)
	// check span attributes
	sd = queue.Diff(
		jaeger.Tag{Key: "span.kind", Type: "string", Value: "internal"},
	)
	assert.Empty(t, sd, sd.String())

	// Check the information of the "processing" span
	res = trace.FindByOperationName("processing", "internal")
	require.GreaterOrEqual(t, len(res), 1)

	var processing *jaeger.Span

	for i := range res {
		r := &res[i]
		// Check parenthood
		p, ok := trace.ParentOf(r)

		if ok {
			if p.TraceID == server.TraceID && p.SpanID == server.SpanID {
				processing = r
				break
			}
		}
	}

	require.NotNil(t, processing)
	sd = queue.Diff(
		jaeger.Tag{Key: "span.kind", Type: "string", Value: "internal"},
	)
	assert.Empty(t, sd, sd.String())

	res = trace.FindByOperationName("GET /echoBack", "client")
	require.Len(t, res, 1)
	client := res[0]
	// Check parenthood
	p, ok := trace.ParentOf(&client)
	require.True(t, ok)
	assert.Equal(t, processing.TraceID, p.TraceID)
	assert.Equal(t, processing.SpanID, p.SpanID)
	sd = client.Diff(
		jaeger.Tag{Key: "http.request.method", Type: "string", Value: "GET"},
		jaeger.Tag{Key: "http.response.status_code", Type: "int64", Value: float64(203)},
		jaeger.Tag{Key: "url.full", Type: "string", Value: "http://localhost:8080/echoBack?delay=20ms&status=203"},
		jaeger.Tag{Key: "server.port", Type: "int64", Value: float64(8080)}, // client call is to 8080
		jaeger.Tag{Key: "span.kind", Type: "string", Value: "client"},
	)
	assert.Empty(t, sd, sd.String())
}

func testHTTPTracesNestedClient(t *testing.T) {
	testHTTPTracesNestedCalls(t)
}

func testHTTPTracesNestedBigHeader(t *testing.T) {
	waitForTestComponents(t, "http://localhost:8080")

	traceID := createTraceID()
	parentID := createParentID()
	traceparent := createTraceparent(traceID, parentID)
	doHTTPGetWithTraceparent(t, "http://localhost:8080/echoBigHeader", 203, traceparent)
	// Do some requests to make sure we see all events
	for range 10 {
		ti.DoHTTPGet(t, "http://localhost:8080/metrics", 200)
	}

	var trace jaeger.Trace
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		resp, err := getJaeger(jaegerQueryURL + "?service=testserver&operation=GET%20%2FechoBigHeader")
		require.NoError(ct, err)
		if resp == nil {
			return
		}
		require.Equal(ct, http.StatusOK, resp.StatusCode)
		var tq jaeger.TracesQuery
		require.NoError(ct, json.NewDecoder(resp.Body).Decode(&tq))
		traces := tq.FindBySpan(jaeger.Tag{Key: "url.path", Type: "string", Value: "/echoBigHeader"})
		require.Len(ct, traces, 1)
		trace = traces[0]
	}, testTimeout, 100*time.Millisecond)

	res := trace.FindByOperationName("GET /echoBigHeader", "server")
	require.Len(t, res, 1)
	server := res[0]
	require.Equal(t, traceID, server.TraceID)
	// Validate that "server" is a CHILD_OF the traceparent's "parent-id"
	require.Len(t, trace.ChildrenOf(parentID), 1)

	res = trace.FindByOperationName("GET /echoBack", "client")
	require.Len(t, res, 1)
	client := res[0]
	require.Equal(t, traceID, client.TraceID)

	res = trace.FindByOperationName("GET /echoBack", "server")
	require.Len(t, res, 1)
	inner := res[0]
	p, ok := trace.ParentOf(&inner)
	require.True(t, ok)
	assert.Equal(t, client.SpanID, p.SpanID)
}

func testHTTPTracesNestedClientWithContextPropagation(t *testing.T) {
	testHTTPTracesNestedCalls(t)
}

//nolint:cyclop
func testHTTP2GRPCTracesNestedCalls(t *testing.T, contextPropagation bool) {
	var traceID string
	var parentID string

	waitForTestComponents(t, "http://localhost:8080")

	// Add and check for specific trace ID
	traceID = createTraceID()
	parentID = createParentID()
	traceparent := createTraceparent(traceID, parentID)
	doHTTPGetWithTraceparent(t, "http://localhost:8080/echoCall", 204, traceparent)
	// Do some requests to make sure we see all events
	for range 10 {
		ti.DoHTTPGet(t, "http://localhost:8080/metrics", 200)
	}

	var trace jaeger.Trace
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		resp, err := getJaeger(jaegerQueryURL + "?service=testserver&operation=GET%20%2FechoCall")
		require.NoError(ct, err)
		if resp == nil {
			return
		}
		require.Equal(ct, http.StatusOK, resp.StatusCode)
		var tq jaeger.TracesQuery
		require.NoError(ct, json.NewDecoder(resp.Body).Decode(&tq))
		traces := tq.FindBySpan(jaeger.Tag{Key: "url.path", Type: "string", Value: "/echoCall"})
		require.Len(ct, traces, 1)
		trace = traces[0]
	}, testTimeout, 100*time.Millisecond)

	// Check the information of the parent span
	res := trace.FindByOperationName("GET /echoCall", "server")
	require.Len(t, res, 1)
	server := res[0]
	require.NotEmpty(t, server.TraceID)
	require.Equal(t, traceID, server.TraceID)
	// Validate that "server" is a CHILD_OF the traceparent's "parent-id"
	childOfPID := trace.ChildrenOf(parentID)
	require.Len(t, childOfPID, 1)
	require.NotEmpty(t, server.SpanID)

	// check span attributes
	sd := server.Diff(
		jaeger.Tag{Key: "http.request.method", Type: "string", Value: "GET"},
		jaeger.Tag{Key: "http.response.status_code", Type: "int64", Value: float64(204)},
		jaeger.Tag{Key: "url.path", Type: "string", Value: "/echoCall"},
		jaeger.Tag{Key: "server.port", Type: "int64", Value: float64(8080)},
		jaeger.Tag{Key: "http.route", Type: "string", Value: "/echoCall"},
		jaeger.Tag{Key: "span.kind", Type: "string", Value: "server"},
	)
	assert.Empty(t, sd, sd.String())

	numNested := 1

	// Check the information of the "in queue" span
	res = trace.FindByOperationName("in queue", "internal")
	require.Equal(t, len(res), numNested)

	var queue *jaeger.Span

	for i := range res {
		r := &res[i]
		// Check parenthood
		p, ok := trace.ParentOf(r)

		if ok {
			if p.TraceID == server.TraceID && p.SpanID == server.SpanID {
				queue = r
				break
			}
		}
	}
	require.NotNil(t, queue)
	// check span attributes
	sd = queue.Diff(
		jaeger.Tag{Key: "span.kind", Type: "string", Value: "internal"},
	)
	assert.Empty(t, sd, sd.String())

	// Check the information of the "processing" span
	res = trace.FindByOperationName("processing", "internal")
	require.Equal(t, len(res), numNested)

	var processing *jaeger.Span

	for i := range res {
		r := &res[i]
		// Check parenthood
		p, ok := trace.ParentOf(r)

		if ok {
			if p.TraceID == server.TraceID && p.SpanID == server.SpanID {
				processing = r
				break
			}
		}
	}

	require.NotNil(t, processing)
	sd = queue.Diff(
		jaeger.Tag{Key: "span.kind", Type: "string", Value: "internal"},
	)
	assert.Empty(t, sd, sd.String())

	numNestedGRPC := 1

	if contextPropagation {
		numNestedGRPC = 2
	}

	res = trace.FindByOperationName("routeguide.RouteGuide/GetFeature", "")
	require.Len(t, res, numNestedGRPC)
	for index := range res {
		grpc := res[index]
		if contextPropagation {
			assert.Equal(t, processing.TraceID, grpc.TraceID)
		}
		isClient := false

		for _, tag := range grpc.Tags {
			if tag.Key == "span.kind" && tag.Value == "client" {
				isClient = true
			}
		}

		if isClient {
			p, ok := trace.ParentOf(&grpc)
			require.True(t, ok)
			assert.Equal(t, processing.TraceID, p.TraceID)
			assert.Equal(t, processing.SpanID, p.SpanID)
		}

		sd = grpc.Diff(
			jaeger.Tag{Key: "rpc.method", Type: "string", Value: "routeguide.RouteGuide/GetFeature"},
			jaeger.Tag{Key: "rpc.response.status_code", Type: "string", Value: "OK"},
		)
		assert.Empty(t, sd, sd.String())
	}
}

func testHTTP2GRPCTracesNestedCallsNoPropagation(t *testing.T) {
	testHTTP2GRPCTracesNestedCalls(t, false)
}

func testHTTP2GRPCTracesNestedCallsWithContextPropagation(t *testing.T) {
	testHTTP2GRPCTracesNestedCalls(t, true)
}

// goNetRPCServerTags are the RPC attributes of a span OBI reports for a Go
// net/rpc JSON-RPC server, which names its methods as `Service.Method`.
func goNetRPCServerTags(service, method string) []jaeger.Tag {
	return []jaeger.Tag{
		{Key: "span.kind", Type: "string", Value: "server"},
		{Key: "rpc.system.name", Type: "string", Value: "jsonrpc"},
		{Key: "rpc.method", Type: "string", Value: service + "/" + method},
		{Key: "rpc.method_original", Type: "string", Value: service + "." + method},
		{Key: "jsonrpc.protocol.version", Type: "string", Value: "1.0"},
		{Key: "server.port", Type: "int64", Value: float64(8088)},
	}
}

func testGoJSONRPCTraces(t *testing.T) {
	params := url.Values{}
	params.Add("service", "testserver")
	params.Add("operation", "Arith/Multiply")
	jaegerURL := jaegerQueryURL + "?" + params.Encode()

	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		resp, err := jsonRPCCall(instrumentedServiceJSONRPCURL+"/jsonrpc", "Arith.Multiply", 1, []map[string]int{{"A": 7, "B": 8}})
		require.NoError(ct, err)
		resp.Body.Close()
		require.Equal(ct, http.StatusOK, resp.StatusCode)

		resp, err = getJaeger(jaegerURL)
		require.NoError(ct, err)
		if resp == nil {
			return
		}
		require.Equal(ct, http.StatusOK, resp.StatusCode)
		var tq jaeger.TracesQuery
		require.NoError(ct, json.NewDecoder(resp.Body).Decode(&tq))
		traces := tq.FindBySpan(jaeger.Tag{Key: "rpc.method", Type: "string", Value: "Arith/Multiply"})
		require.NotEmpty(ct, traces)

		res := traces[0].FindByOperationName("Arith/Multiply", "server")
		require.Len(ct, res, 1)
		span := res[0]

		sd := span.Diff(goNetRPCServerTags("Arith", "Multiply")...)
		assert.Empty(ct, sd, sd.String())

		// A JSON-RPC server span reports the RPC convention alone, not the HTTP
		// transport it was read from.
		for _, key := range []string{"http.request.method", "http.response.status_code", "url.path", "http.route"} {
			_, found := jaeger.FindIn(span.Tags, key)
			assert.False(ct, found, key)
		}
	}, testTimeout, time.Second)
}

func waitForHTTPServerTrace(t *testing.T, baseURL string) {
	t.Helper()

	path := "/smoke-" + createTraceID()
	params := url.Values{"service": {"testserver"}, "operation": {"GET " + path}}

	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		resp, err := testHTTPClient.Get(baseURL + path)
		require.NoError(ct, err)
		defer resp.Body.Close()
		require.Equal(ct, http.StatusOK, resp.StatusCode)
		_, err = io.Copy(io.Discard, resp.Body)
		require.NoError(ct, err)

		resp, err = getJaeger(jaegerQueryURL + "?" + params.Encode())
		require.NoError(ct, err)
		defer resp.Body.Close()
		require.Equal(ct, http.StatusOK, resp.StatusCode)

		var tq jaeger.TracesQuery
		require.NoError(ct, json.NewDecoder(resp.Body).Decode(&tq))
		require.NotEmpty(ct, tq.FindBySpan(
			jaeger.Tag{Key: "url.path", Type: "string", Value: path},
			jaeger.Tag{Key: "span.kind", Type: "string", Value: "server"},
		), "waiting for %s to export a server span for %s", baseURL, path)
	}, 2*time.Minute, time.Second)
}

func testNestedHTTPTracesKProbes(t *testing.T) {
	var traceID string

	waitForTestComponents(t, "http://localhost:3031")                 // nodejs
	waitForHTTPServerTrace(t, instrumentedServiceStdURL)              // go
	waitForTestComponents(t, "http://localhost:7773")                 // python
	waitForRubyTestComponents(t, "http://localhost:3041")             // ruby
	waitForTestComponentsSub(t, "http://localhost:8086", "/greeting") // java
	waitForTestComponents(t, "http://localhost:8091")                 // rust
	waitForHTTPServerTrace(t, instrumentedServiceJSONRPCURL)          // go jsonrpc

	// Add and check for specific trace ID
	// Run couple of requests to make sure we flush out any transactions that might be
	// stuck because of our tracking of full request times
	for range 10 {
		ti.DoHTTPGet(t, "http://localhost:8091/dist", 200)
	}

	// rust   -> java     -> nodejs   -> go            -> go jsonrpc -> python      -> rails
	// /dist2 -> /jtrace2 -> /traceme -> /gotracemetoo -> /jsonrpc   -> /tracemetoo -> /users

	// Get the first 5 traces
	// we might need to repeat until the traces include all the inner spans
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		resp, err := getJaeger(jaegerQueryURL + "?service=rust-service&operation=GET%20%2Fdist")
		require.NoError(ct, err)
		if resp == nil {
			return
		}
		require.Equal(ct, http.StatusOK, resp.StatusCode)
		var tq jaeger.TracesQuery
		require.NoError(ct, json.NewDecoder(resp.Body).Decode(&tq))
		traces := tq.FindBySpan(jaeger.Tag{Key: "url.path", Type: "string", Value: "/dist"})
		require.LessOrEqual(ct, 5, len(traces))

		// Validate each service individually with retries
		for _, trace := range traces {
			// Check the information of the rust parent span
			res := trace.FindByOperationName("GET /dist", "server")
			require.Len(ct, res, 1)
			parent := res[0]
			require.NotEmpty(ct, parent.TraceID)
			traceID = parent.TraceID
			require.NotEmpty(ct, parent.SpanID)
			// check duration is at least 2us
			assert.Less(ct, (2 * time.Microsecond).Microseconds(), parent.Duration)
			// check span attributes
			sd := parent.Diff(
				jaeger.Tag{Key: "http.request.method", Type: "string", Value: "GET"},
				jaeger.Tag{Key: "http.response.status_code", Type: "int64", Value: float64(200)},
				jaeger.Tag{Key: "url.path", Type: "string", Value: "/dist"},
				jaeger.Tag{Key: "server.port", Type: "int64", Value: float64(8090)},
				jaeger.Tag{Key: "http.route", Type: "string", Value: "/dist"},
				jaeger.Tag{Key: "span.kind", Type: "string", Value: "server"},
			)
			assert.Empty(ct, sd, sd.String())

			// Check the information of the java parent span
			res = trace.FindByOperationName("GET /jtrace", "server")
			require.Len(ct, res, 1, traceID)
			parent = res[0]
			require.NotEmpty(ct, parent.TraceID)
			require.Equal(ct, traceID, parent.TraceID)
			require.NotEmpty(ct, parent.SpanID)
			// check duration is at least 2us
			assert.Less(ct, (2 * time.Microsecond).Microseconds(), parent.Duration)
			// check span attributes
			sd = parent.Diff(
				jaeger.Tag{Key: "http.request.method", Type: "string", Value: "GET"},
				jaeger.Tag{Key: "http.response.status_code", Type: "int64", Value: float64(200)},
				jaeger.Tag{Key: "url.path", Type: "string", Value: "/jtrace"},
				jaeger.Tag{Key: "server.port", Type: "int64", Value: float64(8085)},
				jaeger.Tag{Key: "http.route", Type: "string", Value: "/jtrace"},
				jaeger.Tag{Key: "span.kind", Type: "string", Value: "server"},
			)
			assert.Empty(ct, sd, sd.String())

			// Check the information of the nodejs parent span
			res = trace.FindByOperationName("GET /traceme", "server")
			require.Len(ct, res, 1, traceID)
			parent = res[0]
			require.NotEmpty(ct, parent.TraceID)
			require.Equal(ct, traceID, parent.TraceID)
			require.NotEmpty(ct, parent.SpanID)
			// check duration is at least 2us
			assert.Less(ct, (2 * time.Microsecond).Microseconds(), parent.Duration)
			// check span attributes
			sd = parent.Diff(
				jaeger.Tag{Key: "http.request.method", Type: "string", Value: "GET"},
				jaeger.Tag{Key: "http.response.status_code", Type: "int64", Value: float64(200)},
				jaeger.Tag{Key: "url.path", Type: "string", Value: "/traceme"},
				jaeger.Tag{Key: "server.port", Type: "int64", Value: float64(3030)},
				jaeger.Tag{Key: "http.route", Type: "string", Value: "/traceme"},
				jaeger.Tag{Key: "span.kind", Type: "string", Value: "server"},
			)
			assert.Empty(ct, sd, sd.String())

			// Check the information of the go parent span
			res = trace.FindByOperationName("GET /gotracemetoo", "server")
			require.Len(ct, res, 1, traceID)
			parent = res[0]
			require.NotEmpty(ct, parent.TraceID)
			traceID = parent.TraceID // we reset the traceID here
			require.NotEmpty(ct, parent.SpanID)
			// check duration is at least 2us
			assert.Less(ct, (2 * time.Microsecond).Microseconds(), parent.Duration)
			// check span attributes
			sd = parent.Diff(
				jaeger.Tag{Key: "http.request.method", Type: "string", Value: "GET"},
				jaeger.Tag{Key: "http.response.status_code", Type: "int64", Value: float64(200)},
				jaeger.Tag{Key: "url.path", Type: "string", Value: "/gotracemetoo"},
				jaeger.Tag{Key: "server.port", Type: "int64", Value: float64(8080)},
				jaeger.Tag{Key: "http.route", Type: "string", Value: "/gotracemetoo"},
				jaeger.Tag{Key: "span.kind", Type: "string", Value: "server"},
			)
			assert.Empty(ct, sd, sd.String())

			// Check the information of the go jsonrpc parent span
			res = trace.FindByOperationName("Arith/Traceme", "server")
			require.Len(ct, res, 1, traceID)
			parent = res[0]
			require.Equal(ct, traceID, parent.TraceID)
			require.NotEmpty(ct, parent.SpanID)
			sd = parent.Diff(goNetRPCServerTags("Arith", "Traceme")...)
			assert.Empty(ct, sd, sd.String())

			// Check the information of the python parent span
			res = trace.FindByOperationName("GET /tracemetoo", "server")
			require.Len(ct, res, 1, traceID)
			parent = res[0]
			require.NotEmpty(ct, parent.TraceID)
			require.Equal(ct, traceID, parent.TraceID)
			require.NotEmpty(ct, parent.SpanID)
			// check duration is at least 2us
			assert.Less(ct, (2 * time.Microsecond).Microseconds(), parent.Duration)
			// check span attributes
			sd = parent.Diff(
				jaeger.Tag{Key: "http.request.method", Type: "string", Value: "GET"},
				jaeger.Tag{Key: "http.response.status_code", Type: "int64", Value: float64(200)},
				jaeger.Tag{Key: "url.path", Type: "string", Value: "/tracemetoo"},
				jaeger.Tag{Key: "server.port", Type: "int64", Value: float64(7773)},
				jaeger.Tag{Key: "http.route", Type: "string", Value: "/tracemetoo"},
				jaeger.Tag{Key: "span.kind", Type: "string", Value: "server"},
			)
			assert.Empty(ct, sd, sd.String())

			// Check the information of the rails parent span
			res = trace.FindByOperationName("GET /users", "server")
			require.Len(ct, res, 1, traceID)
			parent = res[0]
			require.NotEmpty(ct, parent.TraceID)
			require.Equal(ct, traceID, parent.TraceID)
			require.NotEmpty(ct, parent.SpanID)
			// check duration is at least 2us
			assert.Less(ct, (2 * time.Microsecond).Microseconds(), parent.Duration)
			// check span attributes
			sd = parent.Diff(
				jaeger.Tag{Key: "http.request.method", Type: "string", Value: "GET"},
				jaeger.Tag{Key: "http.response.status_code", Type: "int64", Value: float64(403)}, // something config missing in rails, but 403 is OK :)
				jaeger.Tag{Key: "url.path", Type: "string", Value: "/users"},
				jaeger.Tag{Key: "server.port", Type: "int64", Value: float64(3040)},
				jaeger.Tag{Key: "http.route", Type: "string", Value: "/users"},
				jaeger.Tag{Key: "span.kind", Type: "string", Value: "server"},
			)
			assert.Empty(ct, sd, sd.String())
		}
	}, 3*testTimeout, 100*time.Millisecond)

	// test now with a different version of Java thread pool
	for range 10 {
		ti.DoHTTPGet(t, "http://localhost:8086/jtraceA", 200)
	}

	t.Run("Traces RestClient client /jtraceA", func(t *testing.T) {
		ensureTracesMatch(t, "jtraceA")
	})
}

func ensureTracesMatch(t *testing.T, urlPath string) {
	var multipleTraces []jaeger.Trace
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		resp, err := getJaeger(jaegerQueryURL + "?service=java-service&operation=GET%20%2F" + urlPath)
		require.NoError(ct, err)
		if resp == nil {
			return
		}
		require.Equal(ct, http.StatusOK, resp.StatusCode)
		var tq jaeger.TracesQuery
		require.NoError(ct, json.NewDecoder(resp.Body).Decode(&tq))
		traces := tq.FindBySpan(jaeger.Tag{Key: "url.path", Type: "string", Value: "/" + urlPath})
		require.LessOrEqual(ct, 5, len(traces))
		multipleTraces = traces

		// Ensure all 5 traces have proper full chain Java -> Node
		for _, trace := range multipleTraces {
			var traceID string

			// Check the information of the java parent span with retry
			res := trace.FindByOperationName("GET /"+urlPath, "server")
			require.Len(ct, res, 1)
			parent := res[0]
			require.NotEmpty(ct, parent.TraceID)
			traceID = parent.TraceID
			require.NotEmpty(ct, parent.SpanID)
			// check duration is at least 2us
			assert.Less(ct, (2 * time.Microsecond).Microseconds(), parent.Duration)
			// check span attributes
			sd := parent.Diff(
				jaeger.Tag{Key: "http.request.method", Type: "string", Value: "GET"},
				jaeger.Tag{Key: "http.response.status_code", Type: "int64", Value: float64(200)},
				jaeger.Tag{Key: "url.path", Type: "string", Value: "/" + urlPath},
				jaeger.Tag{Key: "server.port", Type: "int64", Value: float64(8085)},
				jaeger.Tag{Key: "http.route", Type: "string", Value: "/" + urlPath},
				jaeger.Tag{Key: "span.kind", Type: "string", Value: "server"},
			)
			assert.Empty(ct, sd, sd.String())

			res = trace.FindByOperationName("GET /traceme", "server")
			require.Len(ct, res, 1, traceID)
			parent = res[0]
			require.NotEmpty(ct, parent.TraceID)
			require.Equal(ct, traceID, parent.TraceID)
			require.NotEmpty(ct, parent.SpanID)
			// check duration is at least 2us
			assert.Less(ct, (2 * time.Microsecond).Microseconds(), parent.Duration)
			// check span attributes
			sd = parent.Diff(
				jaeger.Tag{Key: "http.request.method", Type: "string", Value: "GET"},
				jaeger.Tag{Key: "http.response.status_code", Type: "int64", Value: float64(200)},
				jaeger.Tag{Key: "url.path", Type: "string", Value: "/traceme"},
				jaeger.Tag{Key: "server.port", Type: "int64", Value: float64(3030)},
				jaeger.Tag{Key: "http.route", Type: "string", Value: "/traceme"},
				jaeger.Tag{Key: "span.kind", Type: "string", Value: "server"},
			)
			assert.Empty(ct, sd, sd.String())
		}
	}, testTimeout, 500*time.Millisecond)
}

func testNestedHTTPSTracesKProbes(t *testing.T) {
	var traceID string

	waitForTestComponents(t, "https://localhost:8381")
	waitForRubyTestComponents(t, "https://localhost:3044")

	// Add and check for specific trace ID
	ti.DoHTTPGet(t, "https://localhost:8381/tracemetoo", 200)

	var trace jaeger.Trace
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		resp, err := getJaeger(jaegerQueryURL + "?service=python-service-ssl&operation=GET%20%2Ftracemetoo")
		require.NoError(ct, err)
		if resp == nil {
			return
		}
		require.Equal(ct, http.StatusOK, resp.StatusCode)
		var tq jaeger.TracesQuery
		require.NoError(ct, json.NewDecoder(resp.Body).Decode(&tq))
		traces := tq.FindBySpan(jaeger.Tag{Key: "url.path", Type: "string", Value: "/tracemetoo"})
		require.Len(ct, traces, 1)
		trace = traces[0]

		// Check the information of the python parent span
		res := trace.FindByOperationName("GET /tracemetoo", "server")
		require.Len(ct, res, 1)
		parent := res[0]
		require.NotEmpty(ct, parent.TraceID)
		traceID = parent.TraceID
		require.NotEmpty(ct, parent.SpanID)
		// check duration is at least 2us
		assert.Less(ct, (2 * time.Microsecond).Microseconds(), parent.Duration)
		// check span attributes
		sd := parent.Diff(
			jaeger.Tag{Key: "http.request.method", Type: "string", Value: "GET"},
			jaeger.Tag{Key: "http.response.status_code", Type: "int64", Value: float64(200)},
			jaeger.Tag{Key: "url.path", Type: "string", Value: "/tracemetoo"},
			jaeger.Tag{Key: "server.port", Type: "int64", Value: float64(8380)},
			jaeger.Tag{Key: "http.route", Type: "string", Value: "/tracemetoo"},
			jaeger.Tag{Key: "span.kind", Type: "string", Value: "server"},
		)
		assert.Empty(ct, sd, sd.String())

		// Disabled until we add PUMA reactor support, otherwise the test is flaky
		// // Check the information of the rails parent span
		// res = trace.FindByOperationName("GET /users", "server")
		// require.Len(ct, res, 1)
		// parent = res[0]
		// require.NotEmpty(ct, parent.TraceID)
		// require.Equal(ct, traceID, parent.TraceID)
		// require.NotEmpty(ct, parent.SpanID)
		// // check duration is at least 2us
		// assert.Less(ct, (2 * time.Microsecond).Microseconds(), parent.Duration)
		// // check span attributes
		// sd = parent.Diff(
		// 	jaeger.Tag{Key: "http.request.method", Type: "string", Value: "GET"},
		// 	jaeger.Tag{Key: "http.response.status_code", Type: "int64", Value: float64(403)}, // something config missing in rails, but 403 is OK :)
		// 	jaeger.Tag{Key: "url.path", Type: "string", Value: "/users"},
		// 	jaeger.Tag{Key: "server.port", Type: "int64", Value: float64(3043)},
		// 	jaeger.Tag{Key: "http.route", Type: "string", Value: "/users"},
		// 	jaeger.Tag{Key: "span.kind", Type: "string", Value: "server"},
		// )
		// assert.Empty(ct, sd, sd.String())

		// check client call (and ensure server port is correct/not swapped)
		res = trace.FindByOperationName("GET /users", "client")
		require.Len(ct, res, 1, traceID)
		parent = res[0]
		require.NotEmpty(ct, parent.TraceID)
		require.Equal(ct, traceID, parent.TraceID)
		require.NotEmpty(ct, parent.SpanID)
		// check duration is at least 2us
		assert.Less(ct, (2 * time.Microsecond).Microseconds(), parent.Duration)
		// check span attributes
		sd = parent.Diff(
			jaeger.Tag{Key: "http.request.method", Type: "string", Value: "GET"},
			jaeger.Tag{Key: "http.response.status_code", Type: "int64", Value: float64(403)},
			jaeger.Tag{Key: "server.port", Type: "int64", Value: float64(3043)},
			jaeger.Tag{Key: "span.kind", Type: "string", Value: "client"},
		)
		assert.Empty(ct, sd, sd.String())
	}, testTimeout, 100*time.Millisecond)
}

func testHTTPTracesNestedCallsTooLong(t *testing.T) {
	var parentID string

	// Run a request, since we have a single app, we should see always all requests
	ti.DoHTTPGet(t, "http://localhost:7773/slow", 200)

	var trace jaeger.Trace
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		resp, err := getJaeger(jaegerQueryURL + "?service=python-self&operation=GET%20%2Fsmoke1")
		require.NoError(ct, err)
		if resp == nil {
			return
		}
		require.Equal(ct, http.StatusOK, resp.StatusCode)
		var tq jaeger.TracesQuery
		require.NoError(ct, json.NewDecoder(resp.Body).Decode(&tq))
		traces := tq.FindBySpan(jaeger.Tag{Key: "url.path", Type: "string", Value: "/smoke1"})
		require.Len(ct, traces, 1)
		trace = traces[0]

		resp, err = getJaeger(jaegerQueryURL + "?service=python-self&operation=GET%20%2Fslow")
		require.NoError(ct, err)
		if resp == nil {
			return
		}
		require.Equal(ct, http.StatusOK, resp.StatusCode)
		require.NoError(ct, json.NewDecoder(resp.Body).Decode(&tq))
		traces = tq.FindBySpan(jaeger.Tag{Key: "url.path", Type: "string", Value: "/slow"})
		require.Len(ct, traces, 1)
		trace = traces[0]

		// Check the information of the parent span
		res := trace.FindByOperationName("GET /slow", "")
		require.Len(ct, res, 1)
		server := res[0]
		require.NotEmpty(ct, server.TraceID)
		require.NotEmpty(ct, server.SpanID)
		parentID = server.SpanID

		// check span attributes
		sd := server.Diff(
			jaeger.Tag{Key: "http.request.method", Type: "string", Value: "GET"},
			jaeger.Tag{Key: "http.response.status_code", Type: "int64", Value: float64(200)},
			jaeger.Tag{Key: "url.path", Type: "string", Value: "/slow"},
			jaeger.Tag{Key: "server.port", Type: "int64", Value: float64(7773)},
			jaeger.Tag{Key: "http.route", Type: "string", Value: "/slow"},
			jaeger.Tag{Key: "span.kind", Type: "string", Value: "server"},
		)
		assert.Empty(ct, sd, sd.String())

		children := trace.ChildrenOf(parentID)
		clientCallChildren := 0

		// We might've created the in-queue and processing spans, but
		// none of those should have children
		for _, c := range children {
			children = trace.ChildrenOf(c.SpanID)
			if len(children) > 0 {
				clientCallChildren++
			}
		}

		require.Equal(ct, 0, clientCallChildren)
	}, testTimeout, 100*time.Millisecond)
}

func testHTTPTracesNestedSelfCalls(t *testing.T) {
	var parentID string
	selectMeaningfulChild := func(candidates []jaeger.Span) jaeger.Span {
		// Prefer server spans when present to avoid selecting internal client calls.
		fallback := jaeger.Span{}
		for _, c := range candidates {
			if c.OperationName == "CONNECT" {
				continue
			}
			if fallback.OperationName == "" {
				fallback = c
			}
			kind, ok := jaeger.FindIn(c.Tags, "span.kind")
			if ok && kind.Type == "string" && kind.Value == "server" {
				return c
			}
		}
		return fallback
	}

	waitForTestComponentsRoute(t, "http://localhost:7773", "/smoke")

	// Run a request, since we have a single app, we should see always all requests
	ti.DoHTTPGet(t, "https://localhost:7771/api1", 200)

	var trace jaeger.Trace
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		resp, err := getJaeger(jaegerQueryURL + "?service=python-self&operation=GET%20%2Fapi1")
		require.NoError(ct, err)
		if resp == nil {
			return
		}
		require.Equal(ct, http.StatusOK, resp.StatusCode)
		var tq jaeger.TracesQuery
		require.NoError(ct, json.NewDecoder(resp.Body).Decode(&tq))
		traces := tq.FindBySpan(jaeger.Tag{Key: "url.path", Type: "string", Value: "/api1"})
		require.Len(ct, traces, 1)
		trace = traces[0]

		// Check the information of the parent span
		res := trace.FindByOperationName("GET /api1", "")
		require.Len(ct, res, 1)
		server := res[0]
		require.NotEmpty(ct, server.TraceID)
		require.NotEmpty(ct, server.SpanID)
		parentID = server.SpanID

		// check span attributes
		sd := server.Diff(
			jaeger.Tag{Key: "http.request.method", Type: "string", Value: "GET"},
			jaeger.Tag{Key: "http.response.status_code", Type: "int64", Value: float64(200)},
			jaeger.Tag{Key: "url.path", Type: "string", Value: "/api1"},
			jaeger.Tag{Key: "server.port", Type: "int64", Value: float64(7771)},
			jaeger.Tag{Key: "http.route", Type: "string", Value: "/api1"},
			jaeger.Tag{Key: "span.kind", Type: "string", Value: "server"},
		)
		assert.Empty(ct, sd, sd.String())

		children := trace.ChildrenOf(parentID)
		require.GreaterOrEqual(ct, len(children), 1)

		if len(children) > 1 {
			first := children[0]
			tag, ok := jaeger.FindIn(first.Tags, "span.kind")
			if ok && tag.Value == "internal" {
				// We've created the in-queue and processing spans
				for _, c := range children {
					children = trace.ChildrenOf(c.SpanID)
					if len(children) > 0 {
						break
					}
				}
			}
		}

		require.GreaterOrEqual(ct, len(children), 1)
		child := selectMeaningfulChild(children)

		assert.NotEmpty(ct, child.OperationName)

		sd = child.Diff(
			jaeger.Tag{Key: "http.request.method", Type: "string", Value: "GET"},
			jaeger.Tag{Key: "http.response.status_code", Type: "int64", Value: float64(200)},
			jaeger.Tag{Key: "url.path", Type: "string", Value: "/api2"},
			jaeger.Tag{Key: "server.port", Type: "int64", Value: float64(7772)},
			jaeger.Tag{Key: "http.route", Type: "string", Value: "/api2"},
			jaeger.Tag{Key: "span.kind", Type: "string", Value: "server"},
		)
		assert.Empty(ct, sd, sd.String())

		children = trace.ChildrenOf(child.SpanID)
		require.GreaterOrEqual(ct, len(children), 1)

		if len(children) > 1 {
			first := children[0]
			tag, ok := jaeger.FindIn(first.Tags, "span.kind")
			if ok && tag.Value == "internal" {
				for _, c := range children {
					children = trace.ChildrenOf(c.SpanID)
					if len(children) > 0 {
						break
					}
				}
			}
		}

		require.GreaterOrEqual(ct, len(children), 1)
		child = selectMeaningfulChild(children)

		assert.NotEmpty(ct, child.OperationName)

		sd = child.Diff(
			jaeger.Tag{Key: "http.request.method", Type: "string", Value: "GET"},
			jaeger.Tag{Key: "http.response.status_code", Type: "int64", Value: float64(200)},
			jaeger.Tag{Key: "url.path", Type: "string", Value: "/api3"},
			jaeger.Tag{Key: "server.port", Type: "int64", Value: float64(7773)},
			jaeger.Tag{Key: "http.route", Type: "string", Value: "/api3"},
			jaeger.Tag{Key: "span.kind", Type: "string", Value: "server"},
		)
		assert.Empty(ct, sd, sd.String())

		children = trace.ChildrenOf(child.SpanID)
		require.GreaterOrEqual(ct, len(children), 1)

		if len(children) > 1 {
			first := children[0]
			tag, ok := jaeger.FindIn(first.Tags, "span.kind")
			if ok && tag.Value == "internal" {
				for _, c := range children {
					children = trace.ChildrenOf(c.SpanID)
					if len(children) > 0 {
						break
					}
				}
			}
		}

		require.GreaterOrEqual(ct, len(children), 1)
		child = selectMeaningfulChild(children)

		assert.NotEmpty(ct, child.OperationName)

		sd = child.Diff(
			jaeger.Tag{Key: "http.request.method", Type: "string", Value: "GET"},
			jaeger.Tag{Key: "http.response.status_code", Type: "int64", Value: float64(200)},
			jaeger.Tag{Key: "url.path", Type: "string", Value: "/api4"},
			jaeger.Tag{Key: "server.port", Type: "int64", Value: float64(7774)},
			jaeger.Tag{Key: "http.route", Type: "string", Value: "/api4"},
			jaeger.Tag{Key: "span.kind", Type: "string", Value: "server"},
		)
		assert.Empty(ct, sd, sd.String())
	}, testTimeout, 100*time.Millisecond)
}

func testHTTPTracesNestedNodeJSDistCalls(t *testing.T) {
	var parentID string

	waitForTestComponentsRoute(t, "http://localhost:5002", "/smoke")

	// Run a request, since we have a single app, we should see always all requests
	ti.DoHTTPGet(t, "http://localhost:5002/b", 200)

	var trace jaeger.Trace
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		resp, err := getJaeger(jaegerQueryURL + "?service=service-b&operation=GET%20%2Fb")
		require.NoError(ct, err)
		if resp == nil {
			return
		}
		require.Equal(ct, http.StatusOK, resp.StatusCode)
		var tq jaeger.TracesQuery
		require.NoError(ct, json.NewDecoder(resp.Body).Decode(&tq))
		traces := tq.FindBySpan(jaeger.Tag{Key: "url.path", Type: "string", Value: "/b"})
		require.Len(ct, traces, 1)
		trace = traces[0]
	}, testTimeout, 100*time.Millisecond)

	// Check the information of the parent span
	res := trace.FindByOperationName("GET /b", "")
	require.Len(t, res, 1)
	server := res[0]
	require.NotEmpty(t, server.TraceID)
	require.NotEmpty(t, server.SpanID)
	parentID = server.SpanID

	// check span attributes
	sd := server.Diff(
		jaeger.Tag{Key: "http.request.method", Type: "string", Value: "GET"},
		jaeger.Tag{Key: "http.response.status_code", Type: "int64", Value: float64(200)},
		jaeger.Tag{Key: "url.path", Type: "string", Value: "/b"},
		jaeger.Tag{Key: "server.port", Type: "int64", Value: float64(5001)},
		jaeger.Tag{Key: "http.route", Type: "string", Value: "/b"},
		jaeger.Tag{Key: "span.kind", Type: "string", Value: "server"},
	)
	assert.Empty(t, sd, sd.String())

	children := trace.ChildrenOf(parentID)
	require.GreaterOrEqual(t, len(children), 2)

	res = trace.FindByOperationName("processing", "internal")

	var processing *jaeger.Span

	if len(res) > 0 {
		for i := range res {
			r := &res[i]
			// Check parenthood
			p, ok := trace.ParentOf(r)

			if ok {
				if p.TraceID == server.TraceID && p.SpanID == server.SpanID {
					processing = r
					break
				}
			}
		}
	}

	if processing != nil {
		children = trace.ChildrenOf(processing.SpanID)
	}

	require.Len(t, children, 3)

	seenP := false
	seenR := false
	seenQ := false

	for i := range 3 {
		child := children[i]

		sd = child.Diff(
			jaeger.Tag{Key: "http.request.method", Type: "string", Value: "GET"},
			jaeger.Tag{Key: "http.response.status_code", Type: "int64", Value: float64(200)},
			jaeger.Tag{Key: "server.port", Type: "int64", Value: float64(5006)},
			jaeger.Tag{Key: "span.kind", Type: "string", Value: "client"},
		)
		assert.Empty(t, sd, sd.String())

		inner := trace.ChildrenOf(child.SpanID)
		require.Len(t, inner, 1)
		child = inner[0]

		sd = child.Diff(
			jaeger.Tag{Key: "http.request.method", Type: "string", Value: "GET"},
			jaeger.Tag{Key: "http.response.status_code", Type: "int64", Value: float64(200)},
			jaeger.Tag{Key: "server.port", Type: "int64", Value: float64(5006)},
			jaeger.Tag{Key: "span.kind", Type: "string", Value: "server"},
		)
		assert.Empty(t, sd, sd.String())

		tag, found := jaeger.FindIn(child.Tags, "http.route")
		assert.True(t, found)

		switch tag.Value {
		case "/r":
			seenR = true
		case "/p":
			seenP = true
		case "/q":
			seenQ = true
		}
	}

	assert.True(t, seenP)
	assert.True(t, seenQ)
	assert.True(t, seenR)
}

func testHTTPTracesNestedManualSpans(t *testing.T) {
	waitForTestComponents(t, "http://localhost:8080")

	ti.DoHTTPGet(t, "http://localhost:8080/manual", 200)
	// Do some requests to make sure we see all events
	for range 10 {
		ti.DoHTTPGet(t, "http://localhost:8082/metrics", 200)
	}

	var trace jaeger.Trace
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		resp, err := getJaeger(jaegerQueryURL + "?service=testserver&operation=GET%20%2Fmanual")
		require.NoError(ct, err)
		if resp == nil {
			return
		}
		require.Equal(ct, http.StatusOK, resp.StatusCode)
		var tq jaeger.TracesQuery
		require.NoError(ct, json.NewDecoder(resp.Body).Decode(&tq))
		traces := tq.FindBySpan(jaeger.Tag{Key: "url.path", Type: "string", Value: "/manual"})
		require.Len(ct, traces, 1)
		trace = traces[0]
	}, testTimeout, 100*time.Millisecond)

	// Check the information of the parent span
	res := trace.FindByOperationName("GET /manual", "server")
	require.Len(t, res, 1)
	server := res[0]
	require.NotEmpty(t, server.TraceID)
	traceID := server.TraceID
	parentSpanID := server.SpanID

	// check span attributes
	sd := server.Diff(
		jaeger.Tag{Key: "http.request.method", Type: "string", Value: "GET"},
		jaeger.Tag{Key: "http.response.status_code", Type: "int64", Value: float64(200)},
		jaeger.Tag{Key: "url.path", Type: "string", Value: "/manual"},
		jaeger.Tag{Key: "server.port", Type: "int64", Value: float64(8080)},
		jaeger.Tag{Key: "http.route", Type: "string", Value: "/manual"},
		jaeger.Tag{Key: "span.kind", Type: "string", Value: "server"},
		jaeger.Tag{Key: "span.metrics.skip", Type: "bool", Value: bool(true)},
	)
	assert.Empty(t, sd, sd.String())

	// Check the information of the "in queue" span
	res = trace.FindByOperationName("in queue", "internal")
	require.GreaterOrEqual(t, len(res), 1)

	var queue *jaeger.Span

	for i := range res {
		r := &res[i]
		// Check parenthood
		p, ok := trace.ParentOf(r)

		if ok {
			if p.TraceID == traceID && p.SpanID == parentSpanID {
				queue = r
				break
			}
		}
	}
	require.NotNil(t, queue)
	// check span attributes
	sd = queue.Diff(
		jaeger.Tag{Key: "span.kind", Type: "string", Value: "internal"},
	)
	assert.Empty(t, sd, sd.String())

	// Check the information of the "processing" span
	res = trace.FindByOperationName("processing", "internal")
	require.GreaterOrEqual(t, len(res), 1)

	var processing *jaeger.Span

	for i := range res {
		r := &res[i]
		// Check parenthood
		p, ok := trace.ParentOf(r)

		if ok {
			if p.TraceID == traceID && p.SpanID == parentSpanID {
				processing = r
				break
			}
		}
	}

	require.NotNil(t, processing)
	sd = queue.Diff(
		jaeger.Tag{Key: "span.kind", Type: "string", Value: "internal"},
	)
	assert.Empty(t, sd, sd.String())

	res = trace.FindByOperationName("sig", "internal")
	require.Len(t, res, 1)
	sig := res[0]
	// Check parenthood
	p, ok := trace.ParentOf(&sig)
	require.True(t, ok)
	assert.Equal(t, processing.TraceID, p.TraceID)
	assert.Equal(t, processing.SpanID, p.SpanID)
	sd = sig.Diff(
		jaeger.Tag{Key: "error", Type: "bool", Value: bool(true)},
		jaeger.Tag{Key: "exception.message", Type: "string", Value: "some unknown error"},
		jaeger.Tag{Key: "otel.status_code", Type: "string", Value: "ERROR"},
		jaeger.Tag{Key: "obitest.impact", Type: "int64", Value: float64(11)},
	)
	assert.Empty(t, sd, sd.String())

	res = trace.FindByOperationName("sig_inner 1", "internal")
	require.Len(t, res, 1)
	sigInner1 := res[0]
	// Check parenthood
	p, ok = trace.ParentOf(&sigInner1)
	require.True(t, ok)
	assert.Equal(t, sig.TraceID, p.TraceID)
	assert.Equal(t, sig.SpanID, p.SpanID)
	sd = sigInner1.Diff(
		jaeger.Tag{Key: "obitest.user", Type: "string", Value: "user1"},
		jaeger.Tag{Key: "obitest.admin", Type: "bool", Value: bool(true)},
	)
	assert.Empty(t, sd, sd.String())

	res = trace.FindByOperationName("changed name", "internal")
	require.Len(t, res, 1)
	sigInner2 := res[0]
	// Check parenthood
	p, ok = trace.ParentOf(&sigInner2)
	require.True(t, ok)
	assert.Equal(t, sig.TraceID, p.TraceID)
	assert.Equal(t, sig.SpanID, p.SpanID)
	sd = sigInner2.Diff(
		jaeger.Tag{Key: "obitest.test", Type: "string", Value: "append"},
		jaeger.Tag{Key: "obitest.user", Type: "string", Value: "user2"},
		jaeger.Tag{Key: "obitest.admin", Type: "bool", Value: bool(true)},
	)
	assert.Empty(t, sd, sd.String())
}

func testHTTPTracesNestedJSLargeHTTPS(t *testing.T) {
	var parentID string

	// Run a request, since we have a single app, we should see always all requests
	ti.DoHTTPGet(t, "http://localhost:3031/api/test-apm", 200)

	var trace jaeger.Trace
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		resp, err := getJaeger(jaegerQueryURL + "?service=testserver&operation=GET%20%2Fapi%2Ftest-apm")
		require.NoError(ct, err)
		if resp == nil {
			return
		}
		require.Equal(ct, http.StatusOK, resp.StatusCode)
		var tq jaeger.TracesQuery
		require.NoError(ct, json.NewDecoder(resp.Body).Decode(&tq))
		traces := tq.FindBySpan(jaeger.Tag{Key: "url.path", Type: "string", Value: "/api/test-apm"})
		require.Len(ct, traces, 1)
		trace = traces[0]

		res := trace.FindByOperationName("GET /api/test-apm", "")
		require.Len(ct, res, 1)
		server := res[0]

		res = trace.FindByOperationName("processing", "internal")
		var processing *jaeger.Span
		for i := range res {
			r := &res[i]
			// Check parenthood
			p, ok := trace.ParentOf(r)

			if ok {
				if p.TraceID == server.TraceID && p.SpanID == server.SpanID {
					processing = r
					break
				}
			}
		}
		require.NotNil(ct, processing)
		// The HTTPS client spans end when Node's keep-alive agent closes its idle
		// sockets, so they can reach Jaeger later than the server span.
		// We must see two children
		assert.Len(ct, trace.ChildrenOf(processing.SpanID), 2)
	}, testTimeout, 100*time.Millisecond)

	// Check the information of the parent span
	res := trace.FindByOperationName("GET /api/test-apm", "")
	require.Len(t, res, 1)
	server := res[0]
	require.NotEmpty(t, server.TraceID)
	require.NotEmpty(t, server.SpanID)
	parentID = server.SpanID

	// check span attributes
	sd := server.Diff(
		jaeger.Tag{Key: "http.request.method", Type: "string", Value: "GET"},
		jaeger.Tag{Key: "http.response.status_code", Type: "int64", Value: float64(200)},
		jaeger.Tag{Key: "url.path", Type: "string", Value: "/api/test-apm"},
		jaeger.Tag{Key: "server.port", Type: "int64", Value: float64(3030)},
		jaeger.Tag{Key: "http.route", Type: "string", Value: "/api/test-apm"},
		jaeger.Tag{Key: "span.kind", Type: "string", Value: "server"},
	)
	assert.Empty(t, sd, sd.String())

	children := trace.ChildrenOf(parentID)
	require.GreaterOrEqual(t, len(children), 2)
}

func testPythonAsyncEndpoint(t *testing.T, endpoint string, expectedClientCalls int) {
	testPythonAsyncEndpointConnections(t, endpoint, expectedClientCalls, false)
}

func testPythonAsyncKeepAlive(t *testing.T) {
	testPythonAsyncEndpointConnections(t, "/sequential/", 3, true)
}

func testPythonAsyncEndpointConnections(t *testing.T, endpoint string, expectedClientCalls int, keepAlive bool) {
	waitForTestComponentsSub(t, "http://localhost:8391", "/health")

	const requests = 20
	first := 1
	if keepAlive {
		// Use distinct request IDs so earlier subtests cannot satisfy the trace checks.
		first = 1001
		transport := &http.Transport{MaxConnsPerHost: 1}
		defer transport.CloseIdleConnections()
		client := &http.Client{Transport: transport, Timeout: testTimeout}
		for i := first; i < first+requests; i++ {
			reused := false
			req, err := http.NewRequest(http.MethodGet, "http://localhost:8391"+endpoint+strconv.Itoa(i), nil)
			require.NoError(t, err)
			req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
				GotConn: func(info httptrace.GotConnInfo) { reused = info.Reused },
			}))
			resp, err := client.Do(req)
			require.NoError(t, err)
			_, err = io.Copy(io.Discard, resp.Body)
			require.NoError(t, resp.Body.Close())
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, resp.StatusCode)
			if i > first {
				require.True(t, reused, "request %d must reuse the connection", i)
			}
		}
	} else {
		for i := first; i < first+requests; i++ {
			go ti.DoHTTPGet(t, "http://localhost:8391"+endpoint+strconv.Itoa(i), 200)
		}
	}

	for i := first; i < first+requests; i++ {
		slugJg := "%7Breq_id%7D"
		slug := strconv.Itoa(i)
		urlPath := endpoint + slug
		opName := endpoint + "{req_id}"
		var trace jaeger.Trace
		require.EventuallyWithT(t, func(ct *assert.CollectT) {
			resp, err := getJaeger(jaegerQueryURL + "?service=pythonasync-uvloop&operation=GET%20" + endpoint + slugJg)
			require.NoError(ct, err)
			if resp == nil {
				return
			}
			require.Equal(ct, http.StatusOK, resp.StatusCode)
			var tq jaeger.TracesQuery
			require.NoError(ct, json.NewDecoder(resp.Body).Decode(&tq))
			traces := tq.FindBySpan(jaeger.Tag{Key: "url.path", Type: "string", Value: urlPath})
			require.GreaterOrEqualf(
				ct,
				len(traces),
				1,
				"slug=%s urlPath=%s queryData=%d",
				slug,
				urlPath,
				len(tq.Data),
			)
			for i := range traces {
				if len(traces[i].FindByOperationName("GET /", "client")) >= expectedClientCalls {
					trace = traces[i]
					break
				}
			}

			res := trace.FindByOperationName("GET "+opName, "server")
			require.GreaterOrEqualf(
				ct,
				len(res),
				1,
				"slug=%s urlPath=%s traces=%d selectedTraceSpans=%d selectedClientSpans=%d",
				slug,
				urlPath,
				len(traces),
				len(trace.Spans),
				len(trace.FindByOperationName("GET /", "client")),
			)
			server := res[0]
			require.NotEmpty(ct, server.TraceID)
			require.NotEmpty(ct, server.SpanID)

			sd := server.Diff(
				jaeger.Tag{Key: "http.request.method", Type: "string", Value: "GET"},
				jaeger.Tag{Key: "http.response.status_code", Type: "int64", Value: float64(200)},
				jaeger.Tag{Key: "url.path", Type: "string", Value: urlPath},
				jaeger.Tag{Key: "server.port", Type: "int64", Value: float64(8391)},
				jaeger.Tag{Key: "span.kind", Type: "string", Value: "server"},
			)
			assert.Empty(ct, sd, sd.String())

			res = trace.FindByOperationName("GET /", "client")
			require.GreaterOrEqual(ct, len(res), expectedClientCalls)
			for _, client := range res {
				require.NotEmpty(ct, client.TraceID)
				require.Equal(ct, server.TraceID, client.TraceID)
				require.NotEmpty(ct, client.SpanID)

				parent, ok := trace.ParentOf(&client)
				require.True(ct, ok)
				require.Equal(ct, server.TraceID, parent.TraceID)

				sd = client.Diff(
					jaeger.Tag{Key: "http.request.method", Type: "string", Value: "GET"},
					jaeger.Tag{Key: "http.response.status_code", Type: "int64", Value: float64(200)},
					jaeger.Tag{Key: "server.port", Type: "int64", Value: float64(8080)},
					jaeger.Tag{Key: "span.kind", Type: "string", Value: "client"},
				)
				assert.Empty(ct, sd, sd.String())
			}

			res = trace.FindByOperationName("GET /", "server")
			require.GreaterOrEqual(ct, len(res), 1)
			for _, ts := range res {
				require.Equal(ct, server.TraceID, ts.TraceID)
				parent, ok := trace.ParentOf(&ts)
				require.True(ct, ok)
				require.Equal(ct, server.TraceID, parent.TraceID)

				sd = ts.Diff(
					jaeger.Tag{Key: "http.request.method", Type: "string", Value: "GET"},
					jaeger.Tag{Key: "http.response.status_code", Type: "int64", Value: float64(200)},
					jaeger.Tag{Key: "url.path", Type: "string", Value: "/"},
					jaeger.Tag{Key: "server.port", Type: "int64", Value: float64(8080)},
					jaeger.Tag{Key: "span.kind", Type: "string", Value: "server"},
				)
				assert.Empty(ct, sd, sd.String())
			}
		}, testTimeout, 100*time.Millisecond)
	}
}

func testPythonAsyncSequential(t *testing.T) {
	testPythonAsyncEndpoint(t, "/sequential/", 3)
}

func testPythonAsyncToThread(t *testing.T) {
	testPythonAsyncEndpoint(t, "/to-thread/", 2)
}

func testPythonAsyncCancelledToThread(t *testing.T) {
	waitForTestComponentsSub(t, "http://localhost:8391", "/health")

	const slug = "9090"
	ti.DoHTTPGet(t, "http://localhost:8391/cancelled-to-thread-start/"+slug, 200)
	ti.DoHTTPGet(t, "http://localhost:8391/cancelled-to-thread-reuse/"+slug, 200)

	reusePath := "/cancelled-to-thread-reuse/" + slug
	workerPath := "/cancelled-thread/" + slug + "/1"
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		verifyPythonCancelledToThreadIsolation(
			ct, "pythonasync-uvloop", reusePath, workerPath)
	}, testTimeout, 100*time.Millisecond)
}

func testPythonAsyncNested(t *testing.T) {
	testPythonAsyncEndpoint(t, "/nested/", 2)
}

func testPythonAsyncConcurrent(t *testing.T) {
	testPythonAsyncEndpoint(t, "/concurrent/", 3)
}

// The pythonasync-generic app (plain asyncio.start_server) uses a unique
// downstream path per request id and call index (e.g. /seq/7/2), so these
// checks can assert the exact set of client spans belonging to each trace
// and detect cross-request context bleed.

func pythonAsyncSpanHasAncestor(trace *jaeger.Trace, s *jaeger.Span, ancestorID string) bool {
	const maxHops = 3 // crosses the "in queue"/"processing" pseudo-spans
	cur := s
	for range maxHops {
		parent, ok := trace.ParentOf(cur)
		if !ok {
			return false
		}
		if parent.SpanID == ancestorID {
			return true
		}
		cur = &parent
	}
	return false
}

func verifyPythonAsyncGenericTrace(ct *assert.CollectT, endpoint, slug, downstreamPrefix string, expectedCalls int) {
	urlPath := endpoint + slug
	resp, err := getJaeger(jaegerQueryURL + "?service=pythonasync-generic&operation=GET%20" + urlPath)
	require.NoError(ct, err)
	if resp == nil {
		return
	}
	defer resp.Body.Close()
	require.Equal(ct, http.StatusOK, resp.StatusCode)
	var tq jaeger.TracesQuery
	require.NoError(ct, json.NewDecoder(resp.Body).Decode(&tq))
	traces := tq.FindBySpan(jaeger.Tag{Key: "url.path", Type: "string", Value: urlPath})
	require.Lenf(ct, traces, 1, "expected exactly one trace containing %s", urlPath)
	trace := traces[0]

	servers := trace.FindByOperationName("GET "+urlPath, "server")
	require.Len(ct, servers, 1)
	server := servers[0]
	require.NotEmpty(ct, server.TraceID)
	require.NotEmpty(ct, server.SpanID)

	sd := server.Diff(
		jaeger.Tag{Key: "http.request.method", Type: "string", Value: "GET"},
		jaeger.Tag{Key: "http.response.status_code", Type: "int64", Value: float64(200)},
		jaeger.Tag{Key: "url.path", Type: "string", Value: urlPath},
		jaeger.Tag{Key: "server.port", Type: "int64", Value: float64(8392)},
		jaeger.Tag{Key: "span.kind", Type: "string", Value: "server"},
	)
	assert.Empty(ct, sd, sd.String())

	for call := 1; call <= expectedCalls; call++ {
		op := "GET " + downstreamPrefix + "/" + slug + "/" + strconv.Itoa(call)

		clients := trace.FindByOperationName(op, "client")
		require.Lenf(ct, clients, 1, "expected exactly one client span %q", op)
		client := clients[0]
		require.Equal(ct, server.TraceID, client.TraceID)
		require.Truef(ct, pythonAsyncSpanHasAncestor(&trace, &client, server.SpanID),
			"client span %q must descend from the server span", op)

		backends := trace.FindByOperationName(op, "server")
		require.Lenf(ct, backends, 1, "expected exactly one backend server span %q", op)
		backend := backends[0]
		require.Equal(ct, server.TraceID, backend.TraceID)
		require.Truef(ct, pythonAsyncSpanHasAncestor(&trace, &backend, client.SpanID),
			"backend span %q must descend from its client span", op)
	}

	// Exact totals: any cross-request context bleed shows up as extra spans
	clientCount, serverCount := 0, 0
	for i := range trace.Spans {
		if kind, ok := jaeger.FindIn(trace.Spans[i].Tags, "span.kind"); ok {
			switch kind.Value {
			case "client":
				clientCount++
			case "server":
				serverCount++
			}
		}
	}
	require.Equalf(ct, expectedCalls, clientCount, "unexpected extra client spans in trace for %s", urlPath)
	require.Equalf(ct, expectedCalls+1, serverCount, "unexpected extra server spans in trace for %s", urlPath)
}

func testPythonAsyncGenericEndpoint(t *testing.T, endpoint, downstreamPrefix string, expectedCalls int) {
	waitForTestComponentsSub(t, "http://localhost:8392", "/health")

	const requests = 20
	client := &http.Client{Timeout: testTimeout}
	defer client.CloseIdleConnections()
	results := make(chan error, requests)
	for i := 1; i <= requests; i++ {
		go func() {
			url := "http://localhost:8392" + endpoint + strconv.Itoa(i)
			resp, err := client.Get(url)
			if err == nil {
				body, readErr := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				err = readErr
				if resp.StatusCode != http.StatusOK {
					err = fmt.Errorf("%s: HTTP %d: %s", url, resp.StatusCode, body)
				}
			}
			results <- err
		}()
	}
	var requestErr error
	for range requests {
		requestErr = errors.Join(requestErr, <-results)
	}
	require.NoError(t, requestErr)

	for i := 1; i <= requests; i++ {
		slug := strconv.Itoa(i)
		require.EventuallyWithT(t, func(ct *assert.CollectT) {
			verifyPythonAsyncGenericTrace(ct, endpoint, slug, downstreamPrefix, expectedCalls)
		}, testTimeout, 100*time.Millisecond)
	}
}

func testPythonAsyncGenericSequential(t *testing.T) {
	testPythonAsyncGenericEndpoint(t, "/sequential/", "/seq", 3)
}

func testPythonAsyncGenericToThread(t *testing.T) {
	testPythonAsyncGenericEndpoint(t, "/to-thread/", "/thr", 2)
}

func verifyPythonCancelledToThreadIsolation(
	ct *assert.CollectT, service, reusePath, workerPath string,
) {
	tags, err := json.Marshal(map[string]string{"url.path": reusePath, "span.kind": "server"})
	require.NoError(ct, err)
	resp, err := getJaeger(jaegerQueryURL + "?service=" + service + "&tags=" + url.QueryEscape(string(tags)))
	require.NoError(ct, err)
	if resp == nil {
		return
	}
	defer resp.Body.Close()
	require.Equal(ct, http.StatusOK, resp.StatusCode)

	var tq jaeger.TracesQuery
	require.NoError(ct, json.NewDecoder(resp.Body).Decode(&tq))
	reuseTraces := tq.FindBySpan(
		jaeger.Tag{Key: "url.path", Type: "string", Value: reusePath},
		jaeger.Tag{Key: "span.kind", Type: "string", Value: "server"},
	)
	require.NotEmpty(ct, reuseTraces)

	reuseTrace := &reuseTraces[0]
	require.Empty(ct, reuseTrace.FindByOperationName("GET "+workerPath, "client"))

	resp, err = getJaeger(jaegerQueryURL + "?service=" + service + "&operation=GET%20" + workerPath)
	require.NoError(ct, err)
	if resp == nil {
		return
	}
	defer resp.Body.Close()
	require.Equal(ct, http.StatusOK, resp.StatusCode)

	tq = jaeger.TracesQuery{}
	require.NoError(ct, json.NewDecoder(resp.Body).Decode(&tq))
	workerTraces := tq.FindBySpan(jaeger.Tag{Key: "url.path", Type: "string", Value: workerPath})
	require.Len(ct, workerTraces, 1)
	require.Len(ct, workerTraces[0].FindByOperationName("GET "+workerPath, "client"), 1)
}

func testPythonAsyncGenericCancelledToThread(t *testing.T) {
	waitForTestComponentsSub(t, "http://localhost:8392", "/health")

	const slug = "9090"
	ti.DoHTTPGet(t, "http://localhost:8392/cancelled-to-thread-start/"+slug, 200)
	ti.DoHTTPGet(t, "http://localhost:8392/cancelled-to-thread-reuse/"+slug, 200)

	// The cancelled worker must not join the request that reused its task address.
	reuseEndpoint := "/cancelled-to-thread-reuse/"
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		verifyPythonAsyncGenericTrace(ct, reuseEndpoint, slug, "", 0)
	}, testTimeout, 100*time.Millisecond)

	workerPath := "/cancelled-thread/" + slug + "/1"
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		verifyPythonCancelledToThreadIsolation(
			ct, "pythonasync-generic", reuseEndpoint+slug, workerPath)
	}, testTimeout, 100*time.Millisecond)
}

func testPythonAsyncGenericNested(t *testing.T) {
	testPythonAsyncGenericEndpoint(t, "/nested/", "/nest", 2)
}

func testPythonAsyncGenericConcurrent(t *testing.T) {
	testPythonAsyncGenericEndpoint(t, "/concurrent/", "/conc", 3)
}

// Sequential requests over one reused inbound connection: a single
// per-connection handler task serves all of them
func testPythonAsyncGenericKeepAlive(t *testing.T) {
	waitForTestComponentsSub(t, "http://localhost:8392", "/health")

	transport := &http.Transport{MaxConnsPerHost: 1, MaxIdleConnsPerHost: 1}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 30 * time.Second}

	const requests = 5
	const slugBase = 100
	for i := slugBase + 1; i <= slugBase+requests; i++ {
		resp, err := client.Get("http://localhost:8392/sequential/" + strconv.Itoa(i))
		require.NoError(t, err)
		_, err = io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		require.Equal(t, http.StatusOK, resp.StatusCode)
	}

	for i := slugBase + 1; i <= slugBase+requests; i++ {
		slug := strconv.Itoa(i)
		require.EventuallyWithT(t, func(ct *assert.CollectT) {
			verifyPythonAsyncGenericTrace(ct, "/sequential/", slug, "/seq", 3)
		}, testTimeout, 100*time.Millisecond)
	}
}

func testGoGenericHTTPTraces(t *testing.T) {
	waitForTestComponents(t, "http://localhost:8080")

	// We make requests such that we see all combinations
	//
	// 1. Go Generic client (Kafka) call nested within Go Generic Server (Fiber)
	// 2. HTTP client call nested within Go Generic Server (Fiber)
	// 3. HTTP non-Go library call nested within Go HTTP Server

	const requests = 20
	for range requests {
		ti.DoHTTPGet(t, "http://localhost:8080/produce", 200)
		ti.DoHTTPGet(t, "http://localhost:8080/ping", 200)
		ti.DoHTTPGet(t, "http://localhost:8081/ping1", 200)
	}

	t.Run("Traces Go Generic Server, Go Generic client", func(t *testing.T) {
		require.EventuallyWithT(t, func(ct *assert.CollectT) {
			resp, err := getJaeger(jaegerQueryURL + "?service=testserver&operation=GET%20%2Fproduce&limit=" + strconv.Itoa(requests))
			require.NoError(ct, err)
			if resp == nil {
				return
			}
			require.Equal(ct, http.StatusOK, resp.StatusCode)
			var tq jaeger.TracesQuery
			require.NoError(ct, json.NewDecoder(resp.Body).Decode(&tq))
			traces := tq.FindBySpan(jaeger.Tag{Key: "url.path", Type: "string", Value: "/produce"})
			require.Len(ct, traces, requests)

			for _, trace := range traces {
				res := trace.FindByOperationName("GET /produce", "server")
				require.Len(ct, res, 1)
				server := res[0]
				require.NotEmpty(ct, server.TraceID)

				res = trace.FindByOperationName("send my-topic", "producer")
				require.Len(ct, res, 1)
				client := res[0]
				// Check parenthood
				assert.Equal(ct, server.TraceID, client.TraceID)
				parent, ok := trace.ParentOf(&client)
				require.True(ct, ok)
				assert.Equal(ct, server.SpanID, parent.SpanID)
				sd := client.Diff(
					jaeger.Tag{Key: "messaging.operation.type", Type: "string", Value: "send"},
					jaeger.Tag{Key: "messaging.system", Type: "string", Value: "kafka"},
					jaeger.Tag{Key: "span.kind", Type: "string", Value: "producer"},
				)
				assert.Empty(ct, sd, sd.String())
			}
		}, testTimeout, 100*time.Millisecond)
	})

	t.Run("Traces Go Generic HTTP Server, Go standard HTTP client", func(t *testing.T) {
		var trace jaeger.Trace
		require.EventuallyWithT(t, func(ct *assert.CollectT) {
			resp, err := getJaeger(jaegerQueryURL + "?service=testserver&operation=GET%20%2Fping")
			require.NoError(ct, err)
			if resp == nil {
				return
			}
			require.Equal(ct, http.StatusOK, resp.StatusCode)
			var tq jaeger.TracesQuery
			require.NoError(ct, json.NewDecoder(resp.Body).Decode(&tq))
			traces := tq.FindBySpan(jaeger.Tag{Key: "url.path", Type: "string", Value: "/ping"})
			require.GreaterOrEqual(ct, len(traces), 1)
			trace = traces[len(traces)-1]

			res := trace.FindByOperationName("GET /ping", "server")
			require.Len(ct, res, 1)
			server := res[0]
			require.NotEmpty(ct, server.TraceID)

			res = trace.FindByOperationName("GET", "client")
			require.Len(ct, res, 1)
			client := res[0]
			// Check parenthood
			assert.Equal(ct, server.TraceID, client.TraceID)
			sd := client.Diff(
				jaeger.Tag{Key: "http.request.method", Type: "string", Value: "GET"},
				jaeger.Tag{Key: "http.response.status_code", Type: "int64", Value: float64(200)},
				jaeger.Tag{Key: "server.port", Type: "int64", Value: float64(443)},
				jaeger.Tag{Key: "span.kind", Type: "string", Value: "client"},
			)
			assert.Empty(ct, sd, sd.String())
		}, testTimeout, 100*time.Millisecond)
	})

	t.Run("Traces Go standard Server, non-standard HTTP client", func(t *testing.T) {
		var trace jaeger.Trace
		require.EventuallyWithT(t, func(ct *assert.CollectT) {
			resp, err := getJaeger(jaegerQueryURL + "?service=testserver&operation=GET%20%2Fping1")
			require.NoError(ct, err)
			if resp == nil {
				return
			}
			require.Equal(ct, http.StatusOK, resp.StatusCode)
			var tq jaeger.TracesQuery
			require.NoError(ct, json.NewDecoder(resp.Body).Decode(&tq))
			traces := tq.FindBySpan(jaeger.Tag{Key: "url.path", Type: "string", Value: "/ping1"})
			require.GreaterOrEqual(ct, len(traces), 1)
			trace = traces[len(traces)-1]

			res := trace.FindByOperationName("GET /ping1", "server")
			require.Len(ct, res, 1)
			server := res[0]
			require.NotEmpty(ct, server.TraceID)

			res = trace.FindByOperationName("GET /smoke", "client")
			require.Len(ct, res, 1)
			client := res[0]
			// Check parenthood
			assert.Equal(ct, server.TraceID, client.TraceID)
			sd := client.Diff(
				jaeger.Tag{Key: "http.request.method", Type: "string", Value: "GET"},
				jaeger.Tag{Key: "http.response.status_code", Type: "int64", Value: float64(200)},
				jaeger.Tag{Key: "server.port", Type: "int64", Value: float64(3030)},
				jaeger.Tag{Key: "span.kind", Type: "string", Value: "client"},
			)
			assert.Empty(ct, sd, sd.String())
		}, testTimeout, 100*time.Millisecond)
	})
}

func testGoGenericHTTPSTraces(t *testing.T) {
	waitForTestComponents(t, "http://localhost:8080")

	// We make requests such that we see all combinations
	//
	// 1. Go Generic client TLS (Kafka) call nested within Go Generic Server TLS (Fiber)
	// 2. HTTPS non-Go library call nested within Go Generic Server TLS (Fiber)

	const requests = 20
	for range requests {
		ti.DoHTTPGet(t, "https://localhost:8443/produce/tls", 200)
		ti.DoHTTPGet(t, "https://localhost:8443/api/pingssl", 200)
	}

	t.Run("Traces Go Generic HTTPS Server, Go Generic TCP TLS client", func(t *testing.T) {
		require.EventuallyWithT(t, func(ct *assert.CollectT) {
			resp, err := getJaeger(jaegerQueryURL + "?service=testserver&operation=GET%20%2Fproduce%2Ftls&limit=" + strconv.Itoa(requests))
			require.NoError(ct, err)
			if resp == nil {
				return
			}
			require.Equal(ct, http.StatusOK, resp.StatusCode)
			var tq jaeger.TracesQuery
			require.NoError(ct, json.NewDecoder(resp.Body).Decode(&tq))
			traces := tq.FindBySpan(jaeger.Tag{Key: "url.path", Type: "string", Value: "/produce/tls"})
			require.Len(ct, traces, requests)

			for _, trace := range traces {
				res := trace.FindByOperationName("GET /produce/tls", "server")
				require.Len(ct, res, 1)
				server := res[0]
				require.NotEmpty(ct, server.TraceID)

				res = trace.FindByOperationName("send my-topic", "producer")
				require.Len(ct, res, 1)
				client := res[0]
				// Check parenthood
				assert.Equal(ct, server.TraceID, client.TraceID)
				parent, ok := trace.ParentOf(&client)
				require.True(ct, ok)
				assert.Equal(ct, server.SpanID, parent.SpanID)
				sd := client.Diff(
					jaeger.Tag{Key: "messaging.operation.type", Type: "string", Value: "send"},
					jaeger.Tag{Key: "messaging.system", Type: "string", Value: "kafka"},
					jaeger.Tag{Key: "span.kind", Type: "string", Value: "producer"},
				)
				assert.Empty(ct, sd, sd.String())
			}
		}, testTimeout, 100*time.Millisecond)
	})

	t.Run("Traces Go Generic HTTPS Server, Go standard HTTPS client", func(t *testing.T) {
		var trace jaeger.Trace
		require.EventuallyWithT(t, func(ct *assert.CollectT) {
			resp, err := getJaeger(jaegerQueryURL + "?service=testserver&operation=GET%20%2Fapi%2Fpingssl")
			require.NoError(ct, err)
			if resp == nil {
				return
			}
			require.Equal(ct, http.StatusOK, resp.StatusCode)
			var tq jaeger.TracesQuery
			require.NoError(ct, json.NewDecoder(resp.Body).Decode(&tq))
			traces := tq.FindBySpan(jaeger.Tag{Key: "url.path", Type: "string", Value: "/api/pingssl"})
			require.GreaterOrEqual(ct, len(traces), 1)
			trace = traces[len(traces)-1]

			res := trace.FindByOperationName("GET /api/pingssl", "server")
			require.Len(ct, res, 1)
			server := res[0]
			require.NotEmpty(ct, server.TraceID)

			res = trace.FindByOperationName("GET /", "client")
			require.Len(ct, res, 1)
			client := res[0]
			// Check parenthood
			assert.Equal(ct, server.TraceID, client.TraceID)
			sd := client.Diff(
				jaeger.Tag{Key: "http.request.method", Type: "string", Value: "GET"},
				jaeger.Tag{Key: "http.response.status_code", Type: "int64", Value: float64(200)},
				jaeger.Tag{Key: "server.port", Type: "int64", Value: float64(443)},
				jaeger.Tag{Key: "span.kind", Type: "string", Value: "client"},
			)
			assert.Empty(ct, sd, sd.String())
		}, testTimeout, 100*time.Millisecond)
	})
}

func testHTTPTracesNoNestedCalls(t *testing.T) {
	var traceID string
	var parentID string

	waitForTestComponents(t, "http://localhost:8080")

	// Add and check for specific trace ID
	traceID = createTraceID()
	parentID = createParentID()
	traceparent := createTraceparent(traceID, parentID)
	doHTTPGetWithTraceparent(t, "http://localhost:8080/delay", 203, traceparent)
	// Do some requests to make sure we see all events
	for range 10 {
		ti.DoHTTPGet(t, "http://localhost:8080/metrics", 200)
	}

	var trace jaeger.Trace
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		resp, err := getJaeger(jaegerQueryURL + "?service=testserver&operation=GET%20%2Fdelay")
		require.NoError(ct, err)
		if resp == nil {
			return
		}
		require.Equal(ct, http.StatusOK, resp.StatusCode)
		var tq jaeger.TracesQuery
		require.NoError(ct, json.NewDecoder(resp.Body).Decode(&tq))
		traces := tq.FindBySpan(jaeger.Tag{Key: "url.path", Type: "string", Value: "/delay"})
		require.Len(ct, traces, 1)
		trace = traces[0]
	}, testTimeout, 100*time.Millisecond)

	// Check the information of the parent span
	res := trace.FindByOperationName("GET /delay", "server")
	require.Len(t, res, 1)
	server := res[0]
	require.NotEmpty(t, server.TraceID)
	require.Equal(t, traceID, server.TraceID)
	// Validate that "server" is a CHILD_OF the traceparent's "parent-id"
	childOfPID := trace.ChildrenOf(parentID)
	require.Len(t, childOfPID, 1)
	require.NotEmpty(t, server.SpanID)

	// check span attributes
	sd := server.Diff(
		jaeger.Tag{Key: "http.request.method", Type: "string", Value: "GET"},
		jaeger.Tag{Key: "http.response.status_code", Type: "int64", Value: float64(203)},
		jaeger.Tag{Key: "url.path", Type: "string", Value: "/delay"},
		jaeger.Tag{Key: "server.port", Type: "int64", Value: float64(8080)},
		jaeger.Tag{Key: "http.route", Type: "string", Value: "/delay"},
		jaeger.Tag{Key: "span.kind", Type: "string", Value: "server"},
		jaeger.Tag{Key: "span.metrics.skip", Type: "bool", Value: bool(true)},
	)
	assert.Empty(t, sd, sd.String())

	// Check the information of the "in queue" span
	res = trace.FindByOperationName("in queue", "internal")
	require.GreaterOrEqual(t, len(res), 1)

	var queue *jaeger.Span

	for i := range res {
		r := &res[i]
		// Check parenthood
		p, ok := trace.ParentOf(r)

		if ok {
			if p.TraceID == server.TraceID && p.SpanID == server.SpanID {
				queue = r
				break
			}
		}
	}
	require.NotNil(t, queue)
	// check span attributes
	sd = queue.Diff(
		jaeger.Tag{Key: "span.kind", Type: "string", Value: "internal"},
	)
	assert.Empty(t, sd, sd.String())

	// Check the information of the "processing" span
	res = trace.FindByOperationName("processing", "internal")
	require.GreaterOrEqual(t, len(res), 1)

	var processing *jaeger.Span

	for i := range res {
		r := &res[i]
		// Check parenthood
		p, ok := trace.ParentOf(r)

		if ok {
			if p.TraceID == server.TraceID && p.SpanID == server.SpanID {
				processing = r
				break
			}
		}
	}

	require.NotNil(t, processing)
	sd = processing.Diff(
		jaeger.Tag{Key: "span.kind", Type: "string", Value: "internal"},
	)
	assert.Empty(t, sd, sd.String())

	// We don't find client trace, since we are forcing the maximum transaction time
	// to be very low, to test that long running transactions break
	res = trace.FindByOperationName("GET /echoBack", "client")
	require.Empty(t, res)
}

// A method outside the semconv http.request.method enum has to be reported as
// _OTHER, with the wire value moved to http.request.method_original. Without
// the clamp http.request.method carries arbitrary bytes off the request line.
func testHTTPTracesUnknownMethod(t *testing.T) {
	const (
		slug = "unknown-method"
		// Kept within 7 bytes so the same assertion holds on the Go uprobe path,
		// whose method field is k_method_max_len wide.
		method = "PURGE"
	)

	// Ensure OBI is attached before sending the single marker request; this
	// subtest may run first (e.g. filtered runs), without prior warm-up.
	waitForTestComponents(t, instrumentedServiceStdURL)

	req, err := http.NewRequest(method, instrumentedServiceStdURL+"/"+slug, nil)
	require.NoError(t, err)
	resp, err := testHTTPClient.Do(req)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())

	var span jaeger.Span
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		r, err := getJaeger(jaegerQueryURL + "?service=testserver&limit=1000")
		require.NoError(ct, err)
		if r == nil {
			return
		}
		defer r.Body.Close()
		require.Equal(ct, http.StatusOK, r.StatusCode)

		var tq jaeger.TracesQuery
		require.NoError(ct, json.NewDecoder(r.Body).Decode(&tq))

		traces := tq.FindBySpan(jaeger.Tag{Key: "url.path", Type: "string", Value: "/" + slug})
		require.NotEmpty(ct, traces)

		found := false
		for _, s := range traces[len(traces)-1].Spans {
			if _, ok := jaeger.FindIn(s.Tags, "http.request.method_original"); ok {
				span, found = s, true
				break
			}
		}
		require.True(ct, found, "no span carrying http.request.method_original")
	}, testTimeout, 100*time.Millisecond)

	sd := span.Diff(
		jaeger.Tag{Key: "http.request.method", Type: "string", Value: "_OTHER"},
		jaeger.Tag{Key: "http.request.method_original", Type: "string", Value: method},
	)
	assert.Empty(t, sd, sd.String())
}
