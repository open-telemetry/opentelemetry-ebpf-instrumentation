// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"path"
	"sync"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
	"github.com/ory/dockertest/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/internal/test/integration/components/docker"
	"go.opentelemetry.io/obi/internal/test/integration/components/jaeger"
	"go.opentelemetry.io/obi/internal/test/integration/components/promtest"
	ti "go.opentelemetry.io/obi/pkg/test/integration"
)

const goOTelTestServerImage = "hatest-testserver-go-otel"

var (
	buildGoOTelTestServerOnce sync.Once
	buildGoOTelTestServerErr  error
)

func findHTTPGetTraces(tq jaeger.TracesQuery, route string) []jaeger.Trace {
	methodTags := []jaeger.Tag{
		{Key: "http.request.method", Type: "string", Value: "GET"},
		{Key: "http.method", Type: "string", Value: "GET"},
	}
	pathTags := []jaeger.Tag{
		{Key: "url.path", Type: "string", Value: route},
		{Key: "http.target", Type: "string", Value: route},
	}

	for _, methodTag := range methodTags {
		for _, pathTag := range pathTags {
			traces := tq.FindBySpan(methodTag, pathTag)
			if len(traces) > 0 {
				return traces
			}
		}
	}
	return nil
}

func setupGoOTelTestServer(t *testing.T, net dockertest.Network, env []string) {
	t.Helper()

	buildGoOTelTestServerOnce.Do(func() {
		t.Log("Building Go OpenTelemetry test server image...")
		buildGoOTelTestServerErr = buildDockerImage(t.Context(), t.Output(), goOTelTestServerImage, "internal/test/integration/components/go_otel/Dockerfile")
		if buildGoOTelTestServerErr != nil {
			return
		}
		t.Log("Go OpenTelemetry test server image built successfully")
	})
	require.NoError(t, buildGoOTelTestServerErr, "could not build test server Docker image")

	t.Log("Starting Go OpenTelemetry test server container...")
	testserver, err := dockerPool.Run(t.Context(), goOTelTestServerImage,
		dockertest.WithName(fmt.Sprintf("testserver-otel-test-%d", time.Now().UnixNano())),
		dockertest.WithEnv(env),
		dockertest.WithPortBindings(portBindings("8080/tcp", "8080")),
		dockertest.WithContainerConfig(func(config *container.Config) {
			config.ExposedPorts = exposedPorts("8080/tcp")
		}),
		dockertest.WithoutReuse(),
	)
	require.NoError(t, err, "could not start test server container")
	t.Cleanup(func() {
		require.NoError(t, testserver.Close(context.Background()), "could not remove test server container")
	})
	_, err = dockerPool.Client().NetworkConnect(t.Context(), net.ID(), client.NetworkConnectOptions{
		Container: testserver.ID(),
	})
	require.NoError(t, err, "could not connect test server container to network")
	t.Log("Go OpenTelemetry test server container started")
}

func testForHTTPGoOTelLibrary(t *testing.T, route, svcNs string) {
	for range 4 {
		ti.DoHTTPGet(t, "http://localhost:8080"+route, 200)
	}

	// Eventually, Prometheus would make this query visible
	var (
		pq     = promtest.Client{HostPort: prometheusHostPort}
		labels = `http_request_method="GET",` +
			`http_response_status_code="200",` +
			`service_name="rolldice",` +
			`http_route="` + route + `"`
	)
	if svcNs != "" {
		labels += `,service_namespace="` + svcNs + `"`
	}

	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		query := fmt.Sprintf("http_server_request_duration_seconds_count{%s}", labels)
		checkServerPromQueryResult(ct, pq, query, 1)
	}, testTimeout, 100*time.Millisecond)

	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		query := fmt.Sprintf("http_server_request_body_size_bytes_count{%s}", labels)
		checkServerPromQueryResult(ct, pq, query, 3)
	}, testTimeout, 100*time.Millisecond)

	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		query := fmt.Sprintf("http_server_response_body_size_bytes_count{%s}", labels)
		checkServerPromQueryResult(ct, pq, query, 3)
	}, testTimeout, 100*time.Millisecond)

	slug := route[1:]

	var trace jaeger.Trace
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		resp, err := getJaeger(jaegerQueryURL + "?service=rolldice&operation=GET%20%2F" + slug)
		require.NoError(ct, err)
		if resp == nil {
			return
		}
		require.Equal(ct, http.StatusOK, resp.StatusCode)
		var tq jaeger.TracesQuery
		require.NoError(ct, json.NewDecoder(resp.Body).Decode(&tq))
		traces := tq.FindBySpan(jaeger.Tag{Key: "url.path", Type: "string", Value: "/" + slug})
		require.NotEmpty(ct, traces)
		trace = traces[0]
		require.Len(ct, trace.Spans, 3) // parent - in queue - processing
	}, testTimeout, 100*time.Millisecond)

	// Check the information of the parent span
	res := trace.FindByOperationName("GET /"+slug, "server")
	require.Len(t, res, 1)
	parent := res[0]
	require.NotEmpty(t, parent.TraceID)
}

func testInstrumentationMissing(t *testing.T, route, svcNs string) {
	for range 4 {
		ti.DoHTTPGet(t, "http://localhost:8080"+route, 200)
	}

	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		resp, err := getJaeger(jaegerQueryURL + "?service=dicer")
		require.NoError(ct, err)
		if resp == nil {
			return
		}
		require.Equal(ct, http.StatusOK, resp.StatusCode)
		var tq jaeger.TracesQuery
		require.NoError(ct, json.NewDecoder(resp.Body).Decode(&tq))
		traces := findHTTPGetTraces(tq, route)
		assert.LessOrEqual(ct, 1, len(traces))
	}, testTimeout, 100*time.Millisecond)

	// Eventually, Prometheus would make this query visible
	pq := promtest.Client{HostPort: prometheusHostPort}
	var results []promtest.Result

	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		var err error
		results, err = pq.Query(`http_server_request_duration_seconds_count{` +
			`http_request_method="GET",` +
			`http_response_status_code="200",` +
			`service_namespace="` + svcNs + `",` +
			`service_name="rolldice",` +
			`http_route="` + route + `"}`)
		require.NoError(ct, err)
		require.Empty(ct, results)
	}, testTimeout, 100*time.Millisecond)

	slug := route[1:]

	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		resp, err := getJaeger(jaegerQueryURL + "?service=rolldice&operation=GET%20%2F" + slug)
		require.NoError(ct, err)
		if resp == nil {
			return
		}
		require.Equal(ct, http.StatusOK, resp.StatusCode)
		var tq jaeger.TracesQuery
		require.NoError(ct, json.NewDecoder(resp.Body).Decode(&tq))
		traces := tq.FindBySpan(jaeger.Tag{Key: "url.path", Type: "string", Value: "/" + slug})
		require.Empty(ct, traces)
	}, testTimeout, 100*time.Millisecond)
}

func TestHTTPGoOTelInstrumentedApp(t *testing.T) {
	network := setupDockerNetwork(t)
	setupContainerPrometheus(t, network, "prometheus-config.yml")
	setupContainerJaeger(t, network)
	setupContainerWeaver(t, network)
	setupContainerCollector(t, network, "otelcol-config-weaver.yml")
	setupGoOTelTestServer(t, network, nil)

	if t.Failed() {
		return
	}

	// Start OBI to instrument the test server
	o := obi{
		Env: []string{
			"OTEL_EBPF_OPEN_PORT=8080",
		},
	}
	if !KernelLockdownMode() {
		o.SecurityConfigSuffix = "_none"
	}
	o.instrument(t, network, "obi-config-go-otel.yml")

	t.Run("Go RED metrics: http service instrumented with OTel", func(t *testing.T) {
		waitForTestComponents(t, "http://localhost:8080")
		testForHTTPGoOTelLibrary(t, "/rolldice", "integration-test")
	})

	runWeaverValidation(t)
}

func otelWaitForTestComponents(t *testing.T, url, subpath string) {
	pq := promtest.Client{HostPort: prometheusHostPort}
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		// first, verify that the test service endpoint is healthy
		req, err := http.NewRequest(http.MethodGet, url+subpath, nil)
		require.NoError(ct, err)
		r, err := testHTTPClient.Do(req)
		require.NoError(ct, err)
		require.Equal(ct, http.StatusOK, r.StatusCode)

		// now, verify that the metric has been reported.
		// we don't really care that this metric could be from a previous
		// test. Once one it is visible, it means that Otel and Prometheus are healthy
		results, err := pq.Query(`http_server_request_duration_seconds_count{http_request_method="GET"}`)
		if err == nil && len(results) == 0 {
			// Keep compatibility with older OTel metric naming.
			results, err = pq.Query(`http_server_duration_count{http_method="GET"}`)
		}
		require.NoError(ct, err)
		require.NotEmpty(ct, results)
	}, 1*time.Minute, time.Second)
}

func TestHTTPGoOTelAvoidsInstrumentedApp(t *testing.T) {
	network := setupDockerNetwork(t)
	setupContainerPrometheus(t, network, "prometheus-config.yml")
	setupContainerJaeger(t, network)
	setupContainerWeaver(t, network)
	setupContainerCollector(t, network, "otelcol-config-weaver.yml")
	setupGoOTelTestServer(t, network, []string{
		"OTEL_EXPORTER_OTLP_METRICS_ENDPOINT=http://otelcol:4319",
		"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT=http://jaeger:4318",
	})

	if t.Failed() {
		return
	}

	// Start OBI to instrument the test server
	o := obi{
		Logs: createLogOutput(t, "go-otel-avoids-instrumented-app"),
		Env: []string{
			"OTEL_EBPF_OPEN_PORT=8080",
		},
	}
	if !KernelLockdownMode() {
		o.SecurityConfigSuffix = "_none"
	}
	o.instrument(t, network, "obi-config-go-otel.yml")

	t.Run("Go RED metrics: http service instrumented with OTel, no istrumentation", func(t *testing.T) {
		otelWaitForTestComponents(t, "http://localhost:8080", "/smoke")
		waitForAvoidedTelemetry(t, "/smoke", "metrics")
		waitForAvoidedTelemetry(t, "/smoke", "traces")
		testInstrumentationMissing(t, "/rolldice", "integration-test")
	})

	runWeaverValidation(t)
}

// DNS lookups are only captured by the generic tracer, so the Go-specific
// tracers are skipped for the self-instrumented app.
func TestHTTPGoOTelAvoidsInstrumentedAppKeepsDNS(t *testing.T) {
	network := setupDockerNetwork(t)
	setupContainerPrometheus(t, network, "prometheus-config.yml")
	setupContainerJaeger(t, network)
	setupContainerWeaver(t, network)
	setupContainerCollector(t, network, "otelcol-config-weaver.yml")
	setupGoOTelTestServer(t, network, []string{
		"OTEL_EXPORTER_OTLP_METRICS_ENDPOINT=http://otelcol:4319",
		"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT=http://jaeger:4318",
	})

	if t.Failed() {
		return
	}

	o := obi{
		Logs: createLogOutput(t, "go-otel-avoids-instrumented-app-keeps-dns"),
		Env: []string{
			"OTEL_EBPF_OPEN_PORT=8080",
			"OTEL_EBPF_SKIP_GO_SPECIFIC_TRACERS=true",
		},
	}
	if !KernelLockdownMode() {
		o.SecurityConfigSuffix = "_none"
	}
	o.instrument(t, network, "obi-config-go-otel.yml")

	t.Run("DNS metrics: http service instrumented with OTel, generic tracer", func(t *testing.T) {
		waitForAvoidedTelemetry(t, "/smoke", "metrics")
		testDNSMetricsKept(t)
	})

	runWeaverValidation(t)
}

// The service exports OTLP metrics, but its SDK records no DNS lookups, so OBI
// keeps dns.lookup.duration for it. The app never resolves weaver on its own:
// every lookup of that name happens after OBI flagged the service.
func testDNSMetricsKept(t *testing.T) {
	pq := promtest.Client{HostPort: prometheusHostPort}

	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		ti.DoHTTPGet(ct, "http://localhost:8080/dns?host=weaver.", 200)

		results, err := pq.Query(`dns_lookup_duration_seconds_count{` +
			`dns_question_name="weaver.",` +
			`service_name="rolldice"}`)
		require.NoError(ct, err)
		enoughPromResults(ct, results)
		assert.LessOrEqual(ct, 1, totalPromCount(ct, results))
	}, testTimeout, time.Second)
}

func TestHTTPGoOTelDisabledOptInstrumentedApp(t *testing.T) {
	network := setupDockerNetwork(t)
	setupContainerPrometheus(t, network, "prometheus-config.yml")
	setupContainerJaeger(t, network)
	setupContainerWeaver(t, network)
	setupContainerCollector(t, network, "otelcol-config-weaver.yml")
	setupGoOTelTestServer(t, network, []string{
		"OTEL_EXPORTER_OTLP_METRICS_ENDPOINT=http://otelcol:4319",
		"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT=http://jaeger:4318",
	})

	if t.Failed() {
		return
	}

	// Start OBI to instrument the test server
	o := obi{
		Env: []string{
			"OTEL_EBPF_OPEN_PORT=8080",
			"OTEL_EBPF_EXCLUDE_OTEL_INSTRUMENTED_SERVICES=false",
		},
	}
	if !KernelLockdownMode() {
		o.SecurityConfigSuffix = "_none"
	}
	o.instrument(t, network, "obi-config-go-otel.yml")

	t.Run("Go RED metrics: http service instrumented with OTel, option disabled", func(t *testing.T) {
		otelWaitForTestComponents(t, "http://localhost:8080", "/smoke")
		time.Sleep(15 * time.Second) // ensure we see some calls to /v1/metrics /v1/traces
		testForHTTPGoOTelLibrary(t, "/rolldice", "integration-test")
	})

	runWeaverValidation(t)
}

func TestHTTPGoOTelInstrumentedAppGRPC(t *testing.T) {
	compose, err := docker.ComposeSuiteWithConfigMigration(
		"docker-compose-go-otel-grpc.yml",
		path.Join(pathOutput, "test-suite-go-otel-grpc.log"),
		docker.ConfigMigration{
			Source: "obi-config-go-otel-grpc.yml",
			Output: "obi-config-go-otel-grpc-v2.yml",
			Image:  "hatest-obi",
		},
	)
	require.NoError(t, err)

	// we are going to setup discovery directly in the configuration file
	compose.Env = append(compose.Env, `OTEL_EBPF_EXECUTABLE_PATH=`)
	lockdown := KernelLockdownMode()

	if !lockdown {
		compose.Env = append(compose.Env, `SECURITY_CONFIG_SUFFIX=_none`)
	}

	require.NoError(t, compose.Up())
	t.Cleanup(func() {
		require.NoError(t, compose.Close())
	})

	requireOBIConfigV2(t, compose, "/rolldice")

	t.Run("Go RED metrics: http service instrumented with OTel - GRPC", func(t *testing.T) {
		waitForTestComponents(t, "http://localhost:8080")
		testForHTTPGoOTelLibrary(t, "/rolldice", "")
	})
}

func otelWaitForTestComponentsTraces(t *testing.T, url, subpath string) {
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		// first, verify that the test service endpoint is healthy
		req, err := http.NewRequest(http.MethodGet, url+subpath, nil)
		require.NoError(ct, err)
		r, err := testHTTPClient.Do(req)
		require.NoError(ct, err)
		require.Equal(ct, http.StatusOK, r.StatusCode)

		resp, err := getJaeger(jaegerQueryURL + "?service=dicer")
		require.NoError(ct, err)
		if resp == nil {
			return
		}
		require.Equal(ct, http.StatusOK, resp.StatusCode)
		var tq jaeger.TracesQuery
		require.NoError(ct, json.NewDecoder(resp.Body).Decode(&tq))
		traces := findHTTPGetTraces(tq, subpath)
		assert.LessOrEqual(ct, 1, len(traces))
	}, 1*time.Minute, time.Second)
}

func TestHTTPGoOTelAvoidsInstrumentedAppGRPC(t *testing.T) {
	compose, err := docker.ComposeSuite("docker-compose-go-otel-grpc.yml", path.Join(pathOutput, "test-suite-go-otel-avoids-grpc.log"))
	require.NoError(t, err)

	// we are going to setup discovery directly in the configuration file
	compose.Env = append(compose.Env, `OTEL_EBPF_EXECUTABLE_PATH=`, `APP_OTEL_METRICS_ENDPOINT=http://otelcol:4317`, `APP_OTEL_TRACES_ENDPOINT=http://jaeger:4317`)
	lockdown := KernelLockdownMode()

	if !lockdown {
		compose.Env = append(compose.Env, `SECURITY_CONFIG_SUFFIX=_none`)
	}

	require.NoError(t, compose.Up())

	t.Run("Go RED metrics: http service instrumented with OTel, no istrumentation, GRPC", func(t *testing.T) {
		otelWaitForTestComponentsTraces(t, "http://localhost:8080", "/smoke")
		time.Sleep(15 * time.Second) // ensure we see some calls to /v1/metrics /v1/traces
		testInstrumentationMissing(t, "/rolldice", "integration-test")
	})

	require.NoError(t, compose.Close())
}
