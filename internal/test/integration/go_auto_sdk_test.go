// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
	"github.com/ory/dockertest/v4"
	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/internal/test/integration/components/jaeger"
	ti "go.opentelemetry.io/obi/pkg/test/integration"
)

const (
	goAutoSDKPort            = "8090"
	goAutoSDKProcess         = "goautosdk"
	goAutoSDKMetricsURL      = "http://localhost:8999/internal/metrics"
	goAutoSDKTraceQueryLimit = "256"
)

type goAutoSDKVersion struct {
	version             string
	dockerfile          string
	image               string
	buildArgs           map[string]*string
	internal            bool
	verifyDeferredWrite bool
	embedded            bool
	order               []string
}

func TestGoAutoSDKActivation(t *testing.T) {
	if KernelLockdownMode() {
		t.Skip("Go Auto SDK activation requires bpf_probe_write_user")
	}

	network := setupDockerNetwork(t)
	setupContainerJaeger(t, network)

	versions := []goAutoSDKVersion{
		{
			version:    "1.33.0",
			dockerfile: "internal/test/integration/components/goautosdk/Dockerfile-1.33",
			image:      "hatest-goautosdk-133",
		},
		{
			version:    "latest",
			dockerfile: "internal/test/integration/components/goautosdk/Dockerfile-latest",
			image:      "hatest-goautosdk-latest",
		},
	}

	runGoAutoSDKActivation(t, network, versions)
}

func TestGoInternalSDKActivation(t *testing.T) {
	otelVersion := os.Getenv("OBI_TEST_OTEL_GO_VERSION")
	if otelVersion == "" {
		t.Skip("set OBI_TEST_OTEL_GO_VERSION to an OTel Go version with the internal Auto SDK")
	}
	if KernelLockdownMode() {
		t.Skip("Go Auto SDK activation requires bpf_probe_write_user")
	}

	network := setupDockerNetwork(t)
	setupContainerJaeger(t, network)

	// Cold-page faults depend on the allocator and host kernel.
	verifyDeferredWrite := os.Getenv("OBI_TEST_GO_DEFERRED_WRITE") == "1"
	var versions []goAutoSDKVersion
	for _, stripped := range []string{"false", "true"} {
		mode := "internal"
		if stripped == "true" {
			mode += "-stripped"
		}
		versions = append(versions, goAutoSDKVersion{
			version:             mode,
			dockerfile:          "internal/test/integration/components/goautosdk/Dockerfile-internal",
			image:               "hatest-goautosdk-" + mode,
			buildArgs:           map[string]*string{"OTEL_VERSION": &otelVersion, "STRIPPED": &stripped},
			internal:            true,
			verifyDeferredWrite: verifyDeferredWrite,
		})
	}
	runGoAutoSDKActivation(t, network, versions)
}

func TestGoEmbeddedSDKActivation(t *testing.T) {
	if KernelLockdownMode() {
		t.Skip("Go Auto SDK activation requires bpf_probe_write_user")
	}
	network := setupDockerNetwork(t)
	setupContainerJaeger(t, network)
	var versions []goAutoSDKVersion
	for _, otelVersion := range []string{"1.35.0", "latest"} {
		for _, toolchain := range []string{"previous", "current"} {
			for _, order := range [][]string{nil, {"external", "embedded"}, {"embedded", "external"}} {
				sources := "main.go"
				if len(order) != 0 {
					sources += " external.go"
				}
				mode := strings.Join(order, "-")
				if len(order) == 0 {
					mode = "embedded-only"
				}
				label := otelVersion + "-" + toolchain + "-" + mode
				versions = append(versions, goAutoSDKVersion{
					version: label, image: "hatest-goautosdk-" + strings.ReplaceAll(label, ".", "-"),
					dockerfile: "internal/test/integration/components/goautosdk/Dockerfile-embedded",
					embedded:   true, order: order,
					buildArgs: map[string]*string{"GO_TOOLCHAIN": &toolchain, "OTEL_VERSION": &otelVersion, "SOURCES": &sources},
				})
			}
		}
	}
	runGoAutoSDKActivation(t, network, versions)
}

func runGoAutoSDKActivation(t *testing.T, network dockertest.Network, versions []goAutoSDKVersion) {
	for _, version := range versions {
		t.Run("otel-"+version.version, func(t *testing.T) {
			service := "goautosdk-" + strings.ReplaceAll(version.version, ".", "-")
			setupGoAutoSDKServer(t, network, version, service)
			if version.internal {
				ti.DoHTTPGet(t, "http://localhost:"+goAutoSDKPort+"/activation", http.StatusServiceUnavailable)
			}

			o := obi{
				Env: []string{
					"OTEL_EBPF_EXECUTABLE_PATH=" + goAutoSDKProcess,
					"OTEL_EBPF_OPEN_PORT=" + goAutoSDKPort,
				},
				SecurityConfigSuffix: "_none",
				Logs:                 createLogOutput(t, "go-auto-sdk-"+version.version),
			}
			obiContainer := o.instrument(t, network, "obi-config-go-auto-sdk.yml")

			waitForGoAutoSDKInstrumentation(t)
			for index, sdk := range version.order {
				waitForGoAutoSDKActivation(t, "?sdk="+sdk+"&context="+[]string{"local", "remote"}[index])
			}
			waitForGoAutoSDKActivation(t)

			if version.embedded {
				for _, contextKind := range []string{"local", "remote"} {
					testGoAutoSDKRichSpans(t, version.version, service, "?context="+contextKind)
				}
				if len(version.order) != 0 {
					testGoAutoSDKRichSpans(t, version.version, service, "?sdk=external")
				}
			}
			t.Run("rich root and child spans", func(t *testing.T) {
				testGoAutoSDKRichSpans(t, version.version, service)
			})
			t.Run("page boundary span contexts", func(t *testing.T) {
				testGoAutoSDKPageBoundarySpans(t, version.version, service)
			})
			if version.verifyDeferredWrite {
				t.Run("deferred span context write", func(t *testing.T) {
					testGoAutoSDKDeferredWrite(t, obiContainer, service)
				})
			}
			t.Run("oversized payload cleanup", func(t *testing.T) {
				testGoAutoSDKOversizedPayload(t, version.version, service)
			})
		})
	}
}

func setupGoAutoSDKServer(
	t *testing.T,
	network dockertest.Network,
	version goAutoSDKVersion,
	service string,
) {
	t.Helper()

	require.NoError(
		t,
		buildDockerImage(t.Context(), t.Output(), version.image, version.dockerfile, version.buildArgs),
		"could not build Go Auto SDK %s fixture",
		version.version,
	)

	sdk := "external"
	if version.embedded {
		sdk = "embedded"
	}
	env := []string{
		"OTEL_TEST_VERSION=" + version.version,
		"OTEL_TEST_SDK=" + sdk,
		"OTEL_SERVICE_NAME=" + service,
	}
	if version.verifyDeferredWrite {
		env = append(env, "GODEBUG=disablethp=1")
	}
	server, err := dockerPool.Run(
		t.Context(),
		version.image,
		dockertest.WithName(fmt.Sprintf("goautosdk-%s-%d", strings.ReplaceAll(version.version, ".", "-"), time.Now().UnixNano())),
		dockertest.WithEnv(env),
		dockertest.WithPortBindings(portBindings(goAutoSDKPort+"/tcp", goAutoSDKPort)),
		dockertest.WithContainerConfig(func(config *container.Config) {
			config.ExposedPorts = exposedPorts(goAutoSDKPort + "/tcp")
		}),
		dockertest.WithoutReuse(),
	)
	require.NoError(t, err, "could not start Go Auto SDK %s fixture", version.version)
	t.Cleanup(func() {
		require.NoError(t, server.Close(context.Background()), "could not remove Go Auto SDK fixture")
	})

	_, err = dockerPool.Client().NetworkConnect(t.Context(), network.ID(), client.NetworkConnectOptions{
		Container: server.ID(),
	})
	require.NoError(t, err, "could not connect Go Auto SDK fixture to test network")

	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		resp, err := http.Get("http://localhost:" + goAutoSDKPort + "/health")
		require.NoError(ct, err)
		if resp == nil {
			return
		}
		defer resp.Body.Close()
		require.Equal(ct, http.StatusOK, resp.StatusCode)
	}, testTimeout, 100*time.Millisecond)
}

func waitForGoAutoSDKInstrumentation(t *testing.T) {
	t.Helper()

	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		resp, err := http.Get(goAutoSDKMetricsURL)
		require.NoError(ct, err)
		if resp == nil {
			return
		}
		defer resp.Body.Close()
		require.Equal(ct, http.StatusOK, resp.StatusCode)

		parser := expfmt.NewTextParser(model.UTF8Validation)
		metrics, err := parser.TextToMetricFamilies(resp.Body)
		require.NoError(ct, err)
		instrumented, ok := metrics["obi_instrumented_processes"]
		require.True(ct, ok)

		for _, metric := range instrumented.Metric {
			for _, label := range metric.Label {
				if label.GetName() == "process_executable_name" &&
					label.GetValue() == goAutoSDKProcess &&
					metric.GetGauge().GetValue() == 1 {
					return
				}
			}
		}
		require.Fail(ct, "Go Auto SDK fixture was not instrumented")
	}, testTimeout, 100*time.Millisecond)
}

func waitForGoAutoSDKActivation(t *testing.T, query ...string) {
	t.Helper()

	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		resp, err := http.Get("http://localhost:" + goAutoSDKPort + "/activation" + strings.Join(query, ""))
		require.NoError(ct, err)
		if resp == nil {
			return
		}
		defer resp.Body.Close()
		require.Equal(ct, http.StatusNoContent, resp.StatusCode)
	}, testTimeout, 100*time.Millisecond)
}

func testGoAutoSDKRichSpans(t *testing.T, version, service string, query ...string) {
	q := strings.Join(query, "")
	ti.DoHTTPGet(t, "http://localhost:"+goAutoSDKPort+"/spans"+q, http.StatusOK)
	values, err := url.ParseQuery(strings.TrimPrefix(q, "?"))
	require.NoError(t, err)
	suffix := version
	if name := values.Get("context") + values.Get("sdk"); name != "" {
		suffix += "-" + name
	}

	rootName := autoSDKSpanName("root", suffix)
	trace := waitForGoAutoSDKTrace(t, service, rootName)

	require.Len(t, trace.Spans, 2, "rich spans must not have synthetic duplicates")
	roots := trace.FindByOperationName(rootName, "producer")
	require.Len(t, roots, 1)
	root := roots[0]
	require.Empty(t, root.References)
	require.NotEmpty(t, root.TraceID)
	require.NotEmpty(t, root.SpanID)
	assert.Empty(t, root.Diff(
		jaeger.Tag{Key: "obitest.activation.version", Type: "string", Value: version},
		jaeger.Tag{Key: "obitest.activation.root", Type: "bool", Value: true},
		jaeger.Tag{Key: "otel.scope.name", Type: "string", Value: "go-auto-sdk-activation-test"},
		jaeger.Tag{Key: "otel.scope.version", Type: "string", Value: "v1.0.0"},
	))
	require.Len(t, root.Logs, 1)
	assert.Empty(t, jaeger.Diff([]jaeger.Tag{
		{Key: "event", Type: "string", Value: "root event"},
		{Key: "obitest.event.detail", Type: "string", Value: "preserved"},
	}, root.Logs[0].Fields))

	childName := autoSDKSpanName("child", suffix)
	children := trace.FindByOperationName(childName, "client")
	require.Len(t, children, 1)
	child := children[0]
	require.Equal(t, root.TraceID, child.TraceID)

	parent, ok := trace.ParentOf(&child)
	require.True(t, ok)
	assert.Equal(t, root.SpanID, parent.SpanID)
	assert.Empty(t, child.Diff(
		jaeger.Tag{Key: "obitest.activation.answer", Type: "int64", Value: float64(42)},
		jaeger.Tag{Key: "otel.status_code", Type: "string", Value: "ERROR"},
		jaeger.Tag{Key: "otel.status_description", Type: "string", Value: "expected test status"},
	))
	require.Len(t, child.Logs, 1)
	assert.Empty(t, jaeger.Diff([]jaeger.Tag{
		{Key: "event", Type: "string", Value: "exception"},
		{Key: "exception.message", Type: "string", Value: "expected test error"},
		{Key: "error.detail", Type: "string", Value: "preserved"},
	}, child.Logs[0].Fields))
}

func testGoAutoSDKPageBoundarySpans(t *testing.T, version, service string) {
	resp, err := http.Get("http://localhost:" + goAutoSDKPort + "/page-boundary")
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	spanAddress := resp.Header.Get("X-Auto-SDK-Span-Address")
	require.NotEmpty(t, spanAddress)

	rootName := autoSDKSpanName("page-boundary-root", version)
	trace := waitForGoAutoSDKTrace(t, service, rootName)

	require.Len(t, trace.Spans, 2)
	roots := trace.FindByOperationName(rootName, "internal")
	require.Len(t, roots, 1)
	require.NotEmpty(t, roots[0].TraceID)
	require.NotEmpty(t, roots[0].SpanID)
	require.Empty(t, roots[0].References)

	children := trace.FindByOperationName(autoSDKSpanName("page-boundary-child", version), "internal")
	require.Len(t, children, 1)
	require.Equal(t, roots[0].TraceID, children[0].TraceID)
	parent, ok := trace.ParentOf(&children[0])
	require.True(t, ok)
	assert.Equal(t, roots[0].SpanID, parent.SpanID)
}

func testGoAutoSDKDeferredWrite(t *testing.T, obiContainer, service string) {
	t.Helper()

	requestStart := time.Now()
	resp, err := http.Get("http://localhost:" + goAutoSDKPort + "/deferred-write")
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	type candidate struct {
		Operation string
		TraceID   string
		SpanID    string
	}
	var candidates map[string]candidate
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&candidates))
	require.NotEmpty(t, candidates)

	const marker = "go auto SDK deferred context span="
	options := client.ContainerLogsOptions{
		ShowStdout: true,
		ShowStderr: true,
		Since:      requestStart.Format(time.RFC3339Nano),
	}
	var matched candidate
	var matchedAddress string
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		for _, line := range containerLogsWithOptions(ct, dockerPool.Client(), obiContainer, options) {
			_, value, found := strings.Cut(line, marker)
			if !found {
				continue
			}
			address, _, _ := strings.Cut(value, " ")
			if c, ok := candidates[address]; ok {
				matched = c
				matchedAddress = address
				return
			}
		}
		require.Fail(ct, "could not match a deferred write with a valid fixture span context")
	}, testTimeout, 100*time.Millisecond)

	trace := waitForGoAutoSDKTrace(t, service, matched.Operation)
	spans := trace.FindByOperationName(matched.Operation, "internal")
	require.Len(t, spans, 1)
	assert.Equal(t, matched.TraceID, spans[0].TraceID)
	assert.Equal(t, matched.SpanID, spans[0].SpanID)
	t.Logf("observed a deferred write and matching exported span for address %s", matchedAddress)
}

func testGoAutoSDKOversizedPayload(t *testing.T, version, service string) {
	ti.DoHTTPGet(t, "http://localhost:"+goAutoSDKPort+"/oversized", http.StatusOK)

	afterName := autoSDKSpanName("after-oversized", version)
	trace := waitForGoAutoSDKTrace(t, service, afterName)
	require.Len(t, trace.Spans, 1)
	after := trace.FindByOperationName(afterName, "internal")
	require.Len(t, after, 1)
	assert.Empty(t, after[0].References, "oversized span state must be cleaned up before the next root span")

	oversizedName := autoSDKSpanName("oversized", version)
	var queryErr error
	richAbsent := assert.Never(t, func() bool {
		var oversized jaeger.TracesQuery
		oversized, queryErr = fetchGoAutoSDKTraces(service, oversizedName)
		if queryErr != nil {
			return false
		}
		for _, trace := range oversized.Data {
			for _, span := range trace.FindByOperationName(oversizedName, "") {
				if _, ok := jaeger.FindIn(span.Tags, "oversized.value"); ok {
					return true
				}
			}
		}
		return false
	}, 2*time.Second, 100*time.Millisecond, "payloads exceeding the 16 KiB bound must not be emitted as rich spans")
	require.NoError(t, queryErr)
	require.True(t, richAbsent)
}

func waitForGoAutoSDKTrace(t *testing.T, service, operation string) jaeger.Trace {
	t.Helper()

	var traces jaeger.TracesQuery
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		var err error
		traces, err = fetchGoAutoSDKTraces(service, operation)
		require.NoError(ct, err)
		require.Len(ct, traces.Data, 1)
	}, testTimeout, 100*time.Millisecond)

	return traces.Data[0]
}

func fetchGoAutoSDKTraces(service, operation string) (jaeger.TracesQuery, error) {
	params := url.Values{
		"service":   {service},
		"operation": {operation},
		"limit":     {goAutoSDKTraceQueryLimit},
	}
	resp, err := getJaeger(jaegerQueryURL + "?" + params.Encode())
	if err != nil {
		return jaeger.TracesQuery{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return jaeger.TracesQuery{}, fmt.Errorf("query Jaeger: status %s", resp.Status)
	}

	var traces jaeger.TracesQuery
	if err := json.NewDecoder(resp.Body).Decode(&traces); err != nil {
		return jaeger.TracesQuery{}, err
	}
	return traces, nil
}

func autoSDKSpanName(name, version string) string {
	return fmt.Sprintf("auto-sdk-%s-%s", name, version)
}
