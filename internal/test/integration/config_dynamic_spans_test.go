// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/internal/config/convert"
	"go.opentelemetry.io/obi/internal/config/schema"
	"go.opentelemetry.io/obi/internal/test/integration/components/docker"
	"go.opentelemetry.io/obi/internal/test/integration/components/jaeger"
	obiconfig "go.opentelemetry.io/obi/pkg/config"
)

const (
	dynamicSpansJavaServer    = "http://localhost:18080"
	dynamicSpansNodeServer    = "http://localhost:18090"
	dynamicSpanPollInterval   = 100 * time.Millisecond
	dynamicSpanSettleWindow   = 2 * time.Second
	dynamicSpanErrorBodyLimit = 2048
)

func TestConfigDynamicSpansReload(t *testing.T) {
	initial, err := os.ReadFile("configs/obi-config-dynamic-spans-v2.yml")
	require.NoError(t, err)
	first := dynamicSpanConfig(initial, "first")
	repeated := append(append([]byte(nil), first...), []byte("# redeliver identical dynamic spans\n")...)
	second := dynamicSpanConfig(initial, "second")
	for name, config := range map[string][]byte{
		"initial":  initial,
		"add":      first,
		"repeated": repeated,
		"replace":  second,
		"clear":    initial,
	} {
		validateDynamicSpanConfig(t, name, config)
	}

	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "obi.yml")
	replaceReloadConfig(t, configPath, initial)

	compose, err := docker.ComposeSuite("docker-compose-config-dynamic-spans.yml",
		filepath.Join(pathOutput, "test-suite-config-dynamic-spans.log"))
	require.NoError(t, err)
	compose.Env = append(compose.Env,
		"CONFIG_RELOAD_DIR="+configDir,
		"JAVA_HTTPCLIENT_RUNTIME_IMAGE=gradle:9.8.2-jdk21-noble@sha256:1278203f5f52e4781e6d7096250375a4d54ab599f26e5ba44e672b4bdbd793f7",
	)
	t.Cleanup(func() { assert.NoError(t, compose.Close()) })
	require.NoError(t, compose.Up())

	httpClient := &http.Client{Timeout: 30 * time.Second}
	t.Cleanup(httpClient.CloseIdleConnections)
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		doDynamicSpansHTTPGet(ct, httpClient, dynamicSpansJavaServer+"/call/dynamic-readiness")
		doDynamicSpansHTTPGet(ct, httpClient, dynamicSpansNodeServer+"/ready")
	}, testTimeout, 250*time.Millisecond)

	cl, err := client.New(client.FromEnv)
	require.NoError(t, err)
	defer cl.Close()
	obiID, err := compose.ServiceContainerID(t.Context(), "obi")
	require.NoError(t, err)
	obiBefore, err := cl.ContainerInspect(t.Context(), obiID, client.ContainerInspectOptions{})
	require.NoError(t, err)
	type workloadContainerState struct {
		id        string
		pid       int
		startedAt string
	}
	workloadStates := map[string]workloadContainerState{}
	for _, service := range []string{"java", "node"} {
		id, inspectErr := compose.ServiceContainerID(t.Context(), service)
		require.NoError(t, inspectErr)
		info, inspectErr := cl.ContainerInspect(t.Context(), id, client.ContainerInspectOptions{})
		require.NoError(t, inspectErr)
		require.Positive(t, info.Container.State.Pid, "%s container host PID", service)
		require.True(t, info.Container.State.Running, "%s container is not running", service)
		require.Zero(t, info.Container.RestartCount)
		workloadStates[service] = workloadContainerState{
			id:        id,
			pid:       info.Container.State.Pid,
			startedAt: info.Container.State.StartedAt,
		}
	}

	for _, workload := range dynamicSpanWorkloads {
		waitDynamicSpanTrace(t, httpClient, workload, "initial", map[string]int{
			workload.firstName:  0,
			workload.secondName: 0,
		})
	}

	t.Log("add Java and Node.js function spans to the existing processes")
	replaceReloadConfig(t, configPath, first)
	for _, workload := range dynamicSpanWorkloads {
		waitDynamicSpanTrace(t, httpClient, workload, "added", map[string]int{workload.firstName: 1})
	}

	t.Log("apply the same rules again and ensure the existing wrappers do not duplicate spans")
	replaceReloadConfig(t, configPath, repeated)
	for _, workload := range dynamicSpanWorkloads {
		waitDynamicSpanTrace(t, httpClient, workload, "repeated", map[string]int{workload.firstName: 1})
	}

	t.Log("replace the configured span names while retaining each target")
	replaceReloadConfig(t, configPath, second)
	for _, workload := range dynamicSpanWorkloads {
		waitDynamicSpanTrace(t, httpClient, workload, "replaced", map[string]int{
			workload.firstName:  0,
			workload.secondName: 1,
		})
	}

	t.Log("clear the dynamic spans")
	replaceReloadConfig(t, configPath, initial)
	for _, workload := range dynamicSpanWorkloads {
		waitDynamicSpanTrace(t, httpClient, workload, "cleared", map[string]int{
			workload.firstName:  0,
			workload.secondName: 0,
		})
	}

	obiIDAfter, err := compose.ServiceContainerID(t.Context(), "obi")
	require.NoError(t, err)
	assert.Equal(t, obiID, obiIDAfter, "OBI container ID changed")
	obiAfter, err := cl.ContainerInspect(t.Context(), obiID, client.ContainerInspectOptions{})
	require.NoError(t, err)
	assert.Equal(t, obiBefore.Container.State.StartedAt, obiAfter.Container.State.StartedAt)
	assert.True(t, obiAfter.Container.State.Running)
	assert.Zero(t, obiAfter.Container.RestartCount)

	t.Log("reinstall dynamic spans before restarting OBI")
	replaceReloadConfig(t, configPath, first)
	for _, workload := range dynamicSpanWorkloads {
		waitDynamicSpanTrace(t, httpClient, workload, "before-obi-restart", map[string]int{workload.firstName: 1})
	}

	t.Log("stop OBI, clear dynamic spans while it is stopped, and restart the same container")
	_, err = cl.ContainerStop(t.Context(), obiID, client.ContainerStopOptions{})
	require.NoError(t, err)
	stopped, err := cl.ContainerInspect(t.Context(), obiID, client.ContainerInspectOptions{})
	require.NoError(t, err)
	require.False(t, stopped.Container.State.Running, "OBI container is still running after stop")
	replaceReloadConfig(t, configPath, initial)
	_, err = cl.ContainerStart(t.Context(), obiID, client.ContainerStartOptions{})
	require.NoError(t, err)
	obiRestarted, err := cl.ContainerInspect(t.Context(), obiID, client.ContainerInspectOptions{})
	require.NoError(t, err)
	require.True(t, obiRestarted.Container.State.Running)
	require.NotEqual(t, obiBefore.Container.State.StartedAt, obiRestarted.Container.State.StartedAt,
		"OBI container start time did not change")

	for _, workload := range dynamicSpanWorkloads {
		waitDynamicSpanTrace(t, httpClient, workload, "after-obi-restart", map[string]int{
			workload.firstName:  0,
			workload.secondName: 0,
		})
	}

	for service, before := range workloadStates {
		id, inspectErr := compose.ServiceContainerID(t.Context(), service)
		require.NoError(t, inspectErr)
		assert.Equal(t, before.id, id, "%s container ID changed", service)
		info, inspectErr := cl.ContainerInspect(t.Context(), before.id, client.ContainerInspectOptions{})
		require.NoError(t, inspectErr)
		assert.Equal(t, before.pid, info.Container.State.Pid, "%s process PID changed", service)
		assert.Equal(t, before.startedAt, info.Container.State.StartedAt, "%s process container restarted", service)
		assert.True(t, info.Container.State.Running)
		assert.Zero(t, info.Container.RestartCount)
	}
}

type dynamicSpanWorkload struct {
	service, port, firstName, secondName string
	path                                 func(string) string
}

var dynamicSpanWorkloads = []dynamicSpanWorkload{
	{
		service: "dynamic-java", port: dynamicSpansJavaServer,
		firstName: "dynamic.java.first", secondName: "dynamic.java.second",
		path: func(id string) string { return "/call/" + id },
	},
	{
		service: "dynamic-node", port: dynamicSpansNodeServer,
		firstName: "dynamic.node.first", secondName: "dynamic.node.second",
		path: func(id string) string { return "/invoke/" + id },
	},
}

func dynamicSpanConfig(base []byte, version string) []byte {
	names := map[string]string{}
	if version != "" {
		names["java"] = "dynamic.java." + version
		names["node"] = "dynamic.node." + version
	}
	config := string(base)
	for language, port := range map[string]string{"java": "8080", "node": "3030"} {
		if name, ok := names[language]; ok {
			function := "Main.call"
			if language == "node" {
				function = "**/app.js:exports.selected"
			}
			replacement := fmt.Sprintf("open_ports: \"%s\"\n          refine:\n            spans/development:\n              - name: %q\n                on:\n                  function: %q", port, name, function)
			config = strings.Replace(config, "open_ports: \""+port+"\"", replacement, 1)
		}
	}
	return []byte(config)
}

func validateDynamicSpanConfig(t *testing.T, name string, data []byte) {
	t.Helper()

	doc, _, err := schema.ParseStandaloneYAML(obiconfig.ReplaceEnv(data))
	require.NoError(t, err, "parse %s dynamic span config", name)
	_, err = convert.DocumentToRuntime(doc)
	require.NoError(t, err, "import %s dynamic span config", name)
}

func waitDynamicSpanTrace(t *testing.T, httpClient *http.Client, workload dynamicSpanWorkload, marker string, expected map[string]int) {
	t.Helper()
	attempt := 0
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		attempt++
		path := workload.path(fmt.Sprintf("%s-%d", marker, attempt))
		start := time.Now().Truncate(time.Millisecond)
		doDynamicSpansHTTPGet(ct, httpClient, workload.port+path)
		require.EventuallyWithT(ct, func(traceCT *assert.CollectT) {
			trace, candidates, err := dynamicSpanTrace(workload.service, path)
			require.NoError(traceCT, err)
			require.NotEmpty(traceCT, trace.TraceID, "no HTTP trace for %s; Jaeger candidates for service %q: %v", path, workload.service, candidates)
		}, 10*time.Second, dynamicSpanPollInterval)

		for name, count := range expected {
			if count == 0 {
				continue
			}
			require.EventuallyWithT(ct, func(spanCT *assert.CollectT) {
				actual, queryErr := dynamicSpanCountSince(workload.service, name, start)
				require.NoError(spanCT, queryErr)
				assert.Equal(spanCT, count, actual, "unexpected number of %q spans since invocation", name)
			}, 5*time.Second, dynamicSpanPollInterval)
		}

		var queryErr error
		require.Never(ct, func() bool {
			for name, count := range expected {
				actual, err := dynamicSpanCountSince(workload.service, name, start)
				if err != nil {
					queryErr = err
					return true
				}
				if actual != count {
					return true
				}
			}
			return false
		}, dynamicSpanSettleWindow, dynamicSpanPollInterval, "dynamic span counts changed after they settled")
		require.NoError(ct, queryErr)
	}, testTimeout, 250*time.Millisecond)
}

func doDynamicSpansHTTPGet(t require.TestingT, httpClient *http.Client, target string) {
	// Keep the request body used by DoHTTPGetWithClient to preserve this fixture's request shape.
	request, err := http.NewRequest(http.MethodGet, target, strings.NewReader(`{"productId": 123456, "quantity": 100}`))
	require.NoError(t, err, "build GET request for %s", target)
	if err != nil {
		return
	}
	// Close the connection so OBI can flush the delayed server span without a later request.
	request.Close = true
	request.Header.Set("Content-Type", "application/json")
	resp, err := httpClient.Do(request)
	require.NoError(t, err, "GET %s failed", target)
	if err != nil {
		return
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusOK {
		_, err = io.Copy(io.Discard, resp.Body)
		require.NoError(t, err, "drain GET %s response body", target)
		return
	}

	body, readErr := io.ReadAll(io.LimitReader(resp.Body, dynamicSpanErrorBodyLimit+1))
	truncated := len(body) > dynamicSpanErrorBodyLimit
	if truncated {
		body = body[:dynamicSpanErrorBodyLimit]
	}
	bodyReadError := ""
	if readErr != nil {
		bodyReadError = fmt.Sprintf("; reading response body failed: %v", readErr)
	}
	require.Equal(t, http.StatusOK, resp.StatusCode,
		"GET %s returned HTTP %d (response body capped at %d bytes; truncated=%t): %q%s",
		target, resp.StatusCode, dynamicSpanErrorBodyLimit, truncated, string(body), bodyReadError)
}

func dynamicSpanTrace(service, path string) (jaeger.Trace, []string, error) {
	const maxCandidates = 12
	candidates := make([]string, 0, maxCandidates)
	trace, err := latestTraceMatching(service, func(trace jaeger.Trace) bool {
		for _, span := range trace.Spans {
			if len(candidates) == maxCandidates {
				break
			}
			pathTag, _ := jaeger.FindIn(span.Tags, "url.path")
			kindTag, _ := jaeger.FindIn(span.Tags, "span.kind")
			candidates = append(candidates, fmt.Sprintf("service=%q operation=%.120q url.path=%.120q span.kind=%.120q",
				service, span.OperationName, fmt.Sprint(pathTag.Value), fmt.Sprint(kindTag.Value)))
		}
		return traceHasSpanTags(trace,
			jaeger.Tag{Key: "url.path", Type: "string", Value: path},
			jaeger.Tag{Key: "span.kind", Type: "string", Value: "server"},
		)
	})
	return trace, candidates, err
}

func dynamicSpanCountSince(service, operation string, start time.Time) (int, error) {
	params := url.Values{
		"service":   {service},
		"operation": {operation},
		"start":     {strconv.FormatInt(start.UnixMicro(), 10)},
		"end":       {strconv.FormatInt(time.Now().UnixMicro(), 10)},
		"limit":     {"1000"},
	}
	resp, err := getJaeger(jaegerQueryURL + "?" + params.Encode())
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("Jaeger query for %s returned status %d", operation, resp.StatusCode)
	}
	var query jaeger.TracesQuery
	if err := json.NewDecoder(resp.Body).Decode(&query); err != nil {
		return 0, err
	}
	var count int
	for _, trace := range query.Data {
		for _, span := range trace.Spans {
			if span.OperationName == operation {
				count++
			}
		}
	}
	return count, nil
}
