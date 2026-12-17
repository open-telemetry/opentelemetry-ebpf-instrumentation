// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package integration

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	dto "github.com/prometheus/client_model/go"
	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"go.opentelemetry.io/obi/internal/test/integration/components/docker"
	"go.opentelemetry.io/obi/pkg/export/attributes"
)

var dotnetRuntimeImages = []struct {
	version string
	image   string
}{
	{"8.0", "mcr.microsoft.com/dotnet/runtime:8.0-bookworm-slim@sha256:21b0f8ba67bef2f121781d17a8e21956aeaa2d8da8e4b5db0da1ea8f91e2b6a1"},
	{"9.0", "mcr.microsoft.com/dotnet/runtime:9.0-bookworm-slim@sha256:aa21f09894760dc31b207e29256fcf9a74fb14da4384b81ba49b1f038604087f"},
	{"10.0", "mcr.microsoft.com/dotnet/runtime:10.0-noble@sha256:521b9fe16b7ddb58d74c6b8c2a9a5cce1c1b75cfa9a76a51086a88362a10f4d8"},
	{"11.0", "mcr.microsoft.com/dotnet/runtime:11.0-resolute@sha256:2fc7f5d84632998be6127d62c7dc5ce1957153f2a2ef2ad005bee59143c5d41a"},
}

func TestDotnetRuntimeMetrics(t *testing.T) {
	for _, runtime := range dotnetRuntimeImages {
		t.Run(runtime.version, func(t *testing.T) {
			for _, mode := range []string{"override", "quota", "affinity"} {
				t.Run(mode, func(t *testing.T) {
					testDotnetRuntimeMetrics(t, runtime.version, runtime.image, mode)
				})
			}
		})
	}
}

func TestDotnetRuntimeFragmentation(t *testing.T) {
	for _, runtime := range dotnetRuntimeImages {
		t.Run(runtime.version, func(t *testing.T) {
			for _, mode := range []string{"workstation", "server", "workstation-blocking", "server-blocking"} {
				t.Run(mode, func(t *testing.T) {
					testDotnetRuntimeMetrics(t, runtime.version, runtime.image, "fragmentation-"+mode)
				})
			}
		})
	}
}

func testDotnetRuntimeMetrics(t *testing.T, runtimeVersion, runtimeImage, mode string) {
	compose, err := docker.ComposeSuite("docker-compose-dotnet-runtime-metrics.yml",
		filepath.Join(pathOutput, "test-suite-dotnet-runtime-metrics-"+runtimeVersion+"-"+mode+".log"))
	require.NoError(t, err)
	socketDir := t.TempDir()
	compose.Env = append(compose.Env, "COMPOSE_PROJECT_NAME=obi-dotnet-runtime-metrics",
		"DOTNET_RUNTIME_SOCKET_DIR="+socketDir,
		"DOTNET_RUNTIME_VERSION="+runtimeVersion,
		"DOTNET_RUNTIME_IMAGE="+runtimeImage,
		fmt.Sprintf("DOTNET_RUNTIME_USER=%d:%d", os.Getuid(), os.Getgid()))
	expectedCPUCount := 1
	if strings.HasPrefix(mode, "fragmentation-") {
		server, background := "0", "1"
		if strings.HasPrefix(mode, "fragmentation-server") {
			server = "1"
		}
		if strings.HasSuffix(mode, "-blocking") {
			background = "0"
		}
		compose.Env = append(compose.Env, "DOTNET_RUNTIME_PROCESSOR_COUNT=2", "DOTNET_RUNTIME_CPUS=2", "DOTNET_RUNTIME_CPUSET=",
			"DOTNET_RUNTIME_SERVER_GC="+server, "DOTNET_RUNTIME_BACKGROUND_GC="+background)
	}
	switch mode {
	case "override":
		compose.Env = append(compose.Env, "DOTNET_RUNTIME_PROCESSOR_COUNT=2", "DOTNET_RUNTIME_CPUS=1", "DOTNET_RUNTIME_CPUSET=")
		expectedCPUCount = 2
	case "quota":
		compose.Env = append(compose.Env, "DOTNET_RUNTIME_PROCESSOR_COUNT=", "DOTNET_RUNTIME_CPUS=1", "DOTNET_RUNTIME_CPUSET=")
	case "affinity":
		var allowed unix.CPUSet
		require.NoError(t, unix.SchedGetaffinity(0, &allowed))
		cpu := 0
		for !allowed.IsSet(cpu) {
			cpu++
		}
		compose.Env = append(compose.Env, "DOTNET_RUNTIME_PROCESSOR_COUNT=", "DOTNET_RUNTIME_CPUS=2", fmt.Sprintf("DOTNET_RUNTIME_CPUSET=%d", cpu))
	}
	t.Cleanup(func() { require.NoError(t, compose.Close()) })
	// quota and affinity only change the CPU count value, so the override cycle covers their telemetry shapes
	if mode != "quota" && mode != "affinity" {
		t.Cleanup(func() { runWeaverValidation(t) })
	}
	require.NoError(t, compose.Up())

	client := &http.Client{Timeout: 2 * time.Second}
	const workload = "http://localhost:18080"
	var before struct {
		PID            int    `json:"pid"`
		RuntimeVersion string `json:"runtimeVersion"`
		Gen0           int    `json:"gen0"`
		Gen1           int    `json:"gen1"`
		Gen2           int    `json:"gen2"`
	}
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		response, err := client.Get(workload + "/snapshot")
		require.NoError(ct, err)
		defer response.Body.Close()
		require.Equal(ct, http.StatusOK, response.StatusCode)
		require.NoError(ct, json.NewDecoder(response.Body).Decode(&before))
		require.True(ct, strings.HasPrefix(before.RuntimeVersion, runtimeVersion+"."), "unexpected runtime version: %s", before.RuntimeVersion)
	}, testTimeout, time.Second)

	endpoints := []string{"http://localhost:18999/metrics", "http://localhost:19464/metrics"}
	baseline := make([][3]float64, len(endpoints))
	for index, endpoint := range endpoints {
		require.EventuallyWithT(t, func(ct *assert.CollectT) {
			values, err := scrapeDotnetGC(client, endpoint)
			require.NoError(ct, err)
			baseline[index] = values
		}, testTimeout, time.Second)
	}

	initialPID := before.PID
	sessionPattern := regexp.MustCompile(`started EventPipe GC collection[^\n]* session=([0-9]+)`)
	currentSession := func() (uint64, int, error) {
		logs, err := compose.LogsOutput("obi")
		if err != nil {
			return 0, 0, err
		}
		matches := sessionPattern.FindAllStringSubmatch(logs, -1)
		if len(matches) == 0 {
			return 0, 0, errors.New("no EventPipe session found in OBI logs")
		}
		session, err := strconv.ParseUint(matches[len(matches)-1][1], 10, 64)
		return session, len(matches), err
	}
	reconnect := func() {
		previousSession, previousStarts, err := currentSession()
		require.NoError(t, err)
		stopDotnetDiagnosticSession(t, socketDir, previousSession)
		require.EventuallyWithT(t, func(ct *assert.CollectT) {
			_, starts, err := currentSession()
			require.NoError(ct, err)
			require.Greater(ct, starts, previousStarts)
		}, testTimeout, time.Second)
	}
	_, _, err = currentSession()
	require.NoError(t, err, "CPU validation requires an active EventPipe session")
	if strings.HasPrefix(mode, "fragmentation-") {
		testDotnetFragmentationMetrics(t, client, workload, endpoints, reconnect,
			strings.HasPrefix(mode, "fragmentation-server"), !strings.HasSuffix(mode, "-blocking"))
		return
	}
	if mode != "override" {
		testDotnetCPUMetrics(t, client, workload, endpoints, expectedCPUCount, reconnect)
		return
	}
	for round := range 2 {
		if round == 1 {
			previousSession, previousStarts, err := currentSession()
			require.NoError(t, err)
			stopDotnetDiagnosticSession(t, socketDir, previousSession)
			// The runtime can reuse session IDs; each successful start adds a log entry.
			require.EventuallyWithT(t, func(ct *assert.CollectT) {
				_, starts, err := currentSession()
				require.NoError(ct, err)
				require.Greater(ct, starts, previousStarts, "OBI must open a replacement EventPipe session")
			}, testTimeout, time.Second)

			// Allow baseline samples and both export intervals to pass, checking
			// that reconnecting preserves the totals before another forced GC.
			for range 5 {
				select {
				case <-time.After(time.Second):
				case <-t.Context().Done():
					t.Fatal(t.Context().Err())
				}
				for index, endpoint := range endpoints {
					values, err := scrapeDotnetGC(client, endpoint)
					require.NoError(t, err)
					require.Equal(t, baseline[index], values)
				}
			}
		}
		// Read the runtime's own counters immediately around the forced full GC.
		response, err := client.Get(workload + "/snapshot")
		require.NoError(t, err)
		require.NoError(t, json.NewDecoder(response.Body).Decode(&before))
		require.Equal(t, initialPID, before.PID)
		require.NoError(t, response.Body.Close())
		response, err = client.Post(workload+"/gc", "application/json", nil)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, response.StatusCode)
		after := before
		require.NoError(t, json.NewDecoder(response.Body).Decode(&after))
		require.NoError(t, response.Body.Close())
		require.Equal(t, before.PID, after.PID)
		require.Equal(t, before.Gen2+1, after.Gen2)
		delta := [3]float64{
			float64((after.Gen0 - before.Gen0) - (after.Gen1 - before.Gen1)),
			float64((after.Gen1 - before.Gen1) - (after.Gen2 - before.Gen2)),
			float64(after.Gen2 - before.Gen2),
		}
		for index, endpoint := range endpoints {
			require.EventuallyWithT(t, func(ct *assert.CollectT) {
				values, err := scrapeDotnetGC(client, endpoint)
				require.NoError(ct, err)
				for generation := range values {
					require.InDelta(ct, baseline[index][generation]+delta[generation], values[generation], 0)
				}
			}, testTimeout, time.Second)
			for generation := range delta {
				baseline[index][generation] += delta[generation]
			}
		}
		t.Logf("GC round %d: PID %d, Prometheus %v, OTLP %v", round+1, before.PID, baseline[0], baseline[1])
	}
	testDotnetCPUMetrics(t, client, workload, endpoints, expectedCPUCount, reconnect)
	testDotnetHeapMetrics(t, client, workload, endpoints, reconnect)
	testDotnetExceptionMetrics(t, client, workload, runtimeVersion, endpoints, reconnect)
	testDotnetCurrentMetrics(t, client, workload, endpoints)
	testDotnetCumulativeMetrics(t, client, workload, endpoints, func() {
		previousSession, previousStarts, err := currentSession()
		require.NoError(t, err)
		stopDotnetDiagnosticSession(t, socketDir, previousSession)
		require.EventuallyWithT(t, func(ct *assert.CollectT) {
			_, starts, err := currentSession()
			require.NoError(ct, err)
			require.Greater(ct, starts, previousStarts)
		}, testTimeout, time.Second)
	})
}

type dotnetCumulativeSnapshot struct {
	Allocated       float64 `json:"allocated"`
	PauseTime       float64 `json:"pauseTime"`
	CompiledIL      float64 `json:"compiledIL"`
	CompiledMethods float64 `json:"compiledMethods"`
	CompilationTime float64 `json:"compilationTime"`
	CompletedItems  float64 `json:"completedItems"`
	LockContentions float64 `json:"lockContentions"`
}

func (s dotnetCumulativeSnapshot) values() [7]float64 {
	return [7]float64{s.Allocated, s.PauseTime, s.CompiledIL, s.CompiledMethods, s.CompilationTime, s.CompletedItems, s.LockContentions}
}

var dotnetCumulativeMetricNames = [...]string{
	attributes.DotnetGCHeapTotalAllocated.Prom, attributes.DotnetGCPauseTime.Prom,
	attributes.DotnetJITCompiledILSize.Prom, attributes.DotnetJITCompiledMethods.Prom,
	attributes.DotnetJITCompilationTime.Prom, attributes.DotnetThreadPoolWorkItemCount.Prom,
	attributes.DotnetMonitorLockContentions.Prom,
}

func testDotnetCumulativeMetrics(t *testing.T, client *http.Client, workload string, endpoints []string, reconnect func()) {
	t.Helper()
	readReference := func() (dotnetCumulativeSnapshot, error) {
		var snapshot dotnetCumulativeSnapshot
		response, err := client.Get(workload + "/snapshot")
		if err != nil {
			return snapshot, err
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			return snapshot, fmt.Errorf("reference endpoint returned %s", response.Status)
		}
		err = json.NewDecoder(response.Body).Decode(&snapshot)
		return snapshot, err
	}
	previous := make([][]float64, len(endpoints))
	for round := range 2 {
		if round != 0 {
			reconnect()
		}
		// Allow the new session's baseline and both export intervals to pass.
		// Every scrape also checks that reconnecting preserves published totals.
		for range 5 {
			time.Sleep(time.Second)
			for index, endpoint := range endpoints {
				values, err := scrapeDotnetRuntime(client, endpoint, dotnetCumulativeMetricNames[:], dto.MetricType_COUNTER)
				require.NoError(t, err)
				for metric, value := range values {
					if previous[index] != nil {
						require.GreaterOrEqual(t, value, previous[index][metric], dotnetCumulativeMetricNames[metric])
					}
				}
				previous[index] = values
			}
		}
		initial, err := readReference()
		require.NoError(t, err)
		baseline := initial.values()
		var reference struct {
			Before dotnetCumulativeSnapshot `json:"before"`
			After  dotnetCumulativeSnapshot `json:"after"`
		}
		// The workload can wait for worker threads, so give this request its own timeout.
		loadClient := &http.Client{Timeout: time.Minute}
		response, err := loadClient.Post(workload+"/cumulative-run", "application/json", nil)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, response.StatusCode)
		require.NoError(t, json.NewDecoder(response.Body).Decode(&reference))
		require.NoError(t, response.Body.Close())
		before, after := reference.Before.values(), reference.After.values()
		var delta [7]float64
		for metric := range delta {
			delta[metric] = after[metric] - before[metric]
			require.Positive(t, delta[metric], dotnetCumulativeMetricNames[metric])
		}
		require.GreaterOrEqual(t, delta[0], float64(64*1024*1024))
		require.GreaterOrEqual(t, delta[3], float64(256))
		require.GreaterOrEqual(t, delta[5], float64(256))
		require.GreaterOrEqual(t, delta[6], float64(32))
		// The reference read after each scrape includes later JIT and HTTP work.
		// Tolerances cover activity between the two baseline samples.
		tolerances := [7]float64{32 * 1024 * 1024, 0.25, 128 * 1024, 256, 0.25, 128, 8}
		for index, endpoint := range endpoints {
			require.EventuallyWithT(t, func(ct *assert.CollectT) {
				values, err := scrapeDotnetRuntime(client, endpoint, dotnetCumulativeMetricNames[:], dto.MetricType_COUNTER)
				require.NoError(ct, err)
				latest, err := readReference()
				require.NoError(ct, err)
				upper := latest.values()
				for metric, value := range values {
					increase := value - previous[index][metric]
					require.GreaterOrEqual(ct, increase+1e-9, delta[metric], dotnetCumulativeMetricNames[metric])
					require.LessOrEqual(ct, increase, upper[metric]-baseline[metric]+tolerances[metric], dotnetCumulativeMetricNames[metric])
					if metric == 2 || metric == 3 {
						require.GreaterOrEqual(ct, value, after[metric], dotnetCumulativeMetricNames[metric])
						require.LessOrEqual(ct, value, upper[metric], dotnetCumulativeMetricNames[metric])
					}
				}
			}, testTimeout, time.Second)
			values, err := scrapeDotnetRuntime(client, endpoint, dotnetCumulativeMetricNames[:], dto.MetricType_COUNTER)
			require.NoError(t, err)
			t.Logf("cumulative round %d, %s: reference delta %v, exported %v", round+1, endpoint, delta, values)
			previous[index] = values
		}
	}
}

type dotnetCurrentSnapshot struct {
	WorkingSet    float64 `json:"workingSet"`
	GCCommitted   float64 `json:"gcCommitted"`
	ThreadCount   float64 `json:"threadCount"`
	QueueLength   float64 `json:"queueLength"`
	TimerCount    float64 `json:"timerCount"`
	AssemblyCount float64 `json:"assemblyCount"`
}

func (s dotnetCurrentSnapshot) values() [6]float64 {
	return [6]float64{s.WorkingSet, s.GCCommitted, s.ThreadCount, s.QueueLength, s.TimerCount, s.AssemblyCount}
}

var dotnetCurrentMetricNames = [...]string{
	attributes.DotnetProcessMemoryWorkingSet.Prom, attributes.DotnetGCCommittedMemory.Prom,
	attributes.DotnetThreadPoolThreadCount.Prom, attributes.DotnetThreadPoolQueueLength.Prom,
	attributes.DotnetTimerCount.Prom, attributes.DotnetAssemblyCount.Prom,
}

func testDotnetCurrentMetrics(t *testing.T, client *http.Client, workload string, endpoints []string) {
	t.Helper()
	readReference := func(path string) (dotnetCurrentSnapshot, error) {
		var snapshot dotnetCurrentSnapshot
		response, err := client.Get(workload + path)
		if err != nil {
			return snapshot, err
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			return snapshot, fmt.Errorf("reference endpoint returned %s", response.Status)
		}
		err = json.NewDecoder(response.Body).Decode(&snapshot)
		return snapshot, err
	}
	command := func(path string) {
		t.Helper()
		response, err := client.Post(workload+path, "application/json", nil)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, response.StatusCode)
		_, err = io.Copy(io.Discard, response.Body)
		require.NoError(t, err)
		require.NoError(t, response.Body.Close())
	}
	before, err := readReference("/snapshot")
	require.NoError(t, err)
	baseline := before.values()
	command("/load")
	peaks := make([][6]float64, len(endpoints))
	// The controller keeps the pool occupied for 30 seconds, then releases it
	// without needing an HTTP request on that same pool.
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		for index, endpoint := range endpoints {
			values, err := scrapeDotnetCurrent(client, endpoint)
			require.NoError(ct, err)
			for metric, increase := range [6]float64{64 * 1024 * 1024, 64 * 1024 * 1024, 1, 8, 30, 16} {
				require.GreaterOrEqual(ct, values[metric], baseline[metric]+increase, dotnetCurrentMetricNames[metric])
			}
			peaks[index] = values
		}
	}, 25*time.Second, time.Second)
	// Wait for the controller's queued work to drain before sending another
	// HTTP request, since HTTP processing also needs a thread-pool worker.
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		for _, endpoint := range endpoints {
			values, err := scrapeDotnetCurrent(client, endpoint)
			require.NoError(ct, err)
			require.Less(ct, values[3], float64(8))
		}
	}, testTimeout, time.Second)
	var peak dotnetCurrentSnapshot
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		var err error
		peak, err = readReference("/load-result")
		require.NoError(ct, err)
	}, testTimeout, time.Second)
	// Working set and incidental queued work or timers can vary between runtime
	// polling and the independent reference snapshot.
	tolerances := [6]float64{16 * 1024 * 1024, 1, 0, 1, 1, 0}
	for index, values := range peaks {
		for metric, expected := range peak.values() {
			require.InDelta(t, expected, values[metric], tolerances[metric], "%s: %s", endpoints[index], dotnetCurrentMetricNames[metric])
		}
	}
	command("/release")
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		after, err := readReference("/snapshot")
		require.NoError(ct, err)
		for metric, value := range after.values() {
			require.Less(ct, value, peak.values()[metric], dotnetCurrentMetricNames[metric])
		}
		for index, endpoint := range endpoints {
			values, err := scrapeDotnetCurrent(client, endpoint)
			require.NoError(ct, err)
			for metric, expected := range after.values() {
				require.Less(ct, values[metric], peaks[index][metric], dotnetCurrentMetricNames[metric])
				tolerance := tolerances[metric]
				if metric == 2 || metric == 3 {
					tolerance = 1 // HTTP handling can briefly use or queue a worker.
				}
				require.InDelta(ct, expected, values[metric], tolerance, dotnetCurrentMetricNames[metric])
			}
		}
	}, testTimeout, time.Second)
	t.Logf("current metrics: managed peak %v, Prometheus %v, OTLP %v; all six decreased after release", peak.values(), peaks[0], peaks[1])
}

func scrapeDotnetCurrent(client *http.Client, endpoint string) ([6]float64, error) {
	values, err := scrapeDotnetRuntime(client, endpoint, dotnetCurrentMetricNames[:], dto.MetricType_GAUGE)
	return [6]float64(values), err
}

func scrapeDotnetRuntime(client *http.Client, endpoint string, names []string, kind dto.MetricType) ([]float64, error) {
	values := make([]float64, len(names))
	response, err := client.Get(endpoint)
	if err != nil {
		return values, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return values, fmt.Errorf("metrics endpoint returned %s", response.Status)
	}
	parser := expfmt.NewTextParser(model.UTF8Validation)
	families, err := parser.TextToMetricFamilies(response.Body)
	if err != nil {
		return values, err
	}
	for index, name := range names {
		family := families[name]
		if family == nil || family.GetType() != kind {
			return values, fmt.Errorf("missing %s metric %s", kind, name)
		}
		seen := false
		for _, metric := range family.GetMetric() {
			labels := make(map[string]string)
			for _, label := range metric.GetLabel() {
				labels[label.GetName()] = label.GetValue()
			}
			if labels["service_name"] != "dotnet-runtime" || labels["service_namespace"] != "integration-test" {
				continue
			}
			if seen || labels["dotnet_gc_heap_generation"] != "" ||
				(kind == dto.MetricType_GAUGE && metric.Gauge == nil) ||
				(kind == dto.MetricType_COUNTER && metric.Counter == nil) {
				return values, fmt.Errorf("invalid or duplicate metric %s", name)
			}
			seen = true
			if kind == dto.MetricType_COUNTER {
				values[index] = metric.GetCounter().GetValue()
			} else {
				values[index] = metric.GetGauge().GetValue()
			}
		}
		if !seen {
			return values, fmt.Errorf("missing service identity for %s", name)
		}
	}
	return values, nil
}

// scrapeDotnetGC requires all three exclusive generation series and the service
// identity on both OBI's endpoint and the OTLP collector's Prometheus exporter.
func scrapeDotnetGC(client *http.Client, endpoint string) ([3]float64, error) {
	var values [3]float64
	response, err := client.Get(endpoint)
	if err != nil {
		return values, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return values, fmt.Errorf("metrics endpoint returned %s", response.Status)
	}
	parser := expfmt.NewTextParser(model.UTF8Validation)
	families, err := parser.TextToMetricFamilies(response.Body)
	if err != nil {
		return values, err
	}
	family := families[attributes.DotnetGCCollections.Prom]
	var seen [3]bool
	for _, metric := range family.GetMetric() {
		labels := make(map[string]string)
		for _, label := range metric.GetLabel() {
			labels[label.GetName()] = label.GetValue()
		}
		if labels["service_name"] != "dotnet-runtime" || labels["service_namespace"] != "integration-test" {
			continue
		}
		for generation := range values {
			if labels["dotnet_gc_heap_generation"] == fmt.Sprintf("gen%d", generation) {
				if seen[generation] || metric.Counter == nil {
					return values, fmt.Errorf("invalid or duplicate GC generation %d series", generation)
				}
				seen[generation] = true
				values[generation] = metric.GetCounter().GetValue()
			}
		}
	}
	if seen != [3]bool{true, true, true} {
		return values, fmt.Errorf("missing GC generation series: found %v", seen)
	}
	return values, nil
}

// StopTracing ends OBI's active stream without restarting the application.
func stopDotnetDiagnosticSession(t *testing.T, directory string, sessionID uint64) {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(directory, "dotnet-diagnostic-*-socket"))
	require.NoError(t, err)
	require.Len(t, paths, 1)
	root, err := os.Open(directory)
	require.NoError(t, err)
	defer root.Close()
	// Use the directory FD to stay below Unix socket path length limits.
	path := fmt.Sprintf("/proc/self/fd/%d/%s", root.Fd(), filepath.Base(paths[0]))
	conn, err := net.DialTimeout("unix", path, 5*time.Second)
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	// Diagnostic IPC v1: 28-byte message, EventPipe command set 2, StopTracing 1.
	header, err := hex.DecodeString("444f544e45545f4950435f5631001c0002010000")
	require.NoError(t, err)
	request := binary.LittleEndian.AppendUint64(header, sessionID)
	written, err := conn.Write(request)
	require.NoError(t, err)
	require.Equal(t, len(request), written)
	response := make([]byte, len(request))
	_, err = io.ReadFull(conn, response)
	require.NoError(t, err)
	// A successful server reply echoes the stopped session ID.
	request[16], request[17] = 0xff, 0
	require.Equal(t, request, response)
}
