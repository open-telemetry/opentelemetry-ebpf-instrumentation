// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path"
	goruntime "runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/moby/moby/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/internal/test/integration/components/docker"
	"go.opentelemetry.io/obi/internal/test/integration/components/jaeger"
)

type dotnetAsyncObservation struct {
	Trace          string `json:"trace"`
	Span           string `json:"span"`
	Parent         string `json:"parent"`
	OperationTrace string `json:"operationTrace"`
	OperationSpan  string `json:"operationSpan"`
	Outgoing       string `json:"outgoing"`
}

type dotnetAsyncDownstream struct {
	Trace    string `json:"trace"`
	Span     string `json:"span"`
	Parent   string `json:"parent"`
	Header   string `json:"header"`
	Protocol string `json:"protocol"`
}

func TestDotnetAsyncContext(t *testing.T) {
	if goruntime.GOARCH != "amd64" && goruntime.GOARCH != "arm64" {
		t.Skip(".NET execution-context tracing requires amd64 or arm64")
	}
	require.NoError(t, os.MkdirAll(pathOutput, 0o755))
	t.Logf("native platform: %s/%s", goruntime.GOOS, goruntime.GOARCH)
	for _, runtime := range []struct {
		version int
		image   string
	}{
		{6, "mcr.microsoft.com/dotnet/aspnet:6.0@sha256:e70c493f8af7f95bf459cb2b15c7e7a6173228929c2b7a9a6836b19377890e78"},
		{7, "mcr.microsoft.com/dotnet/aspnet:7.0@sha256:c7d9ee6cd01afe9aa80642e577c7cec9f5d87f88e5d70bd36fd61072079bc55b"},
		{8, "mcr.microsoft.com/dotnet/aspnet:8.0.33@sha256:b14a41431d252c640aae69b52320e512050fc53bafcb5012b97ccb9ca173c2d5"},
		{9, "mcr.microsoft.com/dotnet/aspnet:9.0-bookworm-slim@sha256:22db800f670f4c21327f463df2a0bc8f0947b44f58c13e582ab4ed7e34310f3e"},
		{10, "mcr.microsoft.com/dotnet/aspnet:10.0-noble@sha256:e4f02c02f087efd118ac2d279306df7ef2c686945dd9e42e53a5666564830cd7"},
	} {
		t.Run(strconv.Itoa(runtime.version), func(t *testing.T) {
			compose, err := docker.ComposeSuite("docker-compose-dotnet-async.yml", path.Join(pathOutput, fmt.Sprintf("dotnet-async-%d.log", runtime.version)))
			require.NoError(t, err)
			compose.Env = append(compose.Env, "DOTNET_ASYNC_VERSION="+strconv.Itoa(runtime.version), "DOTNET_ASYNC_RUNTIME_IMAGE="+runtime.image)
			t.Cleanup(func() { assert.NoError(t, compose.Close()) })
			require.NoError(t, compose.Up())
			var warmupAt time.Time
			var warmup dotnetAsyncObservation
			require.EventuallyWithT(t, func(ct *assert.CollectT) {
				if warmup.Trace == "" || time.Since(warmupAt) > 5*time.Second {
					warmup = callDotnetAsync(ct, "root-warmup", "h1", "await", "")
					warmupAt = time.Now()
					require.NotEmpty(ct, warmup.Trace)
				}
				trace := fetchDotnetAsyncTrace(ct, warmup.Trace)
				_, ok := dotnetSpanByID(trace, warmup.Span)
				require.True(ct, ok)
			}, 2*time.Minute, time.Second)

			for _, transport := range []string{"h1", "h2c", "h1tls", "h2tls", "grpc", "grpctls", "redis"} {
				for _, handoff := range []string{"await", "taskrun"} {
					for _, family := range []string{"root", "shared", "identical", "noheaders"} {
						if family == "noheaders" && (transport == "grpc" || transport == "grpctls") {
							continue
						}
						t.Run(transport+"/"+handoff+"/"+family, func(t *testing.T) {
							sharedTrace, sharedParent := createTraceID(), createParentID()
							for index := range 4 {
								t.Run(strconv.Itoa(index), func(t *testing.T) {
									t.Parallel()
									var incoming string
									switch family {
									case "shared":
										incoming = createTraceparent(sharedTrace, createParentID())
									case "identical":
										incoming = createTraceparent(sharedTrace, sharedParent)
									}
									id := family + "-" + createParentID()
									observation := callDotnetAsync(t, id, transport, handoff, incoming)
									if incoming != "" {
										require.Equal(t, sharedTrace, observation.Trace)
										require.Equal(t, strings.Split(incoming, "-")[2], observation.Parent)
									}
									require.Equal(t, observation.Trace, observation.OperationTrace)
									require.Equal(t, observation.Span, observation.OperationSpan)
									assertDotnetAsyncTrace(t, observation, transport, family)
								})
							}
						})
					}
				}
			}
			t.Run("logs", func(t *testing.T) { testDotnetLogContext(t, runtime.version) })
			for _, transport := range []string{"grpc", "grpctls"} {
				t.Run(transport+"/failed", func(t *testing.T) {
					observation := callDotnetAsync(t, "grpc-error-"+createParentID(), transport, "taskrun", "")
					require.Equal(t, "PermissionDenied", observation.Outgoing)
					require.EventuallyWithT(t, func(ct *assert.CollectT) {
						trace := fetchDotnetAsyncTrace(ct, observation.Trace)
						var count int
						for _, span := range trace.Spans {
							if span.OperationName != "probe.Echo/Call" {
								continue
							}
							status, ok := jaeger.FindIn(span.Tags, "rpc.response.status_code")
							require.True(ct, ok)
							require.Equal(ct, "PERMISSION_DENIED", status.Value)
							count++
						}
						require.Equal(ct, 2, count, "both gRPC client and server must report the failed call")
					}, time.Minute, time.Second)
				})
			}

			for _, handoff := range []string{"suppress", "channel"} {
				t.Run(handoff, func(t *testing.T) {
					observation := callDotnetAsync(t, "root-"+createParentID(), "h1", handoff, "")
					require.Empty(t, observation.OperationTrace)
					require.Empty(t, observation.OperationSpan)
					var downstream dotnetAsyncDownstream
					require.NoError(t, json.Unmarshal([]byte(observation.Outgoing), &downstream))
					require.NotEqual(t, observation.Trace, downstream.Trace)
				})
			}
		})
	}
}

func callDotnetAsync(t require.TestingT, id, transport, handoff, incoming string) dotnetAsyncObservation {
	query := url.Values{"case": {id}, "transport": {transport}, "handoff": {handoff}}
	req, err := http.NewRequest(http.MethodGet, "http://localhost:18381/work?"+query.Encode(), nil)
	require.NoError(t, err)
	if incoming != "" {
		req.Header.Set("traceparent", incoming)
	}
	response, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	require.NoError(t, err)
	defer response.Body.Close()
	require.Equal(t, http.StatusOK, response.StatusCode)
	var observation dotnetAsyncObservation
	require.NoError(t, json.NewDecoder(response.Body).Decode(&observation))
	return observation
}

func fetchDotnetAsyncTrace(t require.TestingT, id string) jaeger.Trace {
	response, err := jaeger.Get("http://localhost:18686/api/traces/" + id)
	require.NoError(t, err)
	defer response.Body.Close()
	var traces jaeger.TracesQuery
	require.NoError(t, json.NewDecoder(response.Body).Decode(&traces))
	require.NotEmpty(t, traces.Data)
	return traces.Data[0]
}

func assertDotnetAsyncTrace(t *testing.T, observation dotnetAsyncObservation, transport, family string) {
	t.Helper()
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		trace := fetchDotnetAsyncTrace(ct, observation.Trace)
		server, ok := dotnetSpanByID(trace, observation.Span)
		require.True(ct, ok, "runtime server span missing")
		require.Equal(ct, "dotnet-async-source", trace.Processes[server.ProcessID].ServiceName)
		if observation.Parent != "0000000000000000" {
			require.Len(ct, server.References, 1)
			require.Equal(ct, observation.Parent, server.References[0].SpanID)
		}
		var clients []jaeger.Span
		for _, span := range trace.Spans {
			kind, ok := jaeger.FindIn(span.Tags, "span.kind")
			if !ok || kind.Value != "client" || trace.Processes[span.ProcessID].ServiceName != "dotnet-async-source" {
				continue
			}
			if parent, ok := trace.ParentOf(&span); ok && parent.SpanID == server.SpanID {
				clients = append(clients, span)
			}
		}
		require.Len(ct, clients, 1, "exactly one direct client belongs to each request")
		if transport == "redis" {
			return
		}
		var downstream dotnetAsyncDownstream
		require.NoError(ct, json.Unmarshal([]byte(observation.Outgoing), &downstream))
		if strings.HasPrefix(transport, "h2") {
			require.Equal(ct, "HTTP/2", downstream.Protocol)
		}
		if family == "noheaders" {
			require.Empty(ct, downstream.Header)
			require.NotEqual(ct, observation.Trace, downstream.Trace)
			return
		}
		parts := strings.Split(downstream.Header, "-")
		require.Len(ct, parts, 4)
		require.Equal(ct, observation.Trace, parts[1])
		client, ok := dotnetSpanByID(trace, parts[2])
		require.True(ct, ok, "exported client must match transmitted traceparent")
		parent, ok := trace.ParentOf(&client)
		require.True(ct, ok)
		if transport == "grpc" || transport == "grpctls" {
			require.Equal(ct, clients[0].SpanID, parent.SpanID)
		} else {
			require.Equal(ct, server.SpanID, parent.SpanID)
		}
		downstreamSpan, ok := dotnetSpanByID(trace, downstream.Span)
		require.True(ct, ok, "downstream runtime span missing")
		if transport == "grpc" || transport == "grpctls" {
			for _, span := range []jaeger.Span{clients[0], downstreamSpan} {
				require.Equal(ct, "probe.Echo/Call", span.OperationName)
				status, ok := jaeger.FindIn(span.Tags, "rpc.response.status_code")
				require.True(ct, ok)
				require.Equal(ct, "OK", status.Value)
			}
		}
	}, time.Minute, time.Second)
}

func testDotnetLogContext(t *testing.T, version int) {
	cl, err := client.New(client.FromEnv)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, cl.Close()) })
	containerID := testContainerID(t, cl, fmt.Sprintf("hatest-dotnet-async-%d", version))
	require.NotEmpty(t, containerID)
	var mu sync.Mutex
	expected := map[string]dotnetAsyncObservation{}
	for _, handoff := range []string{"await", "taskrun", "suppress", "channel"} {
		t.Run(handoff, func(t *testing.T) {
			for _, transport := range []string{"h1", "redis"} {
				t.Run(transport, func(t *testing.T) {
					for index := range 4 {
						t.Run(strconv.Itoa(index), func(t *testing.T) {
							t.Parallel()
							id := "logs-" + createParentID()
							observation := callDotnetAsync(t, id, transport, handoff, "")
							mu.Lock()
							expected[id] = observation
							mu.Unlock()
						})
					}
				})
			}
		})
	}
	require.Len(t, expected, 32)
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		seen := map[string]map[string]bool{}
		for _, line := range containerLogs(ct, cl, containerID) {
			var entry struct {
				ID            string `json:"caseId"`
				Phase         string `json:"phase"`
				ExpectedTrace string `json:"expectedTrace"`
				ExpectedSpan  string `json:"expectedSpan"`
				Trace         string `json:"trace_id"`
				Span          string `json:"span_id"`
			}
			if json.Unmarshal([]byte(line), &entry) != nil {
				continue
			}
			observation, ok := expected[entry.ID]
			if !ok {
				continue
			}
			require.Equal(ct, observation.OperationTrace, entry.ExpectedTrace)
			require.Equal(ct, observation.OperationSpan, entry.ExpectedSpan)
			require.Equal(ct, entry.ExpectedTrace, entry.Trace, "%s/%s trace", entry.ID, entry.Phase)
			require.Equal(ct, entry.ExpectedSpan, entry.Span, "%s/%s span", entry.ID, entry.Phase)
			if seen[entry.ID] == nil {
				seen[entry.ID] = map[string]bool{}
			}
			seen[entry.ID][entry.Phase] = true
		}
		for id := range expected {
			require.True(ct, seen[id]["before"], "%s before log missing", id)
			require.True(ct, seen[id]["after"], "%s after log missing", id)
		}
	}, time.Minute, time.Second)
}
