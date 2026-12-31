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
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/internal/test/integration/components/docker"
	"go.opentelemetry.io/obi/internal/test/integration/components/jaeger"
	"go.opentelemetry.io/obi/internal/test/integration/components/promtest"
)

const inBandOperation = "in-band"

// inBandCall describes a client on one node calling a service on the other node.
type inBandCall struct {
	client, clientNamespace string
	server, serverNamespace string
	// clientURL reaches the client, which forwards /call/ requests to the server.
	clientURL string
}

func TestSuite_PeerMetadataInBand(t *testing.T) {
	require.NoError(t, os.MkdirAll(pathOutput, 0o755))
	compose, err := docker.ComposeSuite("docker-compose-peer-metadata-in-band.yml",
		path.Join(pathOutput, "test-suite-peer-metadata-in-band.log"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, compose.Close()) })
	require.NoError(t, compose.Up())

	for _, call := range []inBandCall{
		{
			client: "client-a", clientNamespace: "ns-a", server: "service-b", serverNamespace: "ns-b",
			clientURL: "http://localhost:18081",
		},
		{
			client: "client-b", clientNamespace: "ns-b", server: "service-a", serverNamespace: "ns-a",
			clientURL: "http://localhost:28081",
		},
	} {
		t.Run(call.client+" calls "+call.server, func(t *testing.T) {
			t.Run("server spans name the caller", func(t *testing.T) { testInBandServerSpans(t, call) })
			t.Run("service graph names the caller", func(t *testing.T) { testInBandServiceGraph(t, call) })
			t.Run("messages are not exported", func(t *testing.T) { testInBandMessagesNotExported(t, call) })
		})
	}
}

func testInBandServerSpans(t *testing.T, call inBandCall) {
	caller := call.client + "." + call.clientNamespace
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		inBandCallServer(ct, call)
		assert.Contains(ct, peerMetadataTracePeers(ct, call.server, inBandOperation, "server"), caller)
	}, testTimeout, time.Second)
}

func testInBandServiceGraph(t *testing.T, call inBandCall) {
	pq := promtest.Client{HostPort: prometheusHostPort}
	edge := fmt.Sprintf(`traces_service_graph_request_total{client=%q,client_service_namespace=%q,server=%q,server_service_namespace=%q}`,
		call.client, call.clientNamespace, call.server, call.serverNamespace)
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		inBandCallServer(ct, call)
		results, err := pq.Query(edge)
		require.NoError(ct, err)
		assert.NotEmpty(ct, results)
	}, testTimeout, time.Second)

	// Requests that arrived before the first message have no caller, so they are counted as incoming.
	callers := fmt.Sprintf(`traces_service_graph_request_total{server=%q,client!="incoming"}`, call.server)
	results, err := pq.Query(callers)
	require.NoError(t, err)
	for _, result := range results {
		assert.Equal(t, call.client, result.Metric["client"], "%v", result.Metric)
		assert.Equal(t, call.clientNamespace, result.Metric["client_service_namespace"], "%v", result.Metric)
	}
}

// testInBandMessagesNotExported runs after the caller was resolved, so the server has already received messages.
func testInBandMessagesNotExported(t *testing.T, call inBandCall) {
	pq := promtest.Client{HostPort: prometheusHostPort}
	results, err := pq.Query(`{__name__=~"http_.+|traces_service_graph_.+"}`)
	require.NoError(t, err)
	require.NotEmpty(t, results)
	for _, result := range results {
		for label, value := range result.Metric {
			assert.NotContains(t, value, "/obi-exchange/", "%s in %v", label, result.Metric)
		}
	}

	query := url.Values{"service": {call.server}, "limit": {"1000"}}
	resp, err := getJaeger(jaegerQueryURL + "?" + query.Encode())
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var traces jaeger.TracesQuery
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&traces))
	require.NotEmpty(t, traces.Data)
	for _, trace := range traces.Data {
		for _, span := range trace.Spans {
			assert.NotContains(t, span.OperationName, "/obi-exchange/")
		}
	}
}

func inBandCallServer(t require.TestingT, call inBandCall) {
	resp, err := peerMetadataHTTPClient.Get(call.clientURL + "/call/" + inBandOperation)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
}
