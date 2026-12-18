// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"path"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"

	"go.opentelemetry.io/obi/internal/test/integration/components/docker"
)

type hyperInventory struct {
	Traceparent string `json:"traceparent"`
	Connection  string `json:"connection"`
}

func TestRustHyperPooledHandoff(t *testing.T) {
	skipWithoutHeaderScan(t)
	compose, err := docker.ComposeSuite("docker-compose-rust-hyper-handoff.yml", path.Join(pathOutput, "test-suite-rust-hyper-handoff.log"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, compose.Close()) })
	require.NoError(t, compose.Up())

	// Do not warm up the pool: A must create the first inventory connection.
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		logs, err := compose.LogsTail(tokioStartupLogLines, "obi")
		require.NoError(ct, err)
		assert.Contains(ct, logs, "Enabled Hyper HTTP handoff")
		assert.Contains(ct, logs, tokioTrackingEnabled)
		assert.Contains(ct, logs, "Launching p.Tracer")
	}, testTimeout, time.Second)

	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	defer client.CloseIdleConnections()
	const (
		traceA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		traceB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
		traceC = "cccccccccccccccccccccccccccccccc"
	)
	type checkoutResult struct {
		inventory hyperInventory
		err       error
	}
	first := make(chan checkoutResult, 1)
	go func() {
		response, err := hyperCheckout(ctx, client, "A", traceA)
		first <- checkoutResult{inventory: response, err: err}
	}()

	// A has consumed inventory's full response and returned its connection to the
	// pool before it calls payment. Payment A waits until B reaches payment too.
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://localhost:8094/pending", nil)
		require.NoError(ct, err)
		response, err := client.Do(req)
		require.NoError(ct, err)
		defer response.Body.Close()
		require.Equal(ct, http.StatusOK, response.StatusCode)
		var pending bool
		require.NoError(ct, json.NewDecoder(response.Body).Decode(&pending))
		assert.True(ct, pending, "A has not reached payment")
	}, 10*time.Second, 50*time.Millisecond)
	select {
	case result := <-first:
		t.Fatalf("A completed before B could reuse its connection: %+v", result)
	default:
	}

	b, err := hyperCheckout(ctx, client, "B", traceB)
	require.NoError(t, err)
	var a checkoutResult
	select {
	case a = <-first:
	case <-ctx.Done():
		t.Fatal("A did not complete after B released payment:", ctx.Err())
	}
	require.NoError(t, a.err)
	// Reuse again after A ends, to catch a connection retaining either parent.
	c, err := hyperCheckout(ctx, client, "C", traceC)
	require.NoError(t, err)
	require.NotEmpty(t, a.inventory.Connection)
	require.Equal(t, a.inventory.Connection, b.Connection, "A and B must reuse the inventory connection")
	require.Equal(t, b.Connection, c.Connection, "C must keep using the pooled connection")
	for _, checkout := range []struct {
		order, expected string
		observed        hyperInventory
	}{{"A", traceA, a.inventory}, {"B", traceB, b}, {"C", traceC, c}} {
		parentCtx := propagation.TraceContext{}.Extract(ctx, propagation.MapCarrier{"traceparent": checkout.observed.Traceparent})
		parent := trace.SpanContextFromContext(parentCtx)
		require.True(t, parent.IsValid(), "checkout %s: inventory received invalid traceparent %q", checkout.order, checkout.observed.Traceparent)
		assert.Equal(t, checkout.expected, parent.TraceID().String(), "checkout %s inherited another request's context", checkout.order)
	}

	const traceD = "dddddddddddddddddddddddddddddddd"
	blocking, err := hyperRequest(ctx, client, "/checkout-blocking", traceD)
	require.NoError(t, err)
	parent := trace.SpanContextFromContext(propagation.TraceContext{}.Extract(ctx, propagation.MapCarrier{"traceparent": blocking.Traceparent}))
	require.True(t, parent.IsValid(), "blocking checkout: inventory received invalid traceparent %q", blocking.Traceparent)
	assert.Equal(t, traceD, parent.TraceID().String(), "blocking checkout lost its request's context")

	runWeaverValidation(t)
}

func hyperCheckout(ctx context.Context, client *http.Client, order, traceID string) (hyperInventory, error) {
	return hyperRequest(ctx, client, "/checkout/"+order, traceID)
}

func hyperRequest(ctx context.Context, client *http.Client, route, traceID string) (hyperInventory, error) {
	var inventory hyperInventory
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://localhost:8092"+route, nil)
	if err != nil {
		return inventory, err
	}
	req.Header.Set("traceparent", "00-"+traceID+"-1111111111111111-01")
	response, err := client.Do(req)
	if err != nil {
		return inventory, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return inventory, fmt.Errorf("%s: %s", route, response.Status)
	}
	err = json.NewDecoder(response.Body).Decode(&inventory)
	return inventory, err
}
