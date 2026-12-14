// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/internal/test/integration/components/docker"
)

const (
	tokioServerURL     = "http://localhost:8092"
	tokioSyncServerURL = "http://localhost:8095" // the axum server's std-thread listener

	// Cargo profiles of the fixture
	tokioRelease = "release"
	tokioDebug   = "debug"

	// the server and one backend per port
	tokioProcesses = 3
	// the OBI log lines read while waiting for the processes above; OBI logs a few
	// thousand lines before the first request
	tokioStartupLogLines = 50_000
	tokioTrackingEnabled = "Enabled Tokio task tracking"
	// logged for a build whose compiler OBI has no offsets for
	tokioGenericFallback = "Using generic instrumentation for Rust process"
	// logged at debug level when the attach fails for any other reason
	tokioTrackingUnavailable = "Rust context propagation unavailable"

	tokioWarmUpPerSide    = 2
	tokioBurstPerSide     = 150
	tokioBurstConcurrency = 20
	tokioRequestTimeout   = 30 * time.Second

	// Calls with the right parent required per side for a shape OBI correlates. A local
	// run reaches all of them. The tenth below is room for a loaded CI runner, where a
	// call may lose its parent. A wrong parent has no such room.
	tokioMinRight = (tokioWarmUpPerSide + tokioBurstPerSide) * 9 / 10

	// what the shapes with wrong parents wait for
	tokioThreadBirth = "a thread inherits the request of the task that starts it"
	tokioLocalSpawn  = "release builds get a probe on spawn_local"
	tokioHandOff     = "the caller's request reaches a pooled connection task"

	// what the backend answers, followed by the traceparent it received
	tokioEchoMarker = "pong traceparent="
	// wrong-parent calls printed per case
	tokioLoggedCalls = 5
)

// tokioABCase is one request shape with an A and a B endpoint. Each request makes one
// backend call, and the backend answers with the traceparent it received.
type tokioABCase struct {
	name             string
	serverA, serverB string
	serverURL        string // tokioServerURL when empty

	// correlated marks a shape Tokio task tracking covers, which must reach
	// tokioMinRight on both sides. The other shapes may leave a call in a trace no
	// request sent, but never in the trace of another request.
	correlated bool

	// knownWrongParents names the fix a shape that gets wrong parents today waits for.
	// Its counts are logged and its gates skipped.
	knownWrongParents string

	// sequential sends the burst one request at a time. Requests that do not overlap
	// cannot hit the limits of a connection opened while another request runs, so the
	// shape is gated without them.
	sequential bool

	// releaseOnly limits knownWrongParents to the release build, which inlines the Tokio
	// function OBI needs for the shape. The debug build is gated.
	releaseOnly bool
}

func (c tokioABCase) skipsGates(profile string) bool {
	if c.knownWrongParents == "" {
		return false
	}

	return !c.releaseOnly || profile == tokioRelease
}

var tokioMultiThreadCases = []tokioABCase{
	// Gated in release only as long as the compiler keeps the task allocation of the
	// fixture's closure out of line: OBI has no other probe on the creation of a
	// blocking task. If an update of the fixture inlines it, the case needs the
	// release-only skip of spawn_local.
	{name: "spawn_blocking", serverA: "/blocking-a", serverB: "/blocking-b", correlated: true},
	{name: "thread_spawn", serverA: "/thread-a", serverB: "/thread-b", knownWrongParents: tokioThreadBirth},
	{name: "pool_born_in_request", serverA: "/pool-a", serverB: "/pool-b", knownWrongParents: tokioThreadBirth},
	{name: "direct_egress", serverA: "/ws-direct-a", serverB: "/ws-direct-b", correlated: true},
	{name: "async_spawn", serverA: "/ws-spawn-a", serverB: "/ws-spawn-b", correlated: true},
	{name: "channel_handoff", serverA: "/ws-chan-a", serverB: "/ws-chan-b"},
	{name: "pooled_reuse", serverA: "/ws-pool-a", serverB: "/ws-pool-b", sequential: true},
	{name: "pooled_reuse_overlap", serverA: "/ws-pool-a", serverB: "/ws-pool-b", knownWrongParents: tokioHandOff},
	{
		name:      "sync_threads",
		serverURL: tokioSyncServerURL,
		serverA:   "/sync-a", serverB: "/sync-b",
		correlated: true,
	},
}

var tokioCurrentThreadCases = []tokioABCase{
	{name: "direct", serverA: "/direct-a", serverB: "/direct-b", correlated: true},
	{name: "spawn", serverA: "/spawn-a", serverB: "/spawn-b", correlated: true},
	{
		name:    "spawn_local",
		serverA: "/local-a", serverB: "/local-b",
		correlated:        true,
		knownWrongParents: tokioLocalSpawn, releaseOnly: true,
	},
	{
		name:    "nested",
		serverA: "/nested-a", serverB: "/nested-b",
		correlated:        true,
		knownWrongParents: tokioLocalSpawn, releaseOnly: true,
	},
	{name: "pooled_reuse", serverA: "/pool-a", serverB: "/pool-b", sequential: true},
	{name: "pooled_reuse_overlap", serverA: "/pool-a", serverB: "/pool-b", knownWrongParents: tokioHandOff},
}

// TestRustTokioMultiThread counts wrong parents on axum's multi-thread, work-stealing
// runtime. A worker runs unrelated requests in turn, so only concurrent load shows them.
func TestRustTokioMultiThread(t *testing.T) {
	skipWithoutHeaderScan(t)
	runTokioABSuite(t, "axum", tokioRelease, tokioMultiThreadCases)
}

// The debug build keeps every Tokio function OBI attaches to out of line, while
// release inlines some of them.
func TestRustTokioMultiThreadDebug(t *testing.T) {
	skipWithoutHeaderScan(t)
	runTokioABSuite(t, "axum", tokioDebug, tokioMultiThreadCases)
}

// axum::serve reads up to 24 bytes of a connection first, to detect the HTTP version,
// and OBI finds a traceparent inside a later read only with its bpf_loop header scan.
// Without it no call of a request that axum reads carries the trace of its request.
func skipWithoutHeaderScan(t *testing.T) {
	t.Helper()

	if !kernelAtLeast(t, 5, 17) {
		t.Skip("the axum server needs the bpf_loop header scan, 5.17+")
	}
}

// TestRustTokioCurrentThread drives actix-web: one current-thread runtime per worker.
func TestRustTokioCurrentThread(t *testing.T) {
	runTokioABSuite(t, "actix", tokioRelease, tokioCurrentThreadCases)
}

func TestRustTokioCurrentThreadDebug(t *testing.T) {
	runTokioABSuite(t, "actix", tokioDebug, tokioCurrentThreadCases)
}

func runTokioABSuite(t *testing.T, server, profile string, cases []tokioABCase) {
	logFile := fmt.Sprintf("test-suite-rust-tokio-%s-%s.log", server, profile)
	compose, err := docker.ComposeSuite("docker-compose-rust-tokio.yml", path.Join(pathOutput, logFile))
	require.NoError(t, err)
	compose.Env = append(compose.Env, "RUST_TOKIO_SERVER="+server, "RUST_TOKIO_PROFILE="+profile)
	require.NoError(t, compose.Up())
	t.Cleanup(func() {
		require.NoError(t, compose.Close())
	})

	// Every count below is about Tokio task tracking, so no request is sent before OBI
	// has enabled it.
	var obiLogs string
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		var err error
		obiLogs, err = compose.LogsTail(tokioStartupLogLines, "obi")
		require.NoError(ct, err)
		if strings.Contains(obiLogs, tokioGenericFallback) {
			return
		}
		require.GreaterOrEqual(ct, strings.Count(obiLogs, tokioTrackingEnabled), tokioProcesses,
			tokioLogLine(obiLogs, tokioTrackingUnavailable))
	}, testTimeout, time.Second)
	require.Empty(t, tokioLogLine(obiLogs, tokioGenericFallback), "OBI does not track tasks in this build")

	driver := tokioDriver{
		profile: profile,
		// Every request opens its own connection, so the server reads each one in a
		// new connection task.
		client: &http.Client{
			Timeout:   tokioRequestTimeout,
			Transport: &http.Transport{DisableKeepAlives: true},
		},
		owners: map[string]string{},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			driver.testAB(t, c)
		})
	}

	runWeaverValidation(t)
}

func tokioLogLine(logs, text string) string {
	for line := range strings.Lines(logs) {
		if strings.Contains(line, text) {
			return line
		}
	}
	return ""
}

type tokioDriver struct {
	profile string
	client  *http.Client
	// trace ID the driver sent → endpoint of that request, for every case so far
	owners map[string]string
}

// tokioCall is the backend call of one request.
type tokioCall struct {
	endpoint string
	// the trace ID the driver sent with the request
	traceID string
	// the traceparent the backend received with the call
	echoed string
}

type tokioVerdict string

const (
	// the call carries the trace of its own request
	tokioRight tokioVerdict = "right"
	// the call carries the trace of another request
	tokioWrong tokioVerdict = "wrong"
	// the call carries a trace ID no request sent
	tokioOrphan tokioVerdict = "orphan"
	// no traceparent reached the backend
	tokioBare tokioVerdict = "bare"
)

func (d *tokioDriver) testAB(t *testing.T, c tokioABCase) {
	serverURL := cmp.Or(c.serverURL, tokioServerURL)

	// A shape that keeps a thread pool, a worker task or a pooled connection creates it
	// here, so the burst runs after the request that created it has ended.
	calls, err := d.drive(serverURL, c, tokioWarmUpPerSide, 1)
	require.NoError(t, err)
	concurrency := tokioBurstConcurrency
	if c.sequential {
		concurrency = 1
	}
	burst, err := d.drive(serverURL, c, tokioBurstPerSide, concurrency)
	require.NoError(t, err)
	calls = append(calls, burst...)

	for _, call := range calls {
		d.owners[call.traceID] = call.endpoint
	}

	counts := map[string]map[tokioVerdict]int{c.serverA: {}, c.serverB: {}}
	wrong := 0
	for _, call := range calls {
		verdict := d.verdict(call)
		counts[call.endpoint][verdict]++
		if verdict != tokioWrong {
			continue
		}
		if wrong++; wrong <= tokioLoggedCalls {
			t.Logf("%s sent trace %s, its call carried %s: the trace of %s",
				call.endpoint, call.traceID, call.echoed, d.owners[tokioTraceID(call.echoed)])
		}
	}
	for _, endpoint := range []string{c.serverA, c.serverB} {
		t.Logf("%s: right=%d wrong=%d orphan=%d bare=%d", endpoint, counts[endpoint][tokioRight],
			counts[endpoint][tokioWrong], counts[endpoint][tokioOrphan], counts[endpoint][tokioBare])
	}

	if c.skipsGates(d.profile) {
		t.Skipf("wrong parents are not gated until %s", c.knownWrongParents)
	}

	assert.Zero(t, wrong, "calls carry the trace of another request")
	if c.correlated {
		assert.GreaterOrEqualf(t, counts[c.serverA][tokioRight], tokioMinRight, "%s is not correlated", c.serverA)
		assert.GreaterOrEqualf(t, counts[c.serverB][tokioRight], tokioMinRight, "%s is not correlated", c.serverB)
	}
}

func (d *tokioDriver) verdict(call tokioCall) tokioVerdict {
	traceID := tokioTraceID(call.echoed)
	_, sent := d.owners[traceID]

	switch {
	case traceID == "":
		return tokioBare
	case traceID == call.traceID:
		return tokioRight
	case sent:
		return tokioWrong
	default:
		return tokioOrphan
	}
}

// tokioTraceID returns the trace ID of a traceparent, or "" when it is not one.
func tokioTraceID(traceparent string) string {
	fields := strings.Split(traceparent, "-")
	if len(fields) != 4 {
		return ""
	}
	return fields[1]
}

// drive sends perSide requests to each endpoint of c, alternating the sides, and
// returns the backend call of each.
func (d *tokioDriver) drive(serverURL string, c tokioABCase, perSide, concurrency int) ([]tokioCall, error) {
	var wg sync.WaitGroup
	var mu sync.Mutex
	var calls []tokioCall
	var errs []error

	inFlight := make(chan struct{}, concurrency)
	for range perSide {
		for _, endpoint := range []string{c.serverA, c.serverB} {
			inFlight <- struct{}{}
			wg.Go(func() {
				defer func() { <-inFlight }()
				call, err := d.request(serverURL, endpoint)

				mu.Lock()
				defer mu.Unlock()
				if err != nil {
					errs = append(errs, err)
					return
				}
				calls = append(calls, call)
			})
		}
	}
	wg.Wait()
	return calls, errors.Join(errs...)
}

// request sends one request with its own trace ID. A request the application could
// not answer with its backend call is an error: it would count as a call without a
// parent.
func (d *tokioDriver) request(serverURL, endpoint string) (tokioCall, error) {
	call := tokioCall{endpoint: endpoint, traceID: createTraceID()}

	req, err := http.NewRequest(http.MethodGet, serverURL+endpoint, nil)
	if err != nil {
		return call, err
	}
	req.Header.Set("Traceparent", createTraceparent(call.traceID, createParentID()))

	resp, err := d.client.Do(req)
	if err != nil {
		return call, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return call, err
	}

	_, echoed, found := strings.Cut(string(body), tokioEchoMarker)
	if resp.StatusCode != http.StatusOK || !found {
		return call, fmt.Errorf("%s answered %d: %s", endpoint, resp.StatusCode, body)
	}
	call.echoed = strings.TrimSpace(echoed)
	return call, nil
}
