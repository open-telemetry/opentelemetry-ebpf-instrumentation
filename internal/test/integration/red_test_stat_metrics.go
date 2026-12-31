// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package integration // import "go.opentelemetry.io/obi/internal/test/integration"

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/internal/test/integration/components/promtest"
)

func testStatMetricsTCPRtt(t *testing.T, port string) {
	pq := promtest.Client{HostPort: prometheusHostPort}
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		countResults, err := pq.Query(`obi_stat_tcp_rtt_seconds_count{dst_port="` + port + `"}`)
		require.NoError(ct, err)
		enoughPromResults(ct, countResults)

		// pumba injects a 100ms delay on the testclient, so at least ONE
		// per-connection RTT (sum/count per series) should be >= 100ms.
		// Per-series division avoids dilution from other fast connections
		// (e.g. health checks) that share the same dst_port label. A non-empty
		// response means at least one connection was captured with RTT >= 100ms.
		// Threshold is 90ms rather than 100ms to absorb the +/- 1ms timestamp jitter.
		avgQuery := `(obi_stat_tcp_rtt_seconds_sum{dst_port="` + port + `"} /` +
			` obi_stat_tcp_rtt_seconds_count{dst_port="` + port + `"}) >= 0.09`
		avgResults, err := pq.Query(avgQuery)
		require.NoError(ct, err)
		enoughPromResults(ct, avgResults)
	}, testTimeout, 100*time.Millisecond)
}

func testStatMetricsTCPRttGo(t *testing.T) {
	for _, testCaseURL := range []string{
		"http://localhost:8381",
	} {
		t.Run(testCaseURL, func(t *testing.T) {
			waitForTestComponentsTCP(t, testCaseURL)
			testStatMetricsTCPRtt(t, "8080")
		})
	}
}

// Both sides shut the connection down before close(), so the sockets reach TCP_CLOSE
// while the application still holds them. RTT must still carry the handshake role.
func testStatMetricsTCPRttRoleAfterShutdownGo(t *testing.T) {
	pq := promtest.Client{HostPort: prometheusHostPort}
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		clientResults, err := pq.Query(`obi_stat_tcp_rtt_seconds_count{dst_port="8083",network_tcp_handshake_role="client"}`)
		require.NoError(ct, err)
		enoughPromResults(ct, clientResults)

		serverResults, err := pq.Query(`obi_stat_tcp_rtt_seconds_count{src_port="8083",network_tcp_handshake_role="server"}`)
		require.NoError(ct, err)
		enoughPromResults(ct, serverResults)
	}, testTimeout, 100*time.Millisecond)
}

func testStatMetricsTCPFailedConnectionsGo(t *testing.T) {
	pq := promtest.Client{HostPort: prometheusHostPort}
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		results, err := pq.Query(`obi_stat_tcp_failed_connections_total{dst_port="19999",network_tcp_handshake_role="client"}`)
		require.NoError(ct, err)
		enoughPromResults(ct, results)
		assert.Positive(ct, totalPromCount(ct, results))

		// The refused socket released its local port before the tracepoint fired,
		// so the probe must report the port the SYN was sent from instead.
		zeroPortResults, err := pq.Query(`obi_stat_tcp_failed_connections_total{dst_port="19999",network_tcp_handshake_role="client",src_port="0"}`)
		require.NoError(ct, err)
		assert.Empty(ct, zeroPortResults)
	}, testTimeout, 100*time.Millisecond)
}

func testStatMetricsTCPSuccessfulConnectionsGo(t *testing.T) {
	pq := promtest.Client{HostPort: prometheusHostPort}
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		clientResults, err := pq.Query(`obi_stat_tcp_successful_connections_total{dst_port="8080",network_tcp_handshake_role="client"}`)
		require.NoError(ct, err)
		enoughPromResults(ct, clientResults)
		assert.Positive(ct, totalPromCount(ct, clientResults))

		serverResults, err := pq.Query(`obi_stat_tcp_successful_connections_total{src_port="8080",network_tcp_handshake_role="server"}`)
		require.NoError(ct, err)
		enoughPromResults(ct, serverResults)
		assert.Positive(ct, totalPromCount(ct, serverResults))
	}, testTimeout, 100*time.Millisecond)
}

func testStatMetricsTCPResetsGo(t *testing.T) {
	pq := promtest.Client{HostPort: prometheusHostPort}
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		// the server aborts every connection on 8082 with SO_LINGER{0}
		sentResults, err := pq.Query(`obi_stat_tcp_resets_total{src_port="8082",network_io_direction="transmit",network_tcp_reset_cause="application",network_tcp_handshake_role="server"}`)
		require.NoError(ct, err)
		enoughPromResults(ct, sentResults)
		assert.Positive(ct, totalPromCount(ct, sentResults))

		receivedResults, err := pq.Query(`obi_stat_tcp_resets_total{dst_port="8082",network_io_direction="receive",network_tcp_reset_cause="",network_tcp_handshake_role="client"}`)
		require.NoError(ct, err)
		enoughPromResults(ct, receivedResults)
		assert.Positive(ct, totalPromCount(ct, receivedResults))

		// connections to 19999 are refused during the handshake: they must be
		// counted as failed connections and never as resets
		refusedResults, err := pq.Query(`obi_stat_tcp_failed_connections_total{dst_port="19999",reason="refused"}`)
		require.NoError(ct, err)
		enoughPromResults(ct, refusedResults)
	}, testTimeout, 100*time.Millisecond)

	for _, query := range []string{
		`obi_stat_tcp_resets_total{dst_port="19999"}`,
		`obi_stat_tcp_resets_total{src_port="19999"}`,
	} {
		results, err := pq.Query(query)
		require.NoError(t, err)
		assert.Empty(t, results, query)
	}
}

func testStatMetricsTCPResetsAfterShutdownGo(t *testing.T) {
	pq := promtest.Client{HostPort: prometheusHostPort}
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		// the server on 8084 shut down reading, so the client's data makes its kernel send a reset
		sentResults, err := pq.Query(`obi_stat_tcp_resets_total{src_port="8084",network_io_direction="transmit",network_tcp_handshake_role="server"}`)
		require.NoError(ct, err)
		enoughPromResults(ct, sentResults)
		assert.Positive(ct, totalPromCount(ct, sentResults))

		receivedResults, err := pq.Query(`obi_stat_tcp_resets_total{dst_port="8084",network_io_direction="receive",network_tcp_handshake_role="client"}`)
		require.NoError(ct, err)
		enoughPromResults(ct, receivedResults)
		assert.Positive(ct, totalPromCount(ct, receivedResults))
	}, testTimeout, 100*time.Millisecond)

	// the server's kernel aborts the connection itself: no reset arrived on the server side
	results, err := pq.Query(`obi_stat_tcp_resets_total{src_port="8084",network_io_direction="receive"}`)
	require.NoError(t, err)
	assert.Empty(t, results)
}

func testStatMetricsCIDRGo(t *testing.T) {
	pq := promtest.Client{HostPort: prometheusHostPort}
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		// client and server share the compose network, a private range
		results, err := pq.Query(`obi_stat_tcp_failed_connections_total{dst_port="19999",src_cidr="private",dst_cidr="private"}`)
		require.NoError(ct, err)
		enoughPromResults(ct, results)
	}, testTimeout, 100*time.Millisecond)
}

func testStatMetricsTCPRetransmitsGo(t *testing.T) {
	pq := promtest.Client{HostPort: prometheusHostPort}
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		clientResults, err := pq.Query(`obi_stat_tcp_retransmits_total{dst_port="8081",network_tcp_handshake_role="client"}`)
		require.NoError(ct, err)
		enoughPromResults(ct, clientResults)
		assert.Positive(ct, totalPromCount(ct, clientResults))

		// the server resends its reply or FIN when the lossy client's ACK is dropped
		serverResults, err := pq.Query(`obi_stat_tcp_retransmits_total{src_port="8081",network_tcp_handshake_role="server"}`)
		require.NoError(ct, err)
		enoughPromResults(ct, serverResults)
		assert.Positive(ct, totalPromCount(ct, serverResults))
	}, testTimeout, 100*time.Millisecond)
}

func testStatMetricsTCPIoGo(t *testing.T) {
	pq := promtest.Client{HostPort: prometheusHostPort}
	for _, direction := range []string{"transmit", "receive"} {
		t.Run(direction, func(t *testing.T) {
			require.EventuallyWithT(t, func(ct *assert.CollectT) {
				results, err := pq.Query(`obi_stat_tcp_io_bytes_total{dst_port="8080",network_io_direction="` + direction + `"}`)
				require.NoError(ct, err)
				enoughPromResults(ct, results)
				assert.Positive(ct, totalPromCount(ct, results))
			}, testTimeout, 100*time.Millisecond)
		})
	}
}

// The client's hold connection sends "hold probe\n" (11 bytes) once and never closes, so only a
// sweep of tcp_io_accum exports it. Every other connection to 8080 sends "Hello World N\n" and closes.
func testStatMetricsTCPIoIdleGo(t *testing.T) {
	pq := promtest.Client{HostPort: prometheusHostPort}
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		results, err := pq.Query(`obi_stat_tcp_io_bytes_total{dst_port="8080",network_io_direction="transmit"} == 11`)
		require.NoError(ct, err)
		enoughPromResults(ct, results)
	}, testTimeout, 100*time.Millisecond)
}

// The client's reuse socket sends 211 bytes to 8080, disconnects with connect(AF_UNSPEC), then
// connects to 8081 and sends 223 bytes without closing. Each connection must report its own bytes
// under its own destination port.
func testStatMetricsTCPIoSocketReuseGo(t *testing.T) {
	pq := promtest.Client{HostPort: prometheusHostPort}
	for dstPort, sent := range map[string]string{"8080": "211", "8081": "223"} {
		t.Run("dst_port="+dstPort, func(t *testing.T) {
			require.EventuallyWithT(t, func(ct *assert.CollectT) {
				results, err := pq.Query(`obi_stat_tcp_io_bytes_total{dst_port="` + dstPort + `",network_io_direction="transmit"} == ` + sent)
				require.NoError(ct, err)
				enoughPromResults(ct, results)
			}, testTimeout, 100*time.Millisecond)
		})
	}
}

func testStatMetricsTCPIoRoleGo(t *testing.T) {
	pq := promtest.Client{HostPort: prometheusHostPort}
	for _, direction := range []string{"transmit", "receive"} {
		t.Run(direction, func(t *testing.T) {
			require.EventuallyWithT(t, func(ct *assert.CollectT) {
				clientResults, err := pq.Query(`obi_stat_tcp_io_bytes_total{dst_port="8080",network_io_direction="` + direction + `",network_tcp_handshake_role="client"}`)
				require.NoError(ct, err)
				enoughPromResults(ct, clientResults)
				assert.Positive(ct, totalPromCount(ct, clientResults))

				serverResults, err := pq.Query(`obi_stat_tcp_io_bytes_total{src_port="8080",network_io_direction="` + direction + `",network_tcp_handshake_role="server"}`)
				require.NoError(ct, err)
				enoughPromResults(ct, serverResults)
				assert.Positive(ct, totalPromCount(ct, serverResults))
			}, testTimeout, 100*time.Millisecond)
		})
	}
}

// The filter drops role "unknown", so these series exist only when the probes read the role.
func testStatMetricsRoleFilterGo(t *testing.T) {
	pq := promtest.Client{HostPort: prometheusHostPort}
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		for _, query := range []string{
			// the 8083 client connects after OBI attached, so both sides have a stored role
			`obi_stat_tcp_rtt_seconds_count{dst_port="8083"}`,
			`obi_stat_tcp_rtt_seconds_count{src_port="8083"}`,
			`obi_stat_tcp_failed_connections_total{dst_port="19999"}`,
			// the 8082 client dials a new connection every second, so most have a stored role
			`obi_stat_tcp_resets_total{src_port="8082",network_io_direction="transmit"}`,
			`obi_stat_tcp_resets_total{dst_port="8082",network_io_direction="receive"}`,
		} {
			results, err := pq.Query(query)
			require.NoError(ct, err)
			enoughPromResults(ct, results)
		}
	}, testTimeout, 100*time.Millisecond)

	// the role is filtered on but not selected
	for _, query := range []string{
		`obi_stat_tcp_rtt_seconds_count{network_tcp_handshake_role!=""}`,
		`obi_stat_tcp_failed_connections_total{network_tcp_handshake_role!=""}`,
		`obi_stat_tcp_resets_total{network_tcp_handshake_role!=""}`,
	} {
		results, err := pq.Query(query)
		require.NoError(t, err)
		assert.Empty(t, results, query)
	}
}
