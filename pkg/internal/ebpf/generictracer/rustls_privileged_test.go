// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && privileged_tests

package generictracer

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/otel/trace"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/config"
	ebpftracer "go.opentelemetry.io/obi/pkg/ebpf"
	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
	"go.opentelemetry.io/obi/pkg/internal/ebpf/tpinjector"
	"go.opentelemetry.io/obi/pkg/obi"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
)

func TestRustlsPlaintextCapture(t *testing.T) {
	binary := os.Getenv("OBI_RUSTLS_TEST_BINARY")
	if binary == "" {
		t.Skip("build components/rustls and set OBI_RUSTLS_TEST_BINARY")
	}
	require.NoError(t, rlimit.RemoveMemlock())
	for _, runtime := range []string{"multi_thread", "current_thread"} {
		for _, protocol := range []string{"http1", "http2"} {
			t.Run(runtime+"/"+protocol, func(t *testing.T) {
				testRustlsPlaintext(t, binary, runtime == "current_thread", protocol == "http2", false, false, false)
			})
		}
	}
	t.Run("connection_churn", func(t *testing.T) {
		testRustlsPlaintext(t, binary, true, false, false, false, true)
	})
	t.Run("reader_consume", func(t *testing.T) {
		testRustlsPlaintext(t, binary, true, false, false, true, false)
	})
	t.Run("fallback_send", func(t *testing.T) {
		testRustlsPlaintext(t, binary, true, false, true, false, false)
	})
}

type rustlsFallbackTracer struct{ *Tracer }

func (t *rustlsFallbackTracer) KProbes() map[string]ebpfcommon.ProbeDesc {
	probes := t.Tracer.KProbes()
	delete(probes, "tcp_sendmsg")
	probe := probes["tcp_rate_check_app_limited"]
	probe.Required = true
	probes["tcp_rate_check_app_limited"] = probe
	return probes
}

func testRustlsPlaintext(t *testing.T, binary string, currentThread, h2, fallbackSend, readerConsume, churn bool) {
	var received sync.Map
	var peerPorts sync.Map
	var connections atomic.Int32
	cert := rustTestCertificate(t)
	downstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received.Store(r.URL.Path, r.Header.Values("traceparent"))
		if (r.ProtoMajor == 2) != h2 {
			t.Errorf("unexpected downstream protocol: %s", r.Proto)
		}
		_, _ = io.WriteString(w, "ok")
	}))
	downstream.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	downstream.EnableHTTP2 = h2
	downstream.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	downstream.StartTLS()
	t.Cleanup(downstream.Close)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, binary, downstream.URL)
	cmd.Env = os.Environ()
	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	require.NoError(t, err)
	for name, data := range map[string][]byte{"CERT": cert.Certificate[0], "CA": cert.Certificate[1], "KEY": key} {
		path := filepath.Join(t.TempDir(), name+".der")
		require.NoError(t, os.WriteFile(path, data, 0o600))
		cmd.Env = append(cmd.Env, "OBI_RUST_"+name+"="+path)
	}
	if churn {
		cmd.Env = append(cmd.Env, "OBI_RUST_KEY_UPDATE=1")
	}
	if currentThread {
		cmd.Env = append(cmd.Env, "OBI_RUST_CURRENT_THREAD=1")
	}
	if h2 {
		cmd.Env = append(cmd.Env, "OBI_RUST_H2=1")
	}
	stdout, err := cmd.StdoutPipe()
	require.NoError(t, err)
	cmd.Stderr = os.Stderr
	require.NoError(t, cmd.Start())
	t.Cleanup(func() { cancel(); _ = cmd.Wait() })
	output := bufio.NewScanner(stdout)
	require.True(t, output.Scan())
	address, ok := strings.CutPrefix(output.Text(), "READY ")
	require.True(t, ok)
	listener, err := net.ResolveTCPAddr("tcp", address)
	require.NoError(t, err)
	const ephemeralPortMin = 32768 // EPHEMERAL_PORT_MIN in bpf/common/protocol_defs.h.
	require.Less(t, listener.Port, ephemeralPortMin, "ephemeral listener ports can collide in the generic trace map")

	cfg := obi.DefaultConfig
	cfg.Rust.Enabled = true
	cfg.EBPF.BPFFSPath = privateBPFFSPath(t, cfg.EBPF.BPFFSPath)
	cfg.EBPF.TrackRequestHeaders = true
	cfg.EBPF.ContextPropagation = config.ContextPropagationHeaders
	cfg.EBPF.BatchTimeout = 10 * time.Millisecond
	pids := ebpfcommon.NewPIDsFilter(&cfg.Discovery, slog.Default(), rustTestReporter{})
	tracer := New(pids, &cfg, rustTestReporter{})
	programs := []ebpftracer.Tracer{tracer, tpinjector.New(&cfg, pids)}
	if fallbackSend {
		programs[0] = &rustlsFallbackTracer{Tracer: tracer}
	}
	process := ebpftracer.NewProcessTracer(ebpftracer.Generic, programs, &cfg, rustTestReporter{})
	eventContext := ebpfcommon.NewEBPFEventContext()
	eventContext.CommonPIDsFilter = pids
	pid := app.PID(cmd.Process.Pid)
	fi := rustProcessFileInfo(t, pid)
	if readerConsume {
		executable, err := fi.OpenExecutable()
		require.NoError(t, err)
		analysis := analyzeRustExecutable(tracer.rustRuntime.executables, executable)
		require.NoError(t, executable.Close())
		require.NoError(t, analysis.err)
		if len(analysis.probes.addresses[rustlsReaderConsume]) == 0 {
			t.Skip("fixture has no retained Reader::consume")
		}
		require.NotEmpty(t, analysis.probes.addresses[rustlsChunk])
		// Reproduce release builds that inline all other plaintext read hooks.
		analysis.probes.addresses[rustlsConsume] = nil
		analysis.probes.addresses[rustlsRead] = nil
		analysis.probes.addresses[rustlsReaderRead] = nil
	}
	require.NoError(t, process.Init(eventContext, &cfg))
	process.AllowPID(pid, fi.Ns(), fi)
	var tlsConfig BpfRustlsConfigT
	require.NoError(t, tracer.bpfObjects.RustlsConfigs.Lookup(uint32(pid), &tlsConfig))
	require.EqualValues(t, 1, tlsConfig.Enabled)
	if fallbackSend {
		// Handshake writes must establish the binding even without deframer support.
		tlsConfig.TlsExternalDeframer = 0
		require.NoError(t, tracer.bpfObjects.RustlsConfigs.Put(uint32(pid), tlsConfig))
	}
	executable, err := fi.OpenExecutable()
	require.NoError(t, err)
	defer executable.Close()
	require.NoError(t, process.NewExecutableFile(executable, &ebpftracer.Instrumentable{Type: svc.InstrumentableRust, FileInfo: fi}))
	spans := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(100))
	events := spans.Subscribe(msg.SubscriberName("rustls-test"))
	runCtx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); process.Run(runCtx, eventContext, spans) }()
	t.Cleanup(func() {
		stop()
		select {
		case <-done:
		case <-time.After(15 * time.Second):
			t.Error("Rustls tracer did not stop")
		}
	})

	roots := x509.NewCertPool()
	ca, err := x509.ParseCertificate(cert.Certificate[1])
	require.NoError(t, err)
	roots.AddCert(ca)
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots}, ForceAttemptHTTP2: h2,
	}}
	defer client.CloseIdleConnections()
	parent := func(i int) string { return fmt.Sprintf("00-%032x-0000000000000001-01", i+1) }
	send := func(i int) error {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("https://%s/request/%d", address, i), nil)
		if err != nil {
			return err
		}
		if churn {
			req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
				GotConn: func(info httptrace.GotConnInfo) {
					peerPorts.Store(i, info.Conn.LocalAddr().(*net.TCPAddr).Port)
				},
			}))
		}
		req.Header.Set("traceparent", parent(i))
		if i%2 != 0 {
			req.Header.Set("x-application-traceparent", parent(i))
		}
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK || (resp.ProtoMajor == 2) != h2 {
			return fmt.Errorf("unexpected Rust response: %s %s", resp.Proto, resp.Status)
		}
		_, err = io.Copy(io.Discard, resp.Body)
		return err
	}
	requests := 6
	if churn {
		requests = 32
		seen := map[uint64]bool{}
		reused := 0
		for i := range requests {
			require.NoError(t, send(i))
			var keys []BpfRustTaskKeyT
			// The server reads the client's reply to its KeyUpdate after the response and
			// rebinds its decrypter, possibly during the scan. A scan whose current key is
			// deleted restarts from the first key, so rescan until two distinct keys remain.
			require.EventuallyWithT(t, func(c *assert.CollectT) {
				keys = nil
				bound := map[uint64]bool{}
				var key BpfRustTaskKeyT
				var binding BpfSslPidConnectionInfoT
				entries := tracer.bpfObjects.RustlsConnections.Iterate()
				for entries.Next(&key, &binding) {
					if key.Pid == uint32(pid) && binding.P_conn.Conn.D_port == uint16(listener.Port) && !bound[key.Addr] {
						bound[key.Addr] = true
						keys = append(keys, key)
					}
				}
				assert.NoError(c, entries.Err())
				assert.Len(c, keys, 2, "only the current encrypter and decrypter may remain bound after handshake/key replacement")
			}, 2*time.Second, 10*time.Millisecond, "request %d", i)
			for _, key := range keys {
				if seen[key.Addr] {
					reused++
				}
				seen[key.Addr] = true
			}
			client.CloseIdleConnections()
			var binding BpfSslPidConnectionInfoT
			require.Eventually(t, func() bool {
				for _, key := range keys {
					if !errors.Is(tracer.bpfObjects.RustlsConnections.Lookup(key, &binding), ebpf.ErrKeyNotExist) {
						return false
					}
				}
				return true
			}, 2*time.Second, 10*time.Millisecond, "request %d left cipher bindings after the Rustls connection was dropped", i)
		}
		t.Logf("reused %d cipher addresses across %d connections", reused, requests)
	} else {
		require.NoError(t, send(0))
		require.NoError(t, send(1))
		require.EqualValues(t, 1, connections.Load(), "reuse the Rustls client connection")
		// Stay within the generic HTTP/2 decoder's per-buffer stream limit.
		requestErrors := make(chan error, requests)
		var wg sync.WaitGroup
		for i := 2; i < requests; i++ {
			wg.Go(func() { requestErrors <- send(i) })
		}
		wg.Wait()
		close(requestErrors)
		for err := range requestErrors {
			require.NoError(t, err)
		}
	}
	servers, clients := map[string][]request.Span{}, map[string][]request.Span{}
	collect := func(batch []request.Span) {
		for _, span := range batch {
			if !strings.HasPrefix(span.Path, "/request/") {
				continue
			}
			switch span.Type {
			case request.EventTypeHTTP, request.EventTypeGRPC:
				servers[span.Path] = append(servers[span.Path], span)
			case request.EventTypeHTTPClient, request.EventTypeGRPCClient:
				clients[span.Path] = append(clients[span.Path], span)
			}
		}
	}
	deadline := time.After(20 * time.Second)
	for len(servers) < requests || len(clients) < requests {
		select {
		case batch := <-events:
			collect(batch)
		case <-deadline:
			t.Fatalf("missing Rustls spans: servers=%v clients=%v", servers, clients)
		}
	}
	// Shutdown drains the BPF ring buffer and pending batches, including duplicates
	// delivered after the first span for every request has already arrived.
	stop()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("Rustls tracer did not drain")
	}
	spans.Close()
	for batch := range events {
		collect(batch)
	}
	require.Len(t, servers, requests)
	require.Len(t, clients, requests)
	for i := range requests {
		path := fmt.Sprintf("/request/%d", i)
		require.Len(t, servers[path], 1, "server spans for %s", path)
		require.Len(t, clients[path], 1, "client spans for %s", path)
		server, client := servers[path][0], clients[path][0]
		if churn {
			port, found := peerPorts.Load(i)
			require.True(t, found)
			require.Equal(t, port, server.PeerPort, "cipher binding must use the current socket for %s", path)
			require.Equal(t, listener.Port, server.HostPort)
		}
		for _, span := range []request.Span{server, client} {
			require.Equal(t, "GET", span.Method, path)
			require.Equal(t, 200, span.Status, path)
			require.NotEqual(t, trace.TraceID{}, span.TraceID, path)
			require.NotEqual(t, trace.SpanID{}, span.SpanID, path)
		}
		expected, err := trace.TraceIDFromHex(fmt.Sprintf("%032x", i+1))
		require.NoError(t, err)
		require.Equal(t, expected, server.TraceID, path)
		require.Equal(t, "0000000000000001", server.ParentSpanID.String(), path)
		headers, ok := received.Load(path)
		require.True(t, ok, path)
		if i%2 == 0 {
			require.Empty(t, headers, "TLS capture must not insert headers")
			if h2 {
				continue
			}
			if client.TraceID == server.TraceID {
				require.Equal(t, server.SpanID, client.ParentSpanID, "correlated client parent: %s", path)
			} else {
				require.Equal(t, trace.SpanID{}, client.ParentSpanID, "uncorrelated pooled-client handoff: %s", path)
				for _, captured := range servers {
					require.NotEqual(t, captured[0].TraceID, client.TraceID, "pooled client borrowed a request trace: %s", path)
				}
			}
		} else {
			require.Equal(t, []string{parent(i)}, headers, "preserve application headers")
			if !h2 {
				require.Equal(t, server.TraceID, client.TraceID, "application context must join the server trace: %s", path)
			}
		}
	}
}

func rustTestCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "OBI Rust test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames: []string{"localhost"}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey)
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{der, caDER}, PrivateKey: key}
}
