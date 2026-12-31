// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && privileged_tests

package gotracer

import (
	"bufio"
	"context"
	"debug/elf"
	"io"
	"log/slog"
	"os"
	osexec "os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf/rlimit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	discexec "go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	"go.opentelemetry.io/obi/pkg/config"
	ebpftracer "go.opentelemetry.io/obi/pkg/ebpf"
	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
	"go.opentelemetry.io/obi/pkg/export/imetrics"
	"go.opentelemetry.io/obi/pkg/internal/goexec"
	"go.opentelemetry.io/obi/pkg/internal/procs"
	"go.opentelemetry.io/obi/pkg/internal/testutil"
	"go.opentelemetry.io/obi/pkg/obi"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
)

// TestHTTP1ClientTraceparentNotDuplicated attaches the eBPF gotracer to a live Go process that
// issues an HTTP/1 request to its own loopback server, and checks how many
// `Traceparent` header values reach the receiver:
//
//   - WITH_TP: the client already wrote its own traceparent, so OBI must skip
//     injection -> exactly ONE arrives (before the fix this was TWO).
//   - NO_TP: no traceparent present, so OBI injects -> exactly ONE arrives,
//     proving injection still happens when the header is absent.
func TestHTTP1ClientTraceparentNotDuplicated(t *testing.T) {
	require.Equal(t, 0, os.Geteuid(), "privileged eBPF test must run as root")
	require.NoError(t, rlimit.RemoveMemlock())

	if !ebpfcommon.SupportsContextPropagationWithProbe(slog.Default()) {
		t.Skip("kernel does not support bpf_probe_write_user context propagation (e.g. lockdown); skipping")
	}

	targetBin := buildHTTPClientTarget(t)
	send := startHTTPClientTarget(t, targetBin)

	// Readiness: instead of a fixed sleep, poll until OBI's injection is
	// effective. NO_TP returns "1" only once the uprobe is attached and
	// injecting, so this doubles as the "OBI still injects" assertion and
	// guarantees the probe is live before the no-duplicate check below.
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		assert.Equal(c, "1", send(t, "NO_TP"),
			"OBI must inject a traceparent when the client didn't write one")
	}, 20*time.Second, 200*time.Millisecond)

	// With injection confirmed live, a client that already wrote its own
	// traceparent must not get a second one appended.
	assert.Equal(t, "1", send(t, "WITH_TP"),
		"OBI must not append a second traceparent when the client already wrote one")

	if !ebpfcommon.SupportsEBPFLoops(slog.Default(), false) {
		return
	}
	// The server finds the traceparent of a request whose headers arrive in many
	// fragments, past the first buffer, and its client call carries the trace on.
	for _, mode := range []string{"FRAGMENTED", "TLS_FRAGMENTED"} {
		t.Run(mode, func(t *testing.T) {
			assert.Regexp(t, `^1:00-0af7651916cd43dd8448eb211c80319c-[0-9a-f]{16}-01$`, send(t, mode))
		})
	}
}

func TestHTTP2ClientTraceparentBeforeImmediateFlush(t *testing.T) {
	require.Equal(t, 0, os.Geteuid(), "privileged eBPF test must run as root")
	require.NoError(t, rlimit.RemoveMemlock())

	if !ebpfcommon.SupportsContextPropagationWithProbe(slog.Default()) {
		t.Skip("kernel does not support bpf_probe_write_user context propagation (e.g. lockdown); skipping")
	}

	targetBin := buildHTTP2ClientTarget(t)
	modes := []string{
		"PLAINTEXT_BUFFERED",
		"PLAINTEXT_IMMEDIATE",
		"TLS_BUFFERED",
		"TLS_IMMEDIATE",
	}

	t.Run("enabled", func(t *testing.T) {
		for _, mode := range modes {
			t.Run(strings.ToLower(mode), func(t *testing.T) {
				send := startHTTPClientTargetWithMode(t, targetBin, config.ContextPropagationHeaders, "TP_RESULT=")
				require.EventuallyWithT(t, func(c *assert.CollectT) {
					assert.Regexp(c,
						`^1:00-[0-9a-f]{32}-[0-9a-f]{16}-0[01]$`,
						send(t, mode),
						"OBI must inject exactly one valid traceparent before the writer consumes the frame")
				}, 20*time.Second, 200*time.Millisecond)
			})
		}
	})

	t.Run("disabled", func(t *testing.T) {
		for _, mode := range modes {
			t.Run(strings.ToLower(mode), func(t *testing.T) {
				send := startHTTPClientTargetWithMode(t, targetBin, config.ContextPropagationDisabled, "TP_RESULT=")
				assert.Equal(t, "0:", send(t, mode),
					"disabled header propagation must not inject a traceparent")
			})
		}
	})
}

// TestHTTPServerSpansReportRequestHost checks that Go HTTP server spans carry the host of the
// request, which is where server.address comes from.
func TestHTTPServerSpansReportRequestHost(t *testing.T) {
	require.Equal(t, 0, os.Geteuid(), "privileged eBPF test must run as root")
	require.NoError(t, rlimit.RemoveMemlock())

	for _, tt := range []struct {
		name         string
		build        func(*testing.T) string
		command      string
		resultPrefix string
		wantVersion  request.ProtoVersion
		wantHost     string
	}{
		{
			name:         "HTTP/1.1",
			build:        buildHTTPClientTarget,
			command:      "HOST shop.example.com:8443",
			resultPrefix: "TP_COUNT=",
			wantVersion:  request.ProtoVersionHTTP11,
			wantHost:     "shop.example.com",
		},
		{
			name:         "HTTP/1.1 with a host that does not fit",
			build:        buildHTTPClientTarget,
			command:      "HOST " + strings.Repeat("a", len(ebpfcommon.HTTPRequestTrace{}.Host)+1),
			resultPrefix: "TP_COUNT=",
			wantVersion:  request.ProtoVersionHTTP11,
		},
		{
			name:         "HTTP/1.1 with a host that fits exactly",
			build:        buildHTTPClientTarget,
			command:      "HOST " + strings.Repeat("a", len(ebpfcommon.HTTPRequestTrace{}.Host)),
			resultPrefix: "TP_COUNT=",
			wantVersion:  request.ProtoVersionHTTP11,
			wantHost:     strings.Repeat("a", len(ebpfcommon.HTTPRequestTrace{}.Host)),
		},
		{
			name:         "HTTP/2",
			build:        buildHTTP2ClientTarget,
			command:      "TLS_BUFFERED",
			resultPrefix: "TP_RESULT=",
			wantVersion:  request.ProtoVersionHTTP2,
			wantHost:     "127.0.0.1",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			target := startUprobeTargetProcess(t, tt.build(t))
			stopTracer, spanQueue := attachGoTracer(t, target.pid(), config.ContextPropagationDisabled)
			t.Cleanup(stopTracer)
			spans := spanQueue.Subscribe()

			target.send(t, tt.command, tt.resultPrefix)

			var server *request.Span
			for server == nil {
				batch := testutil.ReadChannel(t, spans, 10*time.Second)
				for i := range batch {
					if batch[i].Type == request.EventTypeHTTP {
						server = &batch[i]
					}
				}
			}
			assert.Equal(t, tt.wantVersion, server.ProtoVersion)
			assert.Equal(t, tt.wantHost, request.HostWithoutPort(request.HostFromSchemeHost(server)))
		})
	}
}

// buildHTTPClientTarget compiles the self-contained helper binary. Its single
// source file carries a `//go:build ignore` tag, so it is named explicitly to
// bypass the constraint.
func buildHTTPClientTarget(t *testing.T) string {
	t.Helper()

	bin := filepath.Join(t.TempDir(), "tphttpclient")
	cmd := osexec.Command("go", "build", "-o", bin, "testdata/tphttpclient/main.go")
	out, err := cmd.CombinedOutput()
	require.NoErrorf(t, err, "go build tphttpclient:\n%s", string(out))
	return bin
}

func buildHTTP2ClientTarget(t *testing.T) string {
	t.Helper()

	bin := filepath.Join(t.TempDir(), "tphttp2client")
	cmd := osexec.Command("go", "build", "-tags=http2legacy", "-o", bin, "testdata/tphttp2client/main.go")
	out, err := cmd.CombinedOutput()
	require.NoErrorf(t, err, "go build tphttp2client:\n%s", string(out))
	return bin
}

// startHTTPClientTarget starts the target, attaches the gotracer, and returns a
// send function that issues one request in the given mode ("WITH_TP"/"NO_TP")
// and returns the number of Traceparent headers the receiver reported. The
// target loops over stdin, so send can be called repeatedly (e.g. for polling).
func startHTTPClientTarget(t *testing.T, bin string) func(t *testing.T, mode string) string {
	return startHTTPClientTargetWithMode(t, bin, config.ContextPropagationAll, "TP_COUNT=")
}

func startHTTPClientTargetWithMode(
	t *testing.T,
	bin string,
	mode config.ContextPropagationMode,
	resultPrefix string,
) func(t *testing.T, mode string) string {
	t.Helper()

	ctx, cancel := context.WithCancel(context.Background())
	cmd := osexec.CommandContext(ctx, bin)
	stdin, err := cmd.StdinPipe()
	require.NoError(t, err)
	stdout, err := cmd.StdoutPipe()
	require.NoError(t, err)
	stderr, err := cmd.StderrPipe()
	require.NoError(t, err)

	require.NoError(t, cmd.Start())
	var stopTargetOnce sync.Once
	stopTarget := func() {
		stopTargetOnce.Do(func() {
			_, _ = io.WriteString(stdin, "EXIT\n")
			cancel()
			_ = cmd.Wait()
		})
	}
	t.Cleanup(stopTarget)

	stdoutLines := collectClientLines(t, "target stdout", stdout)
	_ = collectClientLines(t, "target stderr", stderr)
	waitForClientLine(t, stdoutLines, "READY", 30*time.Second)

	stopTracer, _ := attachGoTracer(t, app.PID(cmd.Process.Pid), mode)
	t.Cleanup(func() {
		stopTarget()
		stopTracer()
	})

	return func(t *testing.T, mode string) string {
		t.Helper()
		_, err := io.WriteString(stdin, mode+"\n")
		require.NoError(t, err)
		line := waitForClientLine(t, stdoutLines, resultPrefix, 30*time.Second)
		return strings.TrimPrefix(strings.TrimSpace(line), resultPrefix)
	}
}

func TestGRPCClientTraceparentRespectsPropagationMode(t *testing.T) {
	require.Equal(t, 0, os.Geteuid(), "privileged eBPF test must run as root")
	require.NoError(t, rlimit.RemoveMemlock())

	if !ebpfcommon.SupportsContextPropagationWithProbe(slog.Default()) {
		t.Skip("kernel does not support bpf_probe_write_user context propagation (e.g. lockdown); skipping")
	}

	targetBin := buildGRPCClientTarget(t, "tpgrpcclient")
	tests := []struct {
		name      string
		mode      config.ContextPropagationMode
		wantCount string
	}{
		{name: "disabled", mode: config.ContextPropagationDisabled, wantCount: "0:"},
		{name: "tcp", mode: config.ContextPropagationTCP, wantCount: "0:"},
		{name: "headers", mode: config.ContextPropagationHeaders, wantCount: "1:"},
		{name: "all", mode: config.ContextPropagationAll, wantCount: "1:"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			send := startGRPCClientTarget(t, targetBin, tt.mode, false)

			for range 4 {
				assert.True(t, strings.HasPrefix(send(t), tt.wantCount))
			}
		})
	}
}

func TestGRPCClientTraceparentWithInlineWriteBuffer(t *testing.T) {
	require.Equal(t, 0, os.Geteuid(), "privileged eBPF test must run as root")
	require.NoError(t, rlimit.RemoveMemlock())

	if !ebpfcommon.SupportsContextPropagationWithProbe(slog.Default()) {
		t.Skip("kernel does not support bpf_probe_write_user context propagation (e.g. lockdown); skipping")
	}

	targetBin := buildLegacyGRPCClientTarget(t, "tpgrpcclient", nil)
	elfFile, err := elf.Open(targetBin)
	require.NoError(t, err)
	t.Cleanup(func() { _ = elfFile.Close() })
	offsets, err := goexec.InspectOffsets(discexec.New(discexec.Init{
		ELF:        elfFile,
		CmdExePath: targetBin,
	}), goFunctionNames(&obi.DefaultConfig))
	require.NoError(t, err)
	require.NotContains(t, offsets.Field, goexec.GrpcTransportBufWriterBufHandlePos)
	require.Equal(t, uint64(8), offsets.Field[goexec.GrpcTransportBufWriterBufPos])

	for _, tt := range []struct {
		name string
		tls  bool
	}{
		{name: "plaintext"},
		{name: "tls", tls: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			send := startGRPCClientTarget(t, targetBin, config.ContextPropagationHeaders, tt.tls)
			for range 4 {
				assert.Regexp(t, `^1:00-[0-9a-f]{32}-[0-9a-f]{16}-0[01]$`, send(t))
			}
		})
	}
}

func TestGRPCClientTraceparentWithSharedWriteBuffer(t *testing.T) {
	require.Equal(t, 0, os.Geteuid(), "privileged eBPF test must run as root")
	require.NoError(t, rlimit.RemoveMemlock())

	if !ebpfcommon.SupportsContextPropagationWithProbe(slog.Default()) {
		t.Skip("kernel does not support bpf_probe_write_user context propagation (e.g. lockdown); skipping")
	}

	targetBin := buildGRPCClientTarget(t, "tpgrpcclient")
	for _, tt := range []struct {
		name string
		tls  bool
	}{
		{name: "plaintext"},
		{name: "tls", tls: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			send := startGRPCClientTarget(t, targetBin, config.ContextPropagationHeaders, tt.tls, "-shared-write-buffer")
			for range 4 {
				assert.Regexp(t, `^1:00-[0-9a-f]{32}-[0-9a-f]{16}-0[01]$`, send(t))
			}
		})
	}
}

func TestGRPCClientTraceparentWriteFailureContinuity(t *testing.T) {
	require.Equal(t, 0, os.Geteuid(), "privileged eBPF test must run as root")
	require.NoError(t, rlimit.RemoveMemlock())

	if !ebpfcommon.SupportsContextPropagationWithProbe(slog.Default()) {
		t.Skip("kernel does not support bpf_probe_write_user context propagation (e.g. lockdown); skipping")
	}

	targetBin := buildGRPCClientTarget(t, "tpgrpcclient")
	// This harness attaches only gotracer, so a rolled-back direct write sends no traceparent.
	for _, tt := range []struct {
		name      string
		tls       bool
		wantCount string
	}{
		{name: "plaintext", wantCount: "0:"},
		{name: "tls", tls: true, wantCount: "0:"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			goH2WriteFailStepForTest = goH2WriterLengthWriteStep
			t.Cleanup(func() { goH2WriteFailStepForTest = 0 })

			send := startGRPCClientTarget(t, targetBin, config.ContextPropagationHeaders, tt.tls)
			for range 4 {
				assert.True(t, strings.HasPrefix(send(t), tt.wantCount))
			}
		})
	}
}

const goH2WriterLengthWriteStep = 3

func TestHTTP2ClientTraceparentWriteFailureContinuity(t *testing.T) {
	require.Equal(t, 0, os.Geteuid(), "privileged eBPF test must run as root")
	require.NoError(t, rlimit.RemoveMemlock())

	if !ebpfcommon.SupportsContextPropagationWithProbe(slog.Default()) {
		t.Skip("kernel does not support bpf_probe_write_user context propagation (e.g. lockdown); skipping")
	}

	targetBin := buildHTTP2ClientTarget(t)
	// This harness attaches only gotracer, so a rolled-back direct write sends no traceparent.
	for _, tt := range []struct {
		name      string
		tls       bool
		wantCount string
	}{
		{name: "plaintext", wantCount: "0:"},
		{name: "tls", tls: true, wantCount: "0:"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			goH2WriteFailStepForTest = goH2WriterLengthWriteStep
			t.Cleanup(func() { goH2WriteFailStepForTest = 0 })

			send := startHTTP2ClientTarget(t, targetBin, tt.tls)
			for range 4 {
				assert.True(t, strings.HasPrefix(send(t), tt.wantCount))
			}
		})
	}
}

func startHTTP2ClientTarget(t *testing.T, bin string, useTLS bool) func(t *testing.T) string {
	t.Helper()

	ctx, cancel := context.WithCancel(context.Background())
	args := []string{}
	if useTLS {
		args = append(args, "-tls")
	}
	cmd := osexec.CommandContext(ctx, bin, args...)
	stdin, err := cmd.StdinPipe()
	require.NoError(t, err)
	stdout, err := cmd.StdoutPipe()
	require.NoError(t, err)
	stderr, err := cmd.StderrPipe()
	require.NoError(t, err)

	require.NoError(t, cmd.Start())
	stdoutLines := collectClientLines(t, "target stdout", stdout)
	_ = collectClientLines(t, "target stderr", stderr)
	waitForClientLine(t, stdoutLines, "READY", 30*time.Second)

	attachGoTracer(t, app.PID(cmd.Process.Pid), config.ContextPropagationHeaders)
	t.Cleanup(func() {
		_, _ = io.WriteString(stdin, "EXIT\n")
		cancel()
		_ = cmd.Wait()
	})

	return func(t *testing.T) string {
		t.Helper()
		_, err := io.WriteString(stdin, "REQUEST\n")
		require.NoError(t, err)
		line := waitForClientLine(t, stdoutLines, "TP_RESULT=", 30*time.Second)
		return strings.TrimPrefix(strings.TrimSpace(line), "TP_RESULT=")
	}
}

const (
	legacyGRPCVersion = "v1.83.0"
	legacyGRPCGoMod   = "go 1.25.0\n\nrequire google.golang.org/grpc " + legacyGRPCVersion + "\n"
)

func buildGRPCClientTarget(t *testing.T, name string) string {
	t.Helper()

	bin := filepath.Join(t.TempDir(), name)
	cmd := osexec.Command("go", "build", "-o", bin, filepath.Join("testdata", name, "main.go"))
	out, err := cmd.CombinedOutput()
	require.NoErrorf(t, err, "go build %s:\n%s", name, string(out))
	return bin
}

func buildLegacyGRPCClientTarget(t *testing.T, name string, env []string, buildArgs ...string) string {
	t.Helper()
	return buildGRPCClientTargetInModule(t, name, legacyGRPCGoMod, env, buildArgs...)
}

func buildGRPCClientTargetInModule(t *testing.T, name, goMod string, env []string, buildArgs ...string) string {
	t.Helper()

	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module "+name+"\n\n"+goMod), 0o600))
	source, err := filepath.Abs(filepath.Join("testdata", name, "main.go"))
	require.NoError(t, err)
	bin := filepath.Join(dir, name)
	args := append([]string{"build", "-mod=mod", "-o", bin}, buildArgs...)
	cmd := osexec.Command("go", append(args, source)...)
	cmd.Dir = dir
	cmd.Env = append(append(os.Environ(), "GOWORK=off"), env...)
	out, err := cmd.CombinedOutput()
	require.NoErrorf(t, err, "go build %s in its own module:\n%s", name, string(out))
	return bin
}

func startGRPCClientTarget(
	t *testing.T,
	bin string,
	mode config.ContextPropagationMode,
	useTLS bool,
	extraArgs ...string,
) func(t *testing.T) string {
	t.Helper()

	ctx, cancel := context.WithCancel(context.Background())
	args := append([]string{}, extraArgs...)
	if useTLS {
		cert, err := filepath.Abs("../../../../internal/test/cmd/grpc/x509/server_test_cert.pem")
		require.NoError(t, err)
		key, err := filepath.Abs("../../../../internal/test/cmd/grpc/x509/server_test_key.pem")
		require.NoError(t, err)
		args = append(args, "-tls", "-cert", cert, "-key", key)
	}
	cmd := osexec.CommandContext(ctx, bin, args...)
	stdin, err := cmd.StdinPipe()
	require.NoError(t, err)
	stdout, err := cmd.StdoutPipe()
	require.NoError(t, err)
	stderr, err := cmd.StderrPipe()
	require.NoError(t, err)

	require.NoError(t, cmd.Start())

	stdoutLines := collectClientLines(t, "target stdout", stdout)
	_ = collectClientLines(t, "target stderr", stderr)
	waitForClientLine(t, stdoutLines, "READY", 30*time.Second)

	stopTracer, _ := attachGoTracer(t, app.PID(cmd.Process.Pid), mode)
	t.Cleanup(func() {
		_, _ = io.WriteString(stdin, "EXIT\n")
		cancel()
		_ = cmd.Wait()
		stopTracer()
	})

	return func(t *testing.T) string {
		t.Helper()
		_, err := io.WriteString(stdin, "REQUEST\n")
		require.NoError(t, err)
		line := waitForClientLine(t, stdoutLines, "TP_RESULT=", 30*time.Second)
		return strings.TrimPrefix(strings.TrimSpace(line), "TP_RESULT=")
	}
}

// attachGoTracer wires up the real ProcessTracer with the gotracer against the
// given PID, mirroring the production discovery/attach path. Spans reach only the
// subscribers of the returned queue.
func attachGoTracer(
	t *testing.T,
	pid app.PID,
	mode config.ContextPropagationMode,
) (func(), *msg.Queue[[]request.Span]) {
	t.Helper()

	cfg := obi.DefaultConfig
	cfg.LogLevel = obi.LogLevelDebug
	cfg.EBPF.BpfDebug = true
	cfg.EBPF.ContextPropagation = mode
	// tests wait for each span: without a wakeup per event, it can sit in the ringbuf for seconds
	cfg.EBPF.WakeupLen = 0

	pidsFilter := ebpfcommon.NewPIDsFilter(&cfg.Discovery, slog.With("component", "tphttp-pids"), imetrics.NoopReporter{})
	goTracer := New(pidsFilter, &cfg, imetrics.NoopReporter{}, false)
	eventContext := ebpfcommon.NewEBPFEventContext()
	eventContext.CommonPIDsFilter = pidsFilter

	processTracer := ebpftracer.NewProcessTracer(ebpftracer.Go, []ebpftracer.Tracer{goTracer}, &cfg, imetrics.NoopReporter{})
	require.NoError(t, processTracer.Init(eventContext, &cfg))

	fileInfo := goProcessFileInfo(t, pid)
	offsets, err := goexec.InspectOffsets(fileInfo, goFunctionNames(&cfg))
	require.NoError(t, err)

	processTracer.AllowPID(pid, fileInfo.Ns(), fileInfo)

	executable, err := fileInfo.OpenExecutable()
	require.NoError(t, err)
	defer executable.Close()
	require.NoError(t, processTracer.NewExecutableFile(executable, &ebpftracer.Instrumentable{
		Type:     svc.InstrumentableGolang,
		FileInfo: fileInfo,
		Offsets:  offsets,
	}))

	spans := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(1))
	runCtx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		processTracer.Run(runCtx, eventContext, spans)
	}()
	return func() {
		cancel()
		select {
		case <-done:
		case <-time.After(cfg.ShutdownTimeout):
			t.Error("timed out waiting for gotracer ProcessTracer to stop")
		}
		spans.Close()
	}, spans
}

// goFunctionNames returns the union of Go symbols the gotracer probes, matching
// the discovery typer's loadAllGoFunctionNames so offset resolution succeeds.
func goFunctionNames(cfg *obi.Config) []string {
	uniq := map[string]struct{}{}
	var funcs []string
	add := func(sym string) {
		if _, ok := uniq[sym]; ok {
			return
		}
		uniq[sym] = struct{}{}
		funcs = append(funcs, sym)
	}

	tracer := New(nil, cfg, imetrics.NoopReporter{}, false)
	for sym := range tracer.GoProbes() {
		add(sym)
	}
	for _, sym := range GoChannelLinkProbeSymbols() {
		add(sym)
	}
	for _, sym := range GoRuntimeMetricProbeSymbols() {
		add(sym)
	}
	for _, sym := range GoAutoSDKActivationProbeSymbols() {
		add(sym)
	}
	for _, sym := range GoHTTP2FlushProbeSymbols() {
		add(sym)
	}
	for _, sym := range GoH2OwnershipProbeSymbols() {
		add(sym)
	}
	return funcs
}

func goProcessFileInfo(t *testing.T, pid app.PID) *discexec.FileInfo {
	t.Helper()

	procExeLinkPath := "/proc/" + strconv.Itoa(int(pid)) + "/exe"
	cmdExePath, err := os.Readlink(procExeLinkPath)
	require.NoError(t, err)

	info, err := os.Stat(procExeLinkPath)
	require.NoError(t, err)
	stat, ok := info.Sys().(*syscall.Stat_t)
	require.True(t, ok)

	ns, err := procs.FindNamespace(pid)
	require.NoError(t, err)

	// Go offset resolution (goexec.InspectOffsets) reads the executable's ELF,
	// so it must be opened and attached to the FileInfo, like the real typer.
	elfFile, err := elf.Open(procExeLinkPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = elfFile.Close() })

	return discexec.New(discexec.Init{
		Service: svc.Attrs{
			UID:         svc.UID{Name: "tphttp", Namespace: "integration-test"},
			SDKLanguage: svc.InstrumentableGolang,
		},
		ELF:            elfFile,
		CmdExePath:     cmdExePath,
		ProExeLinkPath: procExeLinkPath,
		Pid:            pid,
		Dev:            uint64(stat.Dev),
		Ino:            stat.Ino,
		Ns:             ns,
	})
}

func collectClientLines(t *testing.T, name string, r io.Reader) <-chan string {
	t.Helper()
	lines := make(chan string, 100)
	go func() {
		defer close(lines)
		scanner := bufio.NewScanner(r)
		for scanner.Scan() {
			line := scanner.Text()
			t.Logf("%s: %s", name, line)
			lines <- line
		}
		// Surface read errors (broken pipe/truncation) so failures show up as a
		// diagnosable log line rather than an opaque waitForClientLine timeout.
		if err := scanner.Err(); err != nil {
			t.Logf("%s scanner error: %v", name, err)
		}
	}()
	return lines
}

func waitForClientLine(t *testing.T, lines <-chan string, want string, timeout time.Duration) string {
	t.Helper()
	deadline := time.After(timeout)
	for {
		select {
		case line, ok := <-lines:
			require.Truef(t, ok, "process output closed before %q", want)
			if strings.Contains(line, want) {
				return line
			}
		case <-deadline:
			t.Fatalf("timed out waiting for process line containing %q", want)
		}
	}
}
