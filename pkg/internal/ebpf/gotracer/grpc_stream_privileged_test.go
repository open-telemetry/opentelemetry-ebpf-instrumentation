// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && privileged_tests

package gotracer

import (
	"context"
	"encoding/json"
	"io"
	"os"
	osexec "os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf/rlimit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/config"
)

const (
	grpcStreamMethod = "/ListService/List"
	// how long testdata/grpcstreamclient keeps a stream open after its last message
	grpcStreamFinishDelay = 100 * time.Millisecond
	// a few eBPF batch timeouts, long enough for a duplicate or late span to arrive
	grpcStreamSpanWindow = 3 * time.Second
)

// TestGRPCClientStreamSpans checks that a client stream gets one span that lasts until the stream
// ends, also when it is received on another goroutine, and that ending with io.EOF reports OK.
func TestGRPCClientStreamSpans(t *testing.T) {
	require.Equal(t, 0, os.Geteuid(), "privileged eBPF test must run as root")
	require.NoError(t, rlimit.RemoveMemlock())

	targets := []struct {
		name  string
		build func(*testing.T, string) string
	}{
		{name: "current grpc-go", build: buildGRPCClientTarget},
		// before 1.84, RecvMsg itself finishes unary and client-streaming RPCs
		{name: "grpc-go 1.83", build: func(t *testing.T, name string) string {
			return buildLegacyGRPCClientTarget(t, name, nil)
		}},
		// before Go 1.27, a stripped binary has no itab symbols: the io.EOF type comes from .itablink
		{name: "stripped Go 1.26", build: func(t *testing.T, name string) string {
			return buildLegacyGRPCClientTarget(t, name, []string{"GOTOOLCHAIN=go1.26.12"}, "-ldflags=-s -w")
		}},
		// a PIE process maps the io.EOF itab away from its file address, so it is matched by hash
		{name: "stripped PIE Go 1.26", build: func(t *testing.T, name string) string {
			return buildLegacyGRPCClientTarget(t, name, []string{"GOTOOLCHAIN=go1.26.12"}, "-buildmode=pie", "-ldflags=-s -w")
		}},
	}
	tests := []struct {
		name       string
		command    string
		wantResult string
		wantStatus int
	}{
		{name: "messages then OK", command: "LIST 3 false true", wantResult: "ok"},
		{name: "no messages then OK", command: "LIST 0 false true", wantResult: "ok"},
		{name: "error status", command: "LIST 1 true true", wantResult: "error", wantStatus: 2},
		{name: "same goroutine", command: "LIST 3 false false", wantResult: "ok"},
		{name: "timeout without receiving", command: "TIMEOUT", wantResult: "ok", wantStatus: 2},
	}

	for _, target := range targets {
		t.Run(target.name, func(t *testing.T) {
			run := startGRPCStreamClientTarget(t, target.build(t, "grpcstreamclient"))

			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) {
					spans := run(t, tt.command, tt.wantResult)
					require.Len(t, spans, 1)
					assert.Equal(t, tt.wantStatus, spans[0].Status)
					assert.GreaterOrEqual(t, time.Duration(spans[0].End-spans[0].Start), grpcStreamFinishDelay)
				})
			}
		})
	}
}

// TestGRPCClientStreamFinishedWhileOpening checks that a stream cancelled before grpc-go returns it
// to the caller still gets its span.
func TestGRPCClientStreamFinishedWhileOpening(t *testing.T) {
	require.Equal(t, 0, os.Geteuid(), "privileged eBPF test must run as root")
	require.NoError(t, rlimit.RemoveMemlock())

	run := startGRPCStreamClientTarget(t, buildFinishFirstGRPCClientTarget(t, "grpcstreamclient"))

	spans := run(t, "TIMEOUT", "ok")
	require.Len(t, spans, 1)
	assert.Equal(t, 2, spans[0].Status)
	assert.GreaterOrEqual(t, time.Duration(spans[0].End-spans[0].Start), grpcStreamFinishDelay)
}

// buildFinishFirstGRPCClientTarget builds the target with a grpc-go that returns a new stream only
// after the stream finished, an order that is otherwise a rare race.
func buildFinishFirstGRPCClientTarget(t *testing.T, name string) string {
	t.Helper()

	const (
		constructorReturn = "\n\treturn cs, nil\n}\n"
		waitForFinish     = `
	for finished := false; !finished; time.Sleep(time.Millisecond) {
		cs.mu.Lock()
		finished = cs.finished
		cs.mu.Unlock()
	}`
	)

	out, err := osexec.Command("go", "mod", "download", "-json", "google.golang.org/grpc@"+legacyGRPCVersion).Output()
	require.NoError(t, err)
	var module struct{ Dir string }
	require.NoError(t, json.Unmarshal(out, &module))

	// go build does not accept an overlay for files in the module cache
	grpcDir := filepath.Join(t.TempDir(), "grpc")
	require.NoError(t, os.CopyFS(grpcDir, os.DirFS(module.Dir)))
	streamFile := filepath.Join(grpcDir, "stream.go")
	source, err := os.ReadFile(streamFile)
	require.NoError(t, err)
	require.Equal(t, 1, strings.Count(string(source), constructorReturn))
	patched := strings.Replace(string(source), constructorReturn, waitForFinish+constructorReturn, 1)
	require.NoError(t, os.Chmod(streamFile, 0o600))
	require.NoError(t, os.WriteFile(streamFile, []byte(patched), 0o600))

	goMod := legacyGRPCGoMod + "\nreplace google.golang.org/grpc => " + grpcDir + "\n"
	return buildGRPCClientTargetInModule(t, name, goMod, nil)
}

func startGRPCStreamClientTarget(
	t *testing.T,
	bin string,
) func(t *testing.T, command, wantResult string) []request.Span {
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

	stdoutLines := collectClientLines(t, "target stdout", stdout)
	_ = collectClientLines(t, "target stderr", stderr)
	waitForClientLine(t, stdoutLines, "READY", 30*time.Second)

	stopTracer, spanQueue := attachGoTracer(t, app.PID(cmd.Process.Pid), config.ContextPropagationDisabled)
	spanBatches := spanQueue.Subscribe()
	clientSpans := make(chan request.Span, 100)
	go func() {
		for batch := range spanBatches {
			for i := range batch {
				if batch[i].Type == request.EventTypeGRPCClient && batch[i].Path == grpcStreamMethod {
					clientSpans <- batch[i]
				}
			}
		}
	}()
	t.Cleanup(func() {
		_, _ = io.WriteString(stdin, "EXIT\n")
		cancel()
		_ = cmd.Wait()
		stopTracer()
	})

	return func(t *testing.T, command, wantResult string) []request.Span {
		t.Helper()
		_, err := io.WriteString(stdin, command+"\n")
		require.NoError(t, err)
		waitForClientLine(t, stdoutLines, "RESULT "+wantResult, 30*time.Second)

		var spans []request.Span
		deadline := time.After(grpcStreamSpanWindow)
		for {
			select {
			case span := <-clientSpans:
				spans = append(spans, span)
			case <-deadline:
				return spans
			}
		}
	}
}
