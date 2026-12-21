// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && privileged_tests

package gotracer

import (
	"context"
	"fmt"
	"io"
	"os"
	osexec "os/exec"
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
		name           string
		count          int
		fail           bool
		otherGoroutine bool
		wantStatus     int
	}{
		{name: "messages then OK", count: 3, otherGoroutine: true},
		{name: "no messages then OK", count: 0, otherGoroutine: true},
		{name: "error status", count: 1, fail: true, otherGoroutine: true, wantStatus: 2},
		{name: "same goroutine", count: 3},
	}

	for _, target := range targets {
		t.Run(target.name, func(t *testing.T) {
			list := startGRPCStreamClientTarget(t, target.build(t, "grpcstreamclient"))

			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) {
					spans := list(t, tt.count, tt.fail, tt.otherGoroutine)
					require.Len(t, spans, 1)
					assert.Equal(t, tt.wantStatus, spans[0].Status)
					assert.GreaterOrEqual(t, time.Duration(spans[0].End-spans[0].Start), grpcStreamFinishDelay)
				})
			}
		})
	}
}

func startGRPCStreamClientTarget(
	t *testing.T,
	bin string,
) func(t *testing.T, count int, fail, otherGoroutine bool) []request.Span {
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

	return func(t *testing.T, count int, fail, otherGoroutine bool) []request.Span {
		t.Helper()
		_, err := fmt.Fprintf(stdin, "LIST %d %t %t\n", count, fail, otherGoroutine)
		require.NoError(t, err)
		waitForClientLine(t, stdoutLines, "RESULT", 30*time.Second)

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
