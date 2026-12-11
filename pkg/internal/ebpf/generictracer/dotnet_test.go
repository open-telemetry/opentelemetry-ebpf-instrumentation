// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package generictracer

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	"go.opentelemetry.io/obi/pkg/internal/dotnet"
	"go.opentelemetry.io/obi/pkg/internal/procs"
	"go.opentelemetry.io/obi/pkg/obi"
)

func TestDotnetRuntimeOptIn(t *testing.T) {
	cfg := obi.DefaultConfig
	tracer := &Tracer{cfg: &cfg}
	require.Nil(t, newDotnetController(tracer))
	for _, enabled := range []bool{false, true} {
		cfg.Dotnet.Enabled = enabled
		specs, err := tracer.LoadSpecs()
		require.NoError(t, err)
		capacity := uint32(1)
		if enabled {
			capacity = 4096
		}
		require.Equal(t, capacity, specs[0].Spec.Maps["dotnet_processes"].MaxEntries)
		require.Equal(t, enabled, tracer.constants(1)["g_bpf_dotnet_enabled"])
	}
}

func TestDotnetRemovalKeepsOtherLifecycle(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	old := exec.New(exec.Init{Pid: 42, StartTime: 1})
	current := exec.New(exec.Init{Pid: 42, StartTime: 1})
	target := &dotnetTarget{file: current, cancel: cancel}
	controller := &dotnetController{targets: map[app.PID]*dotnetTarget{42: target}}
	controller.block(42, old)
	require.NoError(t, ctx.Err(), "a stale exec notification must not cancel the new attachment")
	controller.block(42, current)
	require.ErrorIs(t, ctx.Err(), context.Canceled)
	require.True(t, target.blocked)
}

func TestDotnetCloseCancelsPendingAttachment(t *testing.T) {
	cfg := obi.DefaultConfig
	cfg.Dotnet.Enabled = true
	controller := newDotnetController(&Tracer{cfg: &cfg})
	if controller == nil {
		t.Skip(".NET native tracing requires amd64 or arm64")
	}
	file := exec.New(exec.Init{Pid: 42, StartTime: 1})
	file.SetSDKLanguage(svc.InstrumentableDotnet)
	controller.allow(42, 1, file)
	require.Len(t, controller.targets, 1)
	controller.close()
	require.Empty(t, controller.targets)
}

func TestDotnetSessionRetry(t *testing.T) {
	var retry dotnetSessionRetry
	for i := 1; i <= maximumDotnetMissingSockets; i++ {
		require.Equal(t, i < maximumDotnetMissingSockets, retry.retry(errors.Join(errors.New("no diagnostic socket"), os.ErrNotExist)))
	}
	// A real session or a different failure resets the missing-socket count.
	require.True(t, retry.retry(errors.New("stream ended")))
	require.True(t, retry.retry(os.ErrNotExist))
	require.False(t, retry.retry(dotnet.ErrUnsupportedTracing))
}

func TestDotnetCompletedSetupIsNotRestarted(t *testing.T) {
	cfg := obi.DefaultConfig
	cfg.Dotnet.Enabled = true
	controller := newDotnetController(&Tracer{cfg: &cfg, log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if controller == nil {
		t.Skip(".NET native tracing requires amd64 or arm64")
	}
	t.Cleanup(controller.close)
	pid := app.PID(os.Getpid())
	start, err := procs.StartTime(pid)
	require.NoError(t, err)
	file := exec.New(exec.Init{Pid: pid, StartTime: start})
	file.SetSDKLanguage(svc.InstrumentableDotnet)
	controller.allow(pid, 1, file)
	controller.mu.Lock()
	target := controller.targets[pid]
	controller.mu.Unlock()
	require.NotNil(t, target)
	// The missing executable information makes this setup terminate before any
	// probes or diagnostic connections are created.
	controller.start(t.Context(), nil)
	select {
	case <-target.done:
	case <-time.After(5 * time.Second):
		t.Fatal("setup did not finish")
	}
	controller.allow(pid, 1, file)
	controller.mu.Lock()
	observed := controller.targets[pid]
	controller.mu.Unlock()
	require.Same(t, target, observed)
	controller.block(pid, file)
	controller.mu.Lock()
	remaining := len(controller.targets)
	controller.mu.Unlock()
	require.Zero(t, remaining)
}
