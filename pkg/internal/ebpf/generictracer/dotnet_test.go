// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package generictracer

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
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
		t.Skip(".NET native tracing requires amd64")
	}
	file := exec.New(exec.Init{Pid: 42, StartTime: 1})
	file.SetSDKLanguage(svc.InstrumentableDotnet)
	controller.allow(42, 1, file)
	require.Len(t, controller.targets, 1)
	controller.close()
	require.Empty(t, controller.targets)
}
