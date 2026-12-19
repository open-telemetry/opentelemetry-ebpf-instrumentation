// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package discover

import (
	"fmt"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/stretchr/testify/require"

	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
	"go.opentelemetry.io/obi/pkg/export/otel/otelcfg"
	"go.opentelemetry.io/obi/pkg/internal/ebpf/generictracer"
	"go.opentelemetry.io/obi/pkg/internal/ebpf/pythontracer"
	"go.opentelemetry.io/obi/pkg/obi"
)

// The first collection to create an internal map owns it and the other one
// reuses it, which fails to load if the two collections size it differently.
func TestGenericAndPythonTracersSizeSharedMapsAlike(t *testing.T) {
	previous := ebpfcommon.SupportsJavaHTTP1ReservationCleanup
	t.Cleanup(func() { ebpfcommon.SupportsJavaHTTP1ReservationCleanup = previous })
	ebpfcommon.SupportsJavaHTTP1ReservationCleanup = func() bool { return false }

	for _, exceptions := range []bool{false, true} {
		for _, rust := range []bool{false, true} {
			t.Run(fmt.Sprintf("exceptions=%t rust=%t", exceptions, rust), func(t *testing.T) {
				cfg := obi.DefaultConfig
				cfg.Exceptions.Enabled = exceptions
				cfg.Logs.Protocol = otelcfg.ProtocolDebug
				cfg.Rust.Enabled = rust

				generic := loadSingleBundle(t, generictracer.New(nil, &cfg, nil).LoadSpecs).Spec
				python := loadSingleBundle(t, pythontracer.New(&cfg, nil).LoadSpecs).Spec

				shared := 0
				for name, pythonMap := range python.Maps {
					genericMap, ok := generic.Maps[name]
					if !ok || pythonMap.Pinning == ebpf.PinNone {
						continue
					}
					shared++
					require.Equal(t, mapLayout(genericMap), mapLayout(pythonMap), name)
				}
				require.Positive(t, shared)
			})
		}
	}
}

// The asyncio probes read the PID filter that the generic tracer fills, and
// publish trace contexts that it drains when they are off.
func TestGenericAndPythonTracersShareFilterConstants(t *testing.T) {
	for _, pidFilterOff := range []bool{false, true} {
		for _, traceContext := range []bool{false, true} {
			t.Run(fmt.Sprintf("pid_filter_off=%t trace_context=%t", pidFilterOff, traceContext), func(t *testing.T) {
				cfg := obi.DefaultConfig
				cfg.Discovery.BPFPidFilterOff = pidFilterOff
				cfg.EBPF.PopulateTraceContext = traceContext

				generic := loadSingleBundle(t, generictracer.New(nil, &cfg, nil).LoadSpecs).Constants
				python := loadSingleBundle(t, pythontracer.New(&cfg, nil).LoadSpecs).Constants

				for _, name := range []string{"filter_pids", "pid_ns_mode", "obi_pid_ns_ino", "g_traces_ctx_v1_enabled"} {
					require.Contains(t, python, name)
					require.Equal(t, generic[name], python[name], name)
				}
			})
		}
	}
}

// mapLayout holds the fields cilium/ebpf requires to match when it reuses a map.
func mapLayout(spec *ebpf.MapSpec) [5]uint32 {
	return [5]uint32{uint32(spec.Type), spec.KeySize, spec.ValueSize, spec.MaxEntries, spec.Flags}
}

func loadSingleBundle(t *testing.T, loadSpecs func() ([]*ebpfcommon.SpecBundle, error)) *ebpfcommon.SpecBundle {
	t.Helper()

	bundles, err := loadSpecs()
	require.NoError(t, err)
	require.Len(t, bundles, 1)

	return bundles[0]
}
