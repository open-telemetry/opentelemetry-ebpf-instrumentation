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
	ebpfconvenience "go.opentelemetry.io/obi/pkg/internal/ebpf/convenience"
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

				generic := loadSingleSpec(t, generictracer.New(nil, &cfg, nil).LoadSpecs)
				python := loadSingleSpec(t, pythontracer.New(&cfg, nil).LoadSpecs)

				shared := 0
				for name, pythonMap := range python.Maps {
					genericMap, ok := generic.Maps[name]
					if !ok || pythonMap.Pinning != ebpfconvenience.PinInternal {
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

// mapLayout holds the fields cilium/ebpf requires to match when it reuses a map.
func mapLayout(spec *ebpf.MapSpec) [5]uint32 {
	return [5]uint32{uint32(spec.Type), spec.KeySize, spec.ValueSize, spec.MaxEntries, spec.Flags}
}

func loadSingleSpec(t *testing.T, loadSpecs func() ([]*ebpfcommon.SpecBundle, error)) *ebpf.CollectionSpec {
	t.Helper()

	bundles, err := loadSpecs()
	require.NoError(t, err)
	require.Len(t, bundles, 1)

	return bundles[0].Spec
}
