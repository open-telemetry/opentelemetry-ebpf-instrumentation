// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fixtureDriverRoot builds the stand-in NVML library where a driver root holds the real one.
func fixtureDriverRoot(t *testing.T) string {
	t.Helper()

	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("building the fixture NVML library requires a C compiler")
	}

	root := t.TempDir()
	libDir := filepath.Join(root, "lib64")
	require.NoError(t, os.MkdirAll(libDir, 0o755))

	output, err := exec.Command(cc, "-shared", "-fPIC", "-o", filepath.Join(libDir, libraryName), "testdata/nvml.c").CombinedOutput()
	require.NoError(t, err, "%s", output)

	return root
}

// Loads a real shared library, which no NVIDIA GPU or driver is needed for.
func TestSampleFromFixtureLibrary(t *testing.T) {
	lib, err := openLibrary(fixtureDriverRoot(t))
	require.NoError(t, err)
	require.NoError(t, lib.check("initializing NVML", lib.Init()))
	defer lib.Shutdown()

	c, err := newCollector(lib)
	require.NoError(t, err)

	s := c.sample()
	require.Len(t, s.Devices, 3)
	assert.Equal(t, "GPU-fixture", s.Devices[0].UUID)
	assert.Equal(t, "Fixture GPU", s.Devices[0].Name)

	// The values of the functions that the library lacks, and of the one that
	// reports that the GPU does not support it, are omitted.
	assert.InDeltaMapValues(t, map[string]float64{
		"hw.gpu.utilization/general":                     0.70,
		"hw.gpu.memory.controller.utilization/":          0.20,
		"hw.gpu.memory.limit/":                           4096,
		"hw.gpu.memory.usage/":                           1024,
		"hw.gpu.memory.reserved/":                        512,
		"hw.gpu.memory.utilization/":                     0.25,
		"hw.power/":                                      125,
		"hw.power.limit/max":                             250,
		"hw.energy/":                                     5000,
		"hw.fan.speed_ratio/":                            0.3,
		"hw.temperature/die":                             55,
		"hw.temperature.limit/high.degraded":             90,
		"hw.temperature.limit/high.critical":             95,
		"hw.gpu.speed/graphics":                          1000e6,
		"hw.gpu.speed/sm":                                1001e6,
		"hw.gpu.speed/memory":                            1002e6,
		"hw.gpu.clock.throttled/sw_power_cap":            1,
		"hw.gpu.clock.throttled/hw_slowdown":             0,
		"hw.gpu.clock.throttled/sync_boost":              0,
		"hw.gpu.clock.throttled/sw_thermal_slowdown":     0,
		"hw.gpu.clock.throttled/hw_thermal_slowdown":     0,
		"hw.gpu.clock.throttled/hw_power_brake_slowdown": 0,
		"hw.errors/corrected":                            3,
		"hw.errors/uncorrected":                          0,
		"hw.gpu.memory.remapped_rows/corrected":          1,
		"hw.gpu.memory.remapped_rows/uncorrected":        0,
		"hw.gpu.memory.retired_pages/corrected":          2,
		"hw.gpu.memory.retired_pages/uncorrected":        0,
		"hw.status/ok":                                   1,
		"hw.status/predicted_failure":                    0,
		"hw.status/failed":                               0,
		"hw.gpu.xid.errors/31":                           1,
	}, valuesOf(s.Devices[0].Values), 1e-9)

	require.Len(t, s.Devices[0].Processes, 1)
	process := s.Devices[0].Processes[0]
	assert.Equal(t, uint32(1), process.PID)
	assert.InDeltaMapValues(t, map[string]float64{
		"process.gpu.memory.usage/":       256,
		"process.gpu.utilization/general": 0.6,
	}, valuesOf(process.Values), 1e-9)
}

// The second GPU of the fixture is in MIG mode with one MIG device.
func TestSampleMIGDeviceFromFixtureLibrary(t *testing.T) {
	lib, err := openLibrary(fixtureDriverRoot(t))
	require.NoError(t, err)
	require.NoError(t, lib.check("initializing NVML", lib.Init()))
	defer lib.Shutdown()

	c, err := newCollector(lib)
	require.NoError(t, err)

	s := c.sample()
	require.Len(t, s.Devices, 3)
	parent, mig := s.Devices[1], s.Devices[2]

	assert.Equal(t, "GPU-fixture-mig", parent.UUID)
	assert.Empty(t, parent.Parent)
	assert.Empty(t, parent.Processes)
	parentValues := valuesOf(parent.Values)
	assert.NotContains(t, parentValues, "hw.gpu.utilization/general")
	assert.NotContains(t, parentValues, "hw.gpu.xid.errors/43")
	assert.NotContains(t, parentValues, "hw.status/ok")
	assert.InDelta(t, 125, parentValues["hw.power/"], 1e-9)

	assert.Equal(t, "MIG-fixture", mig.UUID)
	assert.Equal(t, "GPU-fixture-mig", mig.Parent)
	assert.Equal(t, "Fixture GPU MIG 1g.10gb", mig.Name)
	assert.InDeltaMapValues(t, map[string]float64{
		"hw.gpu.memory.limit/":       1024,
		"hw.gpu.memory.usage/":       128,
		"hw.gpu.memory.reserved/":    0,
		"hw.gpu.memory.utilization/": 0.125,
		"hw.gpu.xid.errors/43":       1,
	}, valuesOf(mig.Values), 1e-9)

	require.Len(t, mig.Processes, 1)
	assert.Equal(t, uint32(1), mig.Processes[0].PID)
	assert.InDeltaMapValues(t, map[string]float64{
		"process.gpu.memory.usage/": 128,
	}, valuesOf(mig.Processes[0].Values), 1e-9)
}

// Drivers older than the newer memory call report the memory through the older one.
func TestSampleMemoryFromFixtureLibraryWithoutV2(t *testing.T) {
	lib, err := openLibrary(fixtureDriverRoot(t))
	require.NoError(t, err)
	require.NoError(t, lib.check("initializing NVML", lib.Init()))
	defer lib.Shutdown()

	lib.MemoryInfoV2 = func(uintptr, *nvmlMemoryV2) int32 { return nvmlNotSupported }

	c, err := newCollector(lib)
	require.NoError(t, err)

	s := c.sample()
	require.Len(t, s.Devices, 3)
	values := valuesOf(s.Devices[0].Values)
	assert.InDelta(t, 4096, values["hw.gpu.memory.limit/"], 1e-9)
	assert.InDelta(t, 1536, values["hw.gpu.memory.usage/"], 1e-9)
	assert.NotContains(t, values, "hw.gpu.memory.reserved/")
}

func TestFixtureLibraryInitFailure(t *testing.T) {
	lib, err := openLibrary(fixtureDriverRoot(t))
	require.NoError(t, err)

	t.Setenv("OBI_NVML_FIXTURE_FAIL_INIT", "1")
	require.ErrorContains(t, lib.check("initializing NVML", lib.Init()), "fixture error")
}

func TestOpenLibraryWithoutLibrary(t *testing.T) {
	_, err := openLibrary(t.TempDir())
	require.ErrorIs(t, err, errNoLibrary)
}
