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
	require.Len(t, s.Devices, 1)
	assert.Equal(t, "GPU-fixture", s.Devices[0].UUID)
	assert.Equal(t, "Fixture GPU", s.Devices[0].Name)

	// The values of the functions that the library lacks, and of the one that
	// reports that the GPU does not support it, are omitted.
	assert.InDeltaMapValues(t, map[string]float64{
		"hw.gpu.utilization/general":            0.42,
		"hw.gpu.memory.controller.utilization/": 0.17,
		"hw.gpu.memory.limit/":                  4096,
		"hw.gpu.memory.usage/":                  1024,
		"hw.gpu.memory.utilization/":            0.25,
		"hw.power/":                             125,
		"hw.power.limit/max":                    250,
		"hw.gpu.speed/graphics":                 1000e6,
		"hw.gpu.speed/sm":                       1001e6,
		"hw.gpu.speed/memory":                   1002e6,
		"hw.status/ok":                          1,
		"hw.status/predicted_failure":           0,
		"hw.status/failed":                      0,
	}, valuesOf(s.Devices[0].Values), 1e-9)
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
