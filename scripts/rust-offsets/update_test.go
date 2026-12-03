// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/internal/rustabi"
)

func TestConcurrentMeasurementsPreserveCompilerSupport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "offsets.json")
	compilerOnly := rustabi.Profile{Arch: "arm64", Rustc: "1.97.1"}
	database := rustabi.Database{Profiles: []rustabi.Profile{compilerOnly}}
	require.NoError(t, database.Write(path))
	measured, err := rustabi.Inspect("../../internal/rustabi/testdata/rustls/rustls.elf")
	require.NoError(t, err)
	const writers = 12
	results := make(chan error, writers)
	for i := range writers {
		go func() {
			m := measured
			m.Compiler.CompilerCommit = fmt.Sprintf("compiler-%d", i)
			m.Types = slices.Clone(m.Types)
			for j := range m.Types {
				m.Types[j].CompilerCommit = m.Compiler.CompilerCommit
			}
			results <- saveMeasurement(path, m, m.Compiler.CompilerCommit, "measured")
		}()
	}
	for range writers {
		require.NoError(t, <-results)
	}
	database, err = rustabi.Load(path)
	require.NoError(t, err)
	require.Contains(t, database.Profiles, compilerOnly)
	require.Len(t, database.Profiles, writers+1)
	require.Len(t, database.Types, writers*len(measured.Types))
	require.Len(t, database.Measurements, writers)
}

func TestFailedMeasurementPreservesDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "offsets.json")
	measured, err := rustabi.Inspect("../../internal/rustabi/testdata/rustls/rustls.elf")
	require.NoError(t, err)
	require.NoError(t, saveMeasurement(path, measured, "existing", "digest"))
	before, err := os.ReadFile(path)
	require.NoError(t, err)
	measured.Types[0].Fields["buffer"]++
	require.ErrorContains(t, saveMeasurement(path, measured, "new", "digest"), "conflicting offsets")
	after, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, before, after)
	require.Error(t, run(t.Context(), []string{"-binary", "missing.elf", "-output", path}, io.Discard, io.Discard))
	after, err = os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, before, after)
}

func TestCachedMeasurementSkipsCargoUnlessForced(t *testing.T) {
	builder := testBuilder(t)
	fakeCargo(t, "exit 11\n")
	path := filepath.Join(t.TempDir(), "offsets.json")
	database := rustabi.Database{Measurements: map[string]string{"existing": "digest"}}
	require.NoError(t, database.Write(path))
	c := fixtureCase{Name: "http-1.5.0", Library: "http", Version: "1.5.0"}
	opts := options{output: path}
	require.NoError(t, builder.measure(t.Context(), c, "1.100.0", amd64Target, "unused", opts, "existing", "digest"))
	opts.force = true
	require.ErrorContains(t, builder.measure(t.Context(), c, "1.100.0", amd64Target, "unused", opts, "existing", "digest"), "cargo")
}

func TestBuildDirectoryCanContainDatabase(t *testing.T) {
	work := t.TempDir()
	measured, err := rustabi.Inspect("../../internal/rustabi/testdata/rustls/rustls.elf")
	require.NoError(t, err)
	result := make(chan error, 1)
	go func() {
		result <- withBuildLock(work, func() error {
			return saveMeasurement(filepath.Join(work, "offsets.json"), measured, "", "")
		})
	}()
	select {
	case err := <-result:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("build and database locks must not deadlock when output is in the work directory")
	}
}
