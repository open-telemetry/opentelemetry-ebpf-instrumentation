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
			results <- saveMeasurement(path, m, &measurementCacheEntry{key: m.Compiler.CompilerCommit, digest: "measured"})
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
	require.NoError(t, saveMeasurement(path, measured, &measurementCacheEntry{key: "existing", digest: "digest"}))
	before, err := os.ReadFile(path)
	require.NoError(t, err)
	measured.Types[0].Fields["buffer"]++
	require.ErrorContains(t, saveMeasurement(path, measured, &measurementCacheEntry{key: "new", digest: "digest"}), "conflicting offsets")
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
	c := fixtureCase{Name: "rustls-0.23.47", Library: "rustls", Version: "0.23.47"}
	opts := options{output: path}
	require.NoError(t, builder.measure(t.Context(), fixtureBuild{c, "1.100.0", amd64Target, "unused"}, opts, "existing", "digest"))
	opts.force = true
	require.ErrorContains(t, builder.measure(t.Context(), fixtureBuild{c, "1.100.0", amd64Target, "unused"}, opts, "existing", "digest"), "cargo")
}

func TestBuildDirectoryCanContainDatabase(t *testing.T) {
	work := t.TempDir()
	measured, err := rustabi.Inspect("../../internal/rustabi/testdata/rustls/rustls.elf")
	require.NoError(t, err)
	result := make(chan error, 1)
	go func() {
		result <- withBuildLock(work, func() error {
			return saveMeasurement(filepath.Join(work, "offsets.json"), measured, nil)
		})
	}()
	select {
	case err := <-result:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("build and database locks must not deadlock when output is in the work directory")
	}
}

func TestPruneRemovesObsoleteTypeRecords(t *testing.T) {
	builder := cargoBuilder{root: t.TempDir()}
	path := filepath.Join(builder.root, "offsets.json")
	active := map[string]bool{
		"1.100.0/" + amd64Target + "/rustls-0.23.47": true,
		"1.100.0/" + arm64Target + "/rustls-0.23.47": true,
		"1.97.0/" + amd64Target + "/rustls-0.20.0":   true,
	}
	profiles := []rustabi.Profile{
		{Arch: "amd64", Rustc: "1.100.0", CompilerCommit: "current"},
		{Arch: "arm64", Rustc: "1.100.0", CompilerCommit: "current"},
		{Arch: "amd64", Rustc: "1.97.0"},
		{Arch: "amd64", Rustc: "1.96.0", CompilerCommit: "old"},
	}
	database := rustabi.Database{Profiles: slices.Clone(profiles), Measurements: map[string]string{}}
	expectedMeasurements := map[string]string{}
	for key := range active {
		database.Measurements[key] = "current digest"
		expectedMeasurements[key] = "current digest"
	}
	database.Measurements["1.96.0/"+amd64Target+"/rustls-0.23.47"] = "old compiler"
	database.Measurements["1.100.0/"+amd64Target+"/rustls-0.19.0"] = "old library"
	var expectedTypes []rustabi.TypeOffsets
	for _, tc := range []struct {
		arch, compiler, version string
		keep                    bool
	}{
		{"amd64", "1.100.0", "0.23.47", true},
		{"arm64", "1.100.0", "0.23.47", true},
		{"amd64", "1.97.0", "0.20.0", true},
		{"amd64", "1.96.0", "0.23.47", false},
		{"amd64", "1.100.0", "0.19.0", false},
		{"arm64", "1.97.0", "0.20.0", false},
		{"riscv64", "1.100.0", "0.23.47", false},
	} {
		for _, name := range []string{"reader", "common"} {
			record := rustabi.TypeOffsets{
				Arch: tc.arch, Rustc: tc.compiler, Library: "rustls", Version: tc.version,
				Type: name, Fields: map[string]uint32{"buffer": 8},
			}
			database.Types = append(database.Types, record)
			if tc.keep {
				expectedTypes = append(expectedTypes, record)
			}
		}
	}
	require.NoError(t, database.Write(path))
	snapshotPath := filepath.Join(builder.root, dependenciesPath)
	snapshots := map[string]dependencySnapshot{
		"rustls-0.23.47": {Manifest: "current manifest", Lock: []string{"current dependencies"}},
		"rustls-0.20.0":  {Manifest: "oldest supported manifest", Lock: []string{"supported dependencies"}},
		"rustls-0.19.0":  {Manifest: "obsolete manifest", Lock: []string{"obsolete dependencies"}},
	}
	require.NoError(t, writeJSON(snapshotPath, snapshots))
	cases := []fixtureCase{
		{Name: "rustls-0.23.47", Library: "rustls", Version: "0.23.47"},
		{Name: "rustls-0.20.0", Library: "rustls", Version: "0.20.0"},
	}

	require.NoError(t, builder.prune(path, active, cases))

	database, err := rustabi.Load(path)
	require.NoError(t, err)
	require.ElementsMatch(t, expectedTypes, database.Types)
	require.ElementsMatch(t, profiles, database.Profiles)
	require.Equal(t, expectedMeasurements, database.Measurements)
	var remainingSnapshots map[string]dependencySnapshot
	require.NoError(t, readJSON(snapshotPath, &remainingSnapshots))
	delete(snapshots, "rustls-0.19.0")
	require.Equal(t, snapshots, remainingSnapshots)
}
