// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package rustabi

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
)

func sampleMeasurement() Measurement {
	return Measurement{
		Compiler: Profile{Arch: "amd64", Rustc: "1.100.0", CompilerCommit: "compiler"},
		Types:    []TypeOffsets{{Arch: "amd64", Rustc: "1.100.0", CompilerCommit: "compiler", Library: "bytes", Version: "1.12.1", Type: bytesType, Size: 32, Fields: map[string]uint32{"ptr": 8, "len": 16}}},
	}
}

func TestDatabaseRoundTripFromCompilerOnlyJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rust-offsets.json")
	require.NoError(t, os.WriteFile(path, []byte(`{"profiles":[{"Arch":"arm64","Rustc":"1.97.1","CompilerCommit":"older"}]}`), 0o600))
	database, err := Load(path)
	require.NoError(t, err)
	require.NoError(t, database.Add(sampleMeasurement()))
	require.NoError(t, database.Write(path))
	reloaded, err := Load(path)
	require.NoError(t, err)
	require.Equal(t, database, reloaded)
	require.NoError(t, reloaded.CheckCompiler(Build{Arch: "arm64", Rustc: "1.97.0"}))
	require.Len(t, reloaded.Profiles, 2)
}

func TestDatabaseDeduplicatesTypeMeasurements(t *testing.T) {
	var database Database
	first := sampleMeasurement()
	require.NoError(t, database.Add(first))
	require.NoError(t, database.Add(first))
	require.Len(t, database.Types, 1)
	second := sampleMeasurement()
	second.Types[0].Version = "1.13.0"
	require.NoError(t, database.Add(second))
	require.Len(t, database.Profiles, 1)
	require.Len(t, database.Types, 2)
}

func TestDatabaseRejectsConflictingMeasurements(t *testing.T) {
	for _, change := range []func(*TypeOffsets){
		func(r *TypeOffsets) { r.Size++ },
		func(r *TypeOffsets) { r.BytesSize++ },
		func(r *TypeOffsets) { r.Fields["ptr"]++ },
	} {
		var database Database
		require.NoError(t, database.Add(sampleMeasurement()))
		before := database
		before.Types = slices.Clone(database.Types)
		conflicting := sampleMeasurement()
		change(&conflicting.Types[0])
		additional := conflicting.Types[0]
		additional.Version = "1.13.0"
		conflicting.Types = append([]TypeOffsets{additional}, conflicting.Types...)
		require.ErrorContains(t, database.Add(conflicting), "conflicting offsets")
		require.Equal(t, before, database, "failed measurement must not add any records")
	}
}

func TestDatabaseWriteDeterministic(t *testing.T) {
	first := sampleMeasurement()
	second := sampleMeasurement()
	second.Types[0].Version = "1.13.0"
	var forward, backward Database
	for _, m := range []Measurement{first, second} {
		require.NoError(t, forward.Add(m))
	}
	for _, m := range []Measurement{second, first} {
		require.NoError(t, backward.Add(m))
	}
	dir := t.TempDir()
	a, b := filepath.Join(dir, "first.json"), filepath.Join(dir, "second.json")
	require.NoError(t, forward.Write(a))
	require.NoError(t, backward.Write(b))
	x, err := os.ReadFile(a)
	require.NoError(t, err)
	y, err := os.ReadFile(b)
	require.NoError(t, err)
	require.Equal(t, x, y)
}

func TestDatabasePreservesCompilerCommits(t *testing.T) {
	var database Database
	for _, commit := range []string{"", "first", "second", "first"} {
		m := sampleMeasurement()
		m.Compiler.CompilerCommit = commit
		m.Types[0].CompilerCommit = commit
		require.NoError(t, database.Add(m))
	}
	path := filepath.Join(t.TempDir(), "offsets.json")
	require.NoError(t, database.Write(path))
	reloaded, err := Load(path)
	require.NoError(t, err)
	require.Len(t, reloaded.Profiles, 3)
	require.Len(t, reloaded.Types, 3)
	for _, commit := range []string{"first", "second"} {
		build := Build{Arch: "amd64", CompilerCommit: commit}
		require.Equal(t, "1.100.0", reloaded.InferBuild(build).Rustc)
		require.NoError(t, reloaded.CheckCompiler(build))
	}
	require.True(t, maps.Equal(database.Types[0].Fields, reloaded.Types[0].Fields))
}

func TestDatabaseRenameFailurePreservesDestination(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rust-offsets.json")
	original := []byte("{\n  \"profiles\": []\n}\n")
	originalPath := filepath.Join(path, "keep")
	// A nonempty destination directory forces the final rename to fail.
	require.NoError(t, os.Mkdir(path, 0o700))
	require.NoError(t, os.WriteFile(originalPath, original, 0o600))

	database := Database{Profiles: []Profile{{Arch: "amd64", Rustc: "1.100.0"}}}
	err := database.Write(path)
	require.Error(t, err)
	contents, readErr := os.ReadFile(originalPath)
	require.NoError(t, readErr)
	require.Equal(t, original, contents)
	temporary, globErr := filepath.Glob(filepath.Join(dir, ".rust-offsets-*"))
	require.NoError(t, globErr)
	require.Empty(t, temporary)
}

func TestDatabasePreservesBucketBytesSize(t *testing.T) {
	measured, err := Inspect("testdata/http1/http1.elf")
	require.NoError(t, err)
	var database Database
	require.NoError(t, database.Add(measured))
	path := filepath.Join(t.TempDir(), "offsets.json")
	require.NoError(t, database.Write(path))
	reloaded, err := Load(path)
	require.NoError(t, err)
	require.Equal(t, database, reloaded)
	for _, record := range reloaded.Types {
		if record.Type == bucketType {
			require.EqualValues(t, 32, record.BytesSize)
		}
	}
}
