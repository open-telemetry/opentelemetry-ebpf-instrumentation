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
		Types:    []TypeOffsets{{Arch: "amd64", Rustc: "1.100.0", CompilerCommit: "compiler", Library: "rustls", Version: "0.23.47", Type: readerType, Fields: map[string]uint32{"buffer": 0}}},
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

func TestDatabaseMergesUnknownCompilerCommit(t *testing.T) {
	for _, tc := range []struct {
		name, first, second, want string
	}{
		{"unknown then known", "", "compiler", "compiler"},
		{"known then unknown", "compiler", "", "compiler"},
		{"both unknown", "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var database Database
			for _, commit := range []string{tc.first, tc.second} {
				m := sampleMeasurement()
				m.Compiler.CompilerCommit = commit
				m.Types[0].CompilerCommit = commit
				require.NoError(t, database.Add(m))
			}
			want := sampleMeasurement()
			want.Compiler.CompilerCommit = tc.want
			want.Types[0].CompilerCommit = tc.want
			require.Equal(t, []Profile{want.Compiler}, database.Profiles)
			require.Equal(t, want.Types, database.Types)
			for _, commit := range []string{tc.first, tc.second} {
				build := Build{Arch: "amd64", Rustc: "1.100.0", CompilerCommit: commit, Crates: CrateVersions{"rustls": {"0.23.47"}}}
				selected, err := selectType(build, database, readerMeasurement)
				require.NoError(t, err)
				require.Equal(t, want.Types[0], selected)
			}
		})
	}
}

func TestDatabaseRejectsConflictingMeasurements(t *testing.T) {
	for _, commits := range [][2]string{{"compiler", "compiler"}, {"", "compiler"}, {"compiler", ""}} {
		for _, change := range []func(*TypeOffsets){
			func(r *TypeOffsets) { r.Fields["buffer"]++ },
		} {
			var database Database
			first := sampleMeasurement()
			first.Compiler.CompilerCommit, first.Types[0].CompilerCommit = commits[0], commits[0]
			require.NoError(t, database.Add(first))
			before := database
			before.Profiles = slices.Clone(database.Profiles)
			before.Types = slices.Clone(database.Types)
			conflicting := sampleMeasurement()
			conflicting.Compiler.CompilerCommit, conflicting.Types[0].CompilerCommit = commits[1], commits[1]
			change(&conflicting.Types[0])
			additional := conflicting.Types[0]
			additional.Version = "1.13.0"
			matching := sampleMeasurement().Types[0]
			matching.CompilerCommit = commits[1]
			conflicting.Types = append([]TypeOffsets{additional, matching}, conflicting.Types...)
			require.ErrorContains(t, database.Add(conflicting), "conflicting offsets")
			require.Equal(t, before, database, "failed measurement must not add any records or fill in commits")
		}
	}
}

func TestDatabaseChecksEveryOverlappingCompilerCommit(t *testing.T) {
	for _, commits := range [][]string{{"first", "second"}, {"second", "first"}} {
		var database Database
		for _, commit := range commits {
			m := sampleMeasurement()
			m.Compiler.CompilerCommit, m.Types[0].CompilerCommit = commit, commit
			if commit == "second" {
				m.Types[0].Fields["buffer"] = 8
			}
			require.NoError(t, database.Add(m))
		}
		before := database
		before.Profiles = slices.Clone(database.Profiles)
		before.Types = slices.Clone(database.Types)
		unknown := sampleMeasurement()
		unknown.Compiler.CompilerCommit, unknown.Types[0].CompilerCommit = "", ""
		require.ErrorContains(t, database.Add(unknown), "conflicting offsets")
		require.Equal(t, before, database)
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
	for _, commit := range []string{"", "first", "second", "first", ""} {
		m := sampleMeasurement()
		m.Compiler.CompilerCommit = commit
		m.Types[0].CompilerCommit = commit
		require.NoError(t, database.Add(m))
	}
	path := filepath.Join(t.TempDir(), "offsets.json")
	require.NoError(t, database.Write(path))
	reloaded, err := Load(path)
	require.NoError(t, err)
	require.Len(t, reloaded.Profiles, 2)
	require.Len(t, reloaded.Types, 2)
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
