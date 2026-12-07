// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package rustabi

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
)

func sampleMeasurement() Measurement {
	return Measurement{
		Variant:  "minimal",
		Compiler: Profile{Arch: "amd64", Rustc: "1.100.0", CompilerCommit: "compiler"},
		Types:    []TypeOffsets{{Library: "rustls", Version: "0.23.47", Type: readerType, Fields: map[string]uint32{"buffer": 0}}},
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
	second.Types[0].Version = "0.22.4"
	require.NoError(t, database.Add(second))
	require.Len(t, database.Profiles, 1)
	require.Len(t, database.Types, 1)
	require.Equal(t, []string{"0.22.4", "0.23.47"}, database.Libraries[0].Versions)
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
				require.NoError(t, database.Add(m))
			}
			want := sampleMeasurement()
			want.Compiler.CompilerCommit = tc.want
			require.Equal(t, []Profile{want.Compiler}, database.Profiles)
			require.Equal(t, []TypeLayout{{Type: readerType, Fields: want.Types[0].Fields}}, database.Types)
			for _, commit := range []string{tc.first, tc.second} {
				build := Build{Arch: "amd64", Rustc: "1.100.0", CompilerCommit: commit, Crates: CrateVersions{"rustls": {"0.23.47"}}}
				selected, err := selectVariantType(build, database, readerMeasurement, "0.23.47", "minimal")
				require.NoError(t, err)
				require.Equal(t, TypeLayout{Type: readerType, Fields: want.Types[0].Fields}, selected)
			}
		})
	}
}

func TestDatabaseRejectsConflictingMeasurements(t *testing.T) {
	for _, commits := range [][2]string{{"compiler", "compiler"}, {"", "compiler"}, {"compiler", ""}} {
		var database Database
		first := sampleMeasurement()
		first.Compiler.CompilerCommit = commits[0]
		require.NoError(t, database.Add(first))
		before := database
		before.Profiles = slices.Clone(database.Profiles)
		before.Types = slices.Clone(database.Types)
		conflicting := sampleMeasurement()
		conflicting.Compiler.CompilerCommit = commits[1]
		conflicting.Types[0].Fields["buffer"]++
		additional := conflicting.Types[0]
		additional.Version = "0.22.4"
		matching := sampleMeasurement().Types[0]
		conflicting.Types = append([]TypeOffsets{additional, matching}, conflicting.Types...)
		require.ErrorContains(t, database.Add(conflicting), "conflicting offsets")
		require.Equal(t, before, database, "failed measurement must not add any records or fill in commits")
	}
}

func TestDatabaseRejectsCompilerDependentLayouts(t *testing.T) {
	for _, compiler := range []Profile{
		{Arch: "amd64", Rustc: "1.100.0", CompilerCommit: "different commit"},
		{Arch: "amd64", Rustc: "1.101.0", CompilerCommit: "new compiler"},
	} {
		var database Database
		first := sampleMeasurement()
		require.NoError(t, database.Add(first))
		second := sampleMeasurement()
		second.Compiler = compiler
		second.Types[0].Fields["buffer"]++
		require.ErrorContains(t, database.Add(second), "conflicting offsets")
		require.Equal(t, []Profile{first.Compiler}, database.Profiles)
	}
}

func TestDatabaseReplaceSupersedesRecordsOnItsArchitecture(t *testing.T) {
	measurement := func(arch, rustc, version, variant string) Measurement {
		m := sampleMeasurement()
		m.Compiler = Profile{Arch: arch, Rustc: rustc, CompilerCommit: arch + "-" + rustc}
		m.Variant = variant
		m.Types[0].Version = version
		return m
	}

	var database Database
	for _, compiler := range []Profile{{Arch: "amd64", Rustc: "1.99.0"}, {Arch: "amd64", Rustc: "1.100.0"}, {Arch: "arm64", Rustc: "1.100.0"}} {
		for _, version := range []string{"0.22.4", "0.23.47"} {
			require.NoError(t, database.Add(measurement(compiler.Arch, compiler.Rustc, version, "minimal")))
		}
	}
	require.NoError(t, database.Add(measurement("amd64", "1.100.0", "0.23.47", "tls12")))
	profiles := slices.Clone(database.Profiles)

	corrected := measurement("amd64", "1.101.0", "0.23.47", "minimal")
	corrected.Types[0].Fields["buffer"] = 8
	require.NoError(t, database.Replace(corrected))

	for _, tc := range []struct {
		arch, version, variant string
		buffer                 uint32
	}{
		{"amd64", "0.23.47", "minimal", 8},
		{"amd64", "0.22.4", "minimal", 0},
		{"amd64", "0.23.47", "tls12", 0},
		{"arm64", "0.23.47", "minimal", 0},
	} {
		selected, err := selectVariantType(Build{Arch: tc.arch}, database, readerMeasurement, tc.version, tc.variant)
		require.NoError(t, err, "%s %s %s", tc.arch, tc.version, tc.variant)
		require.Equal(t, map[string]uint32{"buffer": tc.buffer}, selected.Fields, "%s %s %s", tc.arch, tc.version, tc.variant)
	}
	require.Subset(t, database.Profiles, profiles, "compiler records identify executables, so replacement keeps them")
}

func TestDatabaseWriteDeterministic(t *testing.T) {
	first := sampleMeasurement()
	second := sampleMeasurement()
	second.Types[0].Version = "0.22.4"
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
		require.NoError(t, database.Add(m))
	}
	path := filepath.Join(t.TempDir(), "offsets.json")
	require.NoError(t, database.Write(path))
	reloaded, err := Load(path)
	require.NoError(t, err)
	require.Len(t, reloaded.Profiles, 2)
	require.Len(t, reloaded.Types, 1)
	require.Len(t, reloaded.Libraries[0].Builds, 2)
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

func TestSharedLayoutsPreserveArchitectureVersionPairs(t *testing.T) {
	var database Database
	first := sampleMeasurement()
	second := sampleMeasurement()
	second.Compiler.Arch = "arm64"
	second.Types[0].Version = "0.22.4"
	for _, measurement := range []Measurement{first, second} {
		require.NoError(t, database.Add(measurement))
	}
	require.Len(t, database.Types, 1)
	build := Build{Arch: "amd64", Rustc: "1.100.0"}
	_, err := selectVariantType(build, database, readerMeasurement, "0.22.4", "minimal")
	require.ErrorContains(t, err, "no recorded offsets")
	build.Arch = "arm64"
	_, err = selectVariantType(build, database, readerMeasurement, "0.23.47", "minimal")
	require.ErrorContains(t, err, "no recorded offsets")

	// Once both builds have measured both versions, they can share one index entry.
	first.Compiler.Arch = "arm64"
	second.Compiler.Arch = "amd64"
	for _, measurement := range []Measurement{first, second} {
		require.NoError(t, database.Add(measurement))
	}
	require.Len(t, database.Types, 1)
	require.Len(t, database.Libraries, 1)
	require.Len(t, database.Libraries[0].Builds, 2)
	require.Len(t, database.Libraries[0].Versions, 2)

	// A new compiler reuses offsets already measured on its architecture.
	first.Compiler.Rustc = "1.101.0"
	require.NoError(t, database.Add(first))
	build.Rustc = "1.101.0"
	_, err = selectVariantType(build, database, readerMeasurement, "0.23.47", "minimal")
	require.NoError(t, err)
	_, err = selectVariantType(build, database, readerMeasurement, "0.22.4", "minimal")
	require.NoError(t, err)
}

func TestArchitectureLayoutsRemainDistinct(t *testing.T) {
	first, second := sampleMeasurement(), sampleMeasurement()
	second.Compiler.Rustc = "1.101.0"
	second.Compiler.Arch = "arm64"
	second.Types[0].Fields["buffer"] = 16
	var database Database
	require.NoError(t, database.Add(first))
	require.NoError(t, database.Add(second))
	for _, measurement := range []Measurement{first, second} {
		build := Build{Arch: measurement.Compiler.Arch, Rustc: measurement.Compiler.Rustc}
		layout, err := selectVariantType(build, database, readerMeasurement, "0.23.47", "minimal")
		require.NoError(t, err)
		require.Equal(t, measurement.Types[0].Fields, layout.Fields)
	}
}

func TestCompactDatabaseRejectsInvalidReferences(t *testing.T) {
	for _, entry := range []LibraryOffsets{{Builds: []int{-1}}, {Types: []int{1}}} {
		database := Database{Libraries: []LibraryOffsets{entry}}
		path := filepath.Join(t.TempDir(), "offsets.json")
		require.ErrorContains(t, database.Write(path), "invalid Rust")
		require.NoError(t, WriteJSON(path, database))
		_, err := Load(path)
		require.ErrorContains(t, err, "invalid Rust")
	}
}

type countedJSONValue struct {
	value     int
	encodings *int
}

func (v countedJSONValue) MarshalJSON() ([]byte, error) {
	*v.encodings++
	return json.Marshal(v.value)
}

func TestReorderEncodesEachRecordOnce(t *testing.T) {
	encodings := 0
	values := []countedJSONValue{{2, &encodings}, {10, &encodings}, {1, &encodings}}
	sorted, indices := reorder(values)
	require.Equal(t, len(values), encodings)
	// Preserve JSON's lexical order, including numeric fields.
	require.Equal(t, []countedJSONValue{values[2], values[1], values[0]}, sorted)
	require.Equal(t, map[int]int{0: 2, 1: 1, 2: 0}, indices)
	require.Equal(t, 2, values[0].value, "reordering must not mutate the input")
}

func TestDatabaseWritePreservesGeneratedJSON(t *testing.T) {
	source := "../../pkg/internal/ebpf/generictracer/rust_offsets.json"
	expected, err := os.ReadFile(source)
	require.NoError(t, err)
	database, err := Load(source)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "offsets.json")
	require.NoError(t, database.Write(path))
	actual, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, expected, actual)
}

func BenchmarkDatabaseWrite(b *testing.B) {
	database, err := Load("../../pkg/internal/ebpf/generictracer/rust_offsets.json")
	require.NoError(b, err)
	path := filepath.Join(b.TempDir(), "offsets.json")
	require.NoError(b, database.Write(path))
	b.ReportAllocs()
	for b.Loop() {
		if err := database.Write(path); err != nil {
			b.Fatal(err)
		}
	}
}
