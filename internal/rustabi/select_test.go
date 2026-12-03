// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package rustabi

import (
	"maps"
	"testing"

	"github.com/stretchr/testify/require"
)

func measuredDatabase(t *testing.T) (Database, Build) {
	t.Helper()
	measured, err := Inspect("testdata/rustls/rustls.elf")
	require.NoError(t, err)
	var database Database
	require.NoError(t, database.Add(measured))
	return database, Build{Arch: measured.Compiler.Arch, Rustc: measured.Compiler.Rustc, Crates: CrateVersions{"rustls": {"0.23.47"}}}
}

func TestSelectRustlsIndependentOfHTTPStack(t *testing.T) {
	database, build := measuredDatabase(t)
	build.Crates["tokio"] = []string{"9.0.0"}
	build.Crates["http"] = []string{"9.0.0"}
	build.Crates["hyper"] = []string{"9.0.0"}
	build.Crates["bytes"] = []string{"9.0.0"}
	config, err := SelectLayouts(build, database)
	require.NoError(t, err)
	require.Equal(t, &Layouts{ReaderBuffer: 0, TLSCommon: 0, TLSPlaintext: 80, TLSSendable: 136, TLSDecrypter: 32, TLSEncrypter: 16, TLSDeframerPointer: 8, TLSDeframerUsed: 24, Rustls: 1, TLSExternalDeframer: 1}, config)
}

func TestMissingOffsetsPreserveCompilerSupport(t *testing.T) {
	database, build := measuredDatabase(t)
	for _, change := range []func(*Database, *Build){
		func(d *Database, _ *Build) { d.Types = nil },
		func(_ *Database, b *Build) { b.Crates = CrateVersions{"rustls": {"9.0.0"}} },
		func(_ *Database, b *Build) { b.Rustc = "1.100.999" },
		func(_ *Database, b *Build) { b.CompilerCommit = "other" },
	} {
		d, b := database, build
		change(&d, &b)
		config, err := SelectLayouts(b, d)
		require.Error(t, err)
		require.Equal(t, &Layouts{}, config)
		require.NoError(t, d.CheckCompiler(b))
	}
	build.Rustc = "1.96.0"
	config, err := SelectLayouts(build, database)
	require.ErrorIs(t, err, ErrUnsupportedCompiler)
	require.Nil(t, config)
}

func TestSelectMultipleRustlsVersionsMustAgree(t *testing.T) {
	database, build := measuredDatabase(t)
	for _, r := range database.Types {
		r.Version = "0.23.48"
		r.Fields = maps.Clone(r.Fields)
		database.Types = append(database.Types, r)
	}
	build.Crates["rustls"] = []string{"0.23.47", "0.23.48"}
	config, err := SelectLayouts(build, database)
	require.NoError(t, err)
	require.EqualValues(t, 1, config.Rustls)
	database.Types[len(database.Types)-1].Fields["used"]++
	config, err = SelectLayouts(build, database)
	require.ErrorContains(t, err, "conflicting recorded offsets")
	require.Zero(t, config.Rustls)
}

func TestSelectRejectsInvalidFields(t *testing.T) {
	for _, change := range []func(map[string]uint32){
		func(fields map[string]uint32) { delete(fields, "buffer") },
		func(fields map[string]uint32) { fields["buffer"] = maxRustFieldOffset },
	} {
		database, build := measuredDatabase(t)
		for _, record := range database.Types {
			if record.Type == readerType {
				change(record.Fields)
			}
		}
		config, err := SelectLayouts(build, database)
		require.ErrorContains(t, err, "missing or invalid recorded")
		require.Zero(t, config.Rustls)
	}
}

func TestCompilerOnlyTrackingNeedsNoLibraryOffsets(t *testing.T) {
	database := Database{Profiles: []Profile{{Arch: "amd64", Rustc: "1.99.1"}}}
	config, err := SelectLayouts(Build{Arch: "amd64", Rustc: "1.99.0"}, database)
	require.NoError(t, err)
	require.Equal(t, &Layouts{}, config)
}

func TestRecordedRustlsPatchCoverage(t *testing.T) {
	database, err := Load("../../pkg/internal/ebpf/generictracer/rust_offsets.json")
	require.NoError(t, err)
	for _, arch := range []string{"amd64", "arm64"} {
		for _, compiler := range []string{"1.100.0", "1.100.1"} {
			for _, version := range []string{"0.23.46", "0.23.47"} {
				t.Run(arch+"/"+compiler+"/"+version, func(t *testing.T) {
					build := Build{Arch: arch, Rustc: compiler, Crates: CrateVersions{"rustls": {version}}}
					config, err := SelectLayouts(build, database)
					require.NoError(t, err)
					require.EqualValues(t, 1, config.Rustls)
				})
			}
		}
	}
}

func TestRecordedRustlsPatchLayoutChanges(t *testing.T) {
	database, err := Load("../../pkg/internal/ebpf/generictracer/rust_offsets.json")
	require.NoError(t, err)
	for _, arch := range []string{"amd64", "arm64"} {
		for _, tc := range []struct {
			version   string
			external  uint8
			plaintext uint32
		}{{"0.22.0", 0, 72}, {"0.22.1", 1, 72}, {"0.23.0", 1, 72}, {"0.23.47", 1, 80}} {
			t.Run(arch+"/"+tc.version, func(t *testing.T) {
				build := Build{Arch: arch, Rustc: "1.100.0", Crates: CrateVersions{"rustls": {tc.version}}}
				config, err := SelectLayouts(build, database)
				require.NoError(t, err)
				require.Equal(t, tc.external, config.TLSExternalDeframer)
				require.Equal(t, tc.plaintext, config.TLSPlaintext)
			})
		}
	}
}
