// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package rustabi

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
)

func measuredDatabase(t *testing.T) (Database, Build) {
	t.Helper()
	measured, err := Inspect("testdata/rustls/rustls.elf")
	require.NoError(t, err)
	var database Database
	addFeatureVariants(t, &database, measured)
	return database, Build{Arch: measured.Compiler.Arch, Rustc: measured.Compiler.Rustc, Crates: CrateVersions{"rustls": {fixtureRustlsVersion}}}
}

func TestSelectRustlsIndependentOfHTTPStack(t *testing.T) {
	database, build := measuredDatabase(t)
	build.Crates["tokio"] = []string{"9.0.0"}
	build.Crates["http"] = []string{"9.0.0"}
	build.Crates["hyper"] = []string{"9.0.0"}
	build.Crates["bytes"] = []string{"9.0.0"}
	config, err := SelectRustlsLayouts(build, database)
	require.NoError(t, err)
	require.Equal(t, &Layouts{ReaderBuffer: 0, TLSCommon: 0, TLSPlaintext: 80, TLSSendable: 136, TLSDecrypter: 32, TLSEncrypter: 16, TLSDeframerPointer: 8, TLSDeframerUsed: 24, RustlsEnabled: 1, TLSExternalDeframer: 1}, config)
}

func TestMissingOffsetsPreserveCompilerSupport(t *testing.T) {
	database, build := measuredDatabase(t)
	for _, change := range []func(*Database, *Build){
		func(d *Database, _ *Build) { d.Types = nil },
		func(_ *Database, b *Build) { b.Crates = CrateVersions{"rustls": {"9.0.0"}} },
	} {
		d, b := database, build
		change(&d, &b)
		config, err := SelectRustlsLayouts(b, d)
		require.Error(t, err)
		require.Equal(t, &Layouts{}, config)
		require.NoError(t, d.CheckCompiler(b))
	}
	build.Rustc = "1.96.0"
	config, err := SelectRustlsLayouts(build, database)
	require.ErrorIs(t, err, ErrUnsupportedCompiler)
	require.Nil(t, config)
}

func addFeatureVariants(t *testing.T, database *Database, measured Measurement) {
	t.Helper()
	for _, variant := range RustlsFeatureVariants(measured.Types[0].Version) {
		measured.Variant = variant
		require.NoError(t, database.Add(measured))
	}
}

func TestSelectMultipleRustlsVersionsMustAgree(t *testing.T) {
	for _, conflict := range []bool{false, true} {
		database, build := measuredDatabase(t)
		other, err := Inspect("testdata/rustls/rustls.elf")
		require.NoError(t, err)
		for i := range other.Types {
			other.Types[i].Version = "0.23.47"
			if conflict && other.Types[i].Type == deframerType {
				other.Types[i].Fields["used"]++
			}
		}
		addFeatureVariants(t, &database, other)
		build.Crates["rustls"] = []string{"0.23.47", fixtureRustlsVersion}
		config, err := SelectRustlsLayouts(build, database)
		if conflict {
			require.ErrorContains(t, err, "conflicting recorded offsets")
			require.Zero(t, config.RustlsEnabled)
		} else {
			require.NoError(t, err)
			require.EqualValues(t, 1, config.RustlsEnabled)
		}
	}
}

func TestSelectRequiresCompleteUnambiguousFeatureCoverage(t *testing.T) {
	measured, err := Inspect("testdata/rustls/rustls.elf")
	require.NoError(t, err)
	build := Build{Arch: measured.Compiler.Arch, Rustc: measured.Compiler.Rustc, Crates: CrateVersions{"rustls": {fixtureRustlsVersion}}}
	var database Database
	measured.Variant = "minimal"
	require.NoError(t, database.Add(measured))
	config, err := SelectRustlsLayouts(build, database)
	require.ErrorContains(t, err, `variant "tls12"`)
	require.Zero(t, config.RustlsEnabled)
	measured.Variant = "tls12"
	for i := range measured.Types {
		if measured.Types[i].Type == commonType {
			measured.Types[i].Fields["encrypter"] += rustWordSize
		}
	}
	require.NoError(t, database.Add(measured))
	config, err = SelectRustlsLayouts(build, database)
	require.ErrorIs(t, err, ErrAmbiguousRustlsFeatures)
	require.Zero(t, config.RustlsEnabled)
	require.NoError(t, database.CheckCompiler(build))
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
		config, err := SelectRustlsLayouts(build, database)
		require.ErrorContains(t, err, "missing or invalid recorded")
		require.Zero(t, config.RustlsEnabled)
	}
}

func TestCompilerOnlyTrackingNeedsNoLibraryOffsets(t *testing.T) {
	database := Database{Profiles: []Profile{{Arch: "amd64", Rustc: "1.99.1"}}}
	config, err := SelectRustlsLayouts(Build{Arch: "amd64", Rustc: "1.99.0"}, database)
	require.NoError(t, err)
	require.Equal(t, &Layouts{}, config)
}

const (
	recordedOffsetsPath  = "../../pkg/internal/ebpf/generictracer/rust_offsets.json"
	recordedVersionsPath = "../../configs/offsets/rust_versions.json"
)

// recordedReleases reads the measured window, which moves with every offset update.
func recordedReleases(t *testing.T) (Database, []string, []string) {
	t.Helper()
	database, err := Load(recordedOffsetsPath)
	require.NoError(t, err)

	data, err := os.ReadFile(recordedVersionsPath)
	require.NoError(t, err)

	var versions struct {
		Toolchains []string `json:"toolchains"`
		Rustls     []string `json:"rustls"`
	}
	require.NoError(t, json.Unmarshal(data, &versions))
	require.NotEmpty(t, versions.Toolchains)
	require.NotEmpty(t, versions.Rustls)

	return database, versions.Toolchains, versions.Rustls
}

func TestRecordedRustlsPatchCoverage(t *testing.T) {
	database, compilers, releases := recordedReleases(t)
	compilers = append(compilers, "1.97.0", "1.98.0", "1.99.0", "1.100.999")
	for _, arch := range []string{"amd64", "arm64"} {
		for _, compiler := range compilers {
			for _, version := range releases {
				build := Build{Arch: arch, Rustc: compiler, Crates: CrateVersions{"rustls": {version}}}
				for _, variant := range RustlsFeatureVariants(version) {
					for _, spec := range rustlsTypes([]string{version}) {
						_, err := selectVariantType(build, database, spec, version, variant)
						require.NoError(t, err, "%s/%s/%s/%s", arch, compiler, version, variant)
					}
				}
				config, err := SelectRustlsLayouts(build, database)
				if err != nil {
					require.ErrorIs(t, err, ErrAmbiguousRustlsFeatures)
					require.Zero(t, config.RustlsEnabled)
					continue
				}
				require.EqualValues(t, 1, config.RustlsEnabled, "%s/%s/%s", arch, compiler, version)
				require.Equal(t, usesExternalDeframer(version), config.TLSExternalDeframer == 1, "%s/%s/%s", arch, compiler, version)
			}
		}
	}
}

// Known layout changes inside a Rustls minor; versions that leave the measured window are skipped.
func TestRecordedRustlsPatchLayoutChanges(t *testing.T) {
	database, compilers, releases := recordedReleases(t)
	compiler := compilers[len(compilers)-1]
	for _, arch := range []string{"amd64", "arm64"} {
		for _, tc := range []struct {
			version   string
			external  uint8
			plaintext uint32
		}{{"0.22.0", 0, 72}, {"0.22.1", 1, 72}, {"0.23.0", 1, 72}, {"0.23.47", 1, 80}} {
			t.Run(arch+"/"+tc.version, func(t *testing.T) {
				if !slices.Contains(releases, tc.version) {
					t.Skipf("rustls %s is outside the measured window", tc.version)
				}

				build := Build{Arch: arch, Rustc: compiler, Crates: CrateVersions{"rustls": {tc.version}}}
				record, err := selectVariantType(build, database, commonMeasurement, tc.version, "minimal")
				require.NoError(t, err)
				require.Equal(t, tc.external != 0, usesExternalDeframer(tc.version))
				require.Equal(t, tc.plaintext, record.Fields["plaintext"])
			})
		}
	}
}

func TestEmbeddedDatabaseContainsOnlyUniqueLayouts(t *testing.T) {
	data, err := os.ReadFile(recordedOffsetsPath)
	require.NoError(t, err)
	var fields map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(data, &fields))
	require.NotContains(t, fields, "measurements")
	database, err := Load(recordedOffsetsPath)
	require.NoError(t, err)
	seen := map[string]bool{}
	for _, layout := range database.Types {
		encoded, err := json.Marshal(layout)
		require.NoError(t, err)
		require.False(t, seen[string(encoded)], "duplicate embedded layout: %s", encoded)
		seen[string(encoded)] = true
	}
}

func TestSelectRustlsOffsetsIndependentOfCompiler(t *testing.T) {
	database, build := measuredDatabase(t)
	expected, err := SelectRustlsLayouts(build, database)
	require.NoError(t, err)
	for _, version := range []string{"1.97.0", "1.98.0", "1.99.0", "1.100.999", "1.101.0"} {
		build.Rustc, build.CompilerCommit = version, "unmeasured compiler"
		actual, err := SelectRustlsLayouts(build, database)
		require.NoError(t, err, version)
		require.Equal(t, expected, actual)
	}
}

func TestHasRustlsOffsetsChecksRecordedMeasurement(t *testing.T) {
	measured, err := Inspect("testdata/rustls/rustls.elf")
	require.NoError(t, err)
	measured.Variant = "minimal"
	var database Database
	require.NoError(t, database.Add(measured))
	require.True(t, database.HasRustlsOffsets("amd64", fixtureRustlsVersion, "minimal"))
	require.False(t, database.HasRustlsOffsets("arm64", fixtureRustlsVersion, "minimal"))
	require.False(t, database.HasRustlsOffsets("amd64", "0.23.47", "minimal"))
	require.False(t, database.HasRustlsOffsets("amd64", fixtureRustlsVersion, "tls12"))

	for _, fieldMissing := range []bool{false, true} {
		t.Run(fmt.Sprintf("missing_field=%t", fieldMissing), func(t *testing.T) {
			measured, err := Inspect("testdata/rustls/rustls.elf")
			require.NoError(t, err)
			measured.Variant = "minimal"
			if fieldMissing {
				delete(measured.Types[0].Fields, "buffer")
			} else {
				measured.Types = measured.Types[1:]
			}
			var database Database
			addFeatureVariants(t, &database, measured)
			require.True(t, database.HasRustlsOffsets("amd64", fixtureRustlsVersion, "minimal"))
			build := Build{Arch: measured.Compiler.Arch, Rustc: measured.Compiler.Rustc, Crates: CrateVersions{"rustls": {fixtureRustlsVersion}}}
			layouts, err := SelectRustlsLayouts(build, database)
			require.ErrorContains(t, err, readerType)
			require.Zero(t, layouts.RustlsEnabled)
		})
	}
	compilerOnly := Database{Profiles: database.Profiles}
	require.False(t, compilerOnly.HasRustlsOffsets("amd64", fixtureRustlsVersion, "minimal"))
}
