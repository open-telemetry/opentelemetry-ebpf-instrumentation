// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package rustabi

import (
	"bytes"
	"compress/zlib"
	"debug/elf"
	"encoding/binary"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAddPathCrateVersions(t *testing.T) {
	tests := []struct {
		name string
		data string
		want map[string][]string
	}{
		{
			name: "cargo registry and vendor paths",
			data: "/root/.cargo/registry/src/index.crates.io/rustls-0.23.47/src/lib.rs " +
				`C:\vendor\rustls-0.22.4\src\lib.rs`,
			want: map[string][]string{"rustls": {"0.23.47", "0.22.4"}},
		},
		{
			name: "bazel repository and space separated path",
			data: "external/rules_rust__crate_universe__rustls-0.21.12/src/lib.rs rustls-0.20.9/src/lib.rs",
			want: map[string][]string{"rustls": {"0.21.12", "0.20.9"}},
		},
		{
			name: "NUL-separated relative source paths",
			data: "\x01\x00rustls-0.22.4/src/lib.rs\x00rustls-0.23.0-rc.1/src/lib.rs\x00rustls-0.23.48/src/lib.rs\x00",
			want: map[string][]string{"rustls": {"0.22.4", "0.23.0-rc.1", "0.23.48"}},
		},
		{
			name: "multiple versions and duplicates",
			data: "/rustls-0.23.47/src /rustls-0.23.47/src /rustls-0.23.46/src",
			want: map[string][]string{"rustls": {"0.23.47", "0.23.46"}},
		},
		{
			name: "stable and prerelease versions",
			data: "/vendor/rustls-0.22.4/src/lib.rs /vendor/rustls-0.23.0-rc.1/src/lib.rs /vendor/rustls-0.23.0-rc.1/src/client.rs",
			want: map[string][]string{"rustls": {"0.22.4", "0.23.0-rc.1"}},
		},
		{
			name: "prerelease and build metadata in Windows and Bazel paths",
			data: `C:\vendor\rustls-0.23.0-rc.1+build.7\src\lib.rs external/rules_rust__crate_universe__rustls-0.23.47+build.2/src/lib.rs`,
			want: map[string][]string{"rustls": {"0.23.0-rc.1+build.7", "0.23.47+build.2"}},
		},
		{
			name: "invalid versions",
			data: "/rustls-0.23.0-rc.01/src /rustls-0.23.0-rc..1/src /rustls-0.23.0_bad/src /rustls-0.23.0rc1/src /rustls-0.23.0+/src /rustls-00.23.0/src",
			want: map[string][]string{},
		},
		{
			name: "tracked libraries only",
			data: "/tokio-1.48.0/src /reqwest-0.12.24/src /hyper-1.7.0/src /h2-0.4.12/src /http-1.4.0/src /bytes-1.10.1/src",
			want: map[string][]string{"hyper": {"1.7.0"}, "tokio": {"1.48.0"}},
		},
		{
			name: "untracked and incomplete paths",
			data: "/serde-1.0.228/src /rustls-0.23/src /rustls-0.23.47",
			want: map[string][]string{},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			crates := map[string][]string{}
			addPathCrateVersions(crates, []byte(test.data))
			require.Equal(t, test.want, crates)
		})
	}
}

func TestAddAuditableCrateVersions(t *testing.T) {
	tests := []struct {
		name     string
		packages []rustAuditablePackage
		initial  map[string][]string
		want     map[string][]string
		wantErr  string
	}{
		{
			name: "registry runtime packages",
			packages: []rustAuditablePackage{
				{Name: "rustls", Version: "0.23.47", Source: jsonString("crates.io"), Kind: "runtime"},
				{Name: "rustls", Version: "0.22.4", Source: jsonString("registry"), Kind: "runtime"},
				{Name: "rustls", Version: "0.21.12", Source: jsonString("crates.io")},
			},
			want: map[string][]string{"rustls": {"0.23.47", "0.22.4", "0.21.12"}},
		},
		{
			name: "tracked libraries only",
			packages: []rustAuditablePackage{
				{Name: "tokio", Version: "1.48.0", Source: jsonString("crates.io"), Kind: "runtime"},
				{Name: "reqwest", Version: "0.12.24", Source: jsonString("crates.io"), Kind: "runtime"},
				{Name: "hyper", Version: "1.7.0", Source: jsonString("crates.io"), Kind: "runtime"},
				{Name: "h2", Version: "0.4.12", Source: jsonString("crates.io"), Kind: "runtime"},
				{Name: "http", Version: "1.4.0", Source: jsonString("crates.io"), Kind: "runtime"},
				{Name: "bytes", Version: "1.10.1", Source: jsonString("crates.io"), Kind: "runtime"},
			},
			want: map[string][]string{"hyper": {"1.7.0"}, "tokio": {"1.48.0"}},
		},
		{
			name:    "non registry runtime packages",
			wantErr: "unsupported runtime source",
			packages: []rustAuditablePackage{
				{Name: "rustls", Version: "0.23.47", Source: jsonString("git"), Kind: "runtime"},
				{Name: "rustls", Version: "0.22.4", Source: jsonString("local"), Kind: "runtime"},
				{Name: "rustls", Version: "0.21.12", Source: json.RawMessage(`{"Other":"unknown"}`), Kind: "runtime"},
				{Name: "rustls", Version: "0.20.9", Source: jsonString("crates.io"), Kind: "build"},
				{Name: "serde", Version: "1.0.228", Source: jsonString("crates.io"), Kind: "runtime"},
			},
			want: map[string][]string{},
		},
		{
			name: "deduplicates packages and existing path versions",
			packages: []rustAuditablePackage{
				{Name: "rustls", Version: "0.23.47", Source: jsonString("crates.io"), Kind: "runtime"},
				{Name: "rustls", Version: "0.23.47", Source: jsonString("registry"), Kind: "runtime"},
				{Name: "rustls", Version: "0.23.46", Source: jsonString("crates.io"), Kind: "runtime"},
			},
			initial: map[string][]string{"rustls": {"0.23.47"}},
			want:    map[string][]string{"rustls": {"0.23.47", "0.23.46"}},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			data, err := json.Marshal(struct {
				Packages []rustAuditablePackage `json:"packages"`
			}{Packages: test.packages})
			require.NoError(t, err)

			crates := CrateMetadata{Versions: test.initial, SourceErrors: map[string]error{}}
			if crates.Versions == nil {
				crates.Versions = map[string][]string{}
			}
			err = addAuditableCrateVersions(crates, zlibData(t, data))
			require.NoError(t, err)
			if test.wantErr != "" {
				require.ErrorContains(t, crates.SourceErrors["rustls"], test.wantErr)
			} else {
				require.Empty(t, crates.SourceErrors)
			}
			require.Equal(t, test.want, crates.Versions)
		})
	}
}

func TestReadCompilerWithMalformedCrates(t *testing.T) {
	const commit = "0123456789abcdef0123456789abcdef01234567"
	f := testELF(t, []testELFSection{
		{Name: rustAuditableSection, Data: []byte("invalid zlib")},
		{Name: ".comment", Data: []byte("rustc version 1.99.0 (012345678)")},
		{Name: ".rodata", Data: []byte("/rustc/" + commit + "/library/core/src/lib.rs")},
	})
	build, err := ReadCompiler(f)
	require.NoError(t, err)
	require.Equal(t, Build{Arch: "amd64", Rustc: "1.99.0", CompilerCommit: commit}, build)

	// A readable compiler comment is sufficient even when source paths are unreadable.
	f.Section(".rodata").Type = elf.SHT_NOBITS
	build, err = ReadCompiler(f)
	require.NoError(t, err)
	require.Equal(t, Build{Arch: "amd64", Rustc: "1.99.0"}, build)
}

func TestReadCratesPrefersAuditableMetadata(t *testing.T) {
	for _, tc := range []struct {
		name    string
		source  json.RawMessage
		kind    string
		want    map[string][]string
		wantErr string
	}{
		{"local", jsonString("local"), "runtime", map[string][]string{}, "unsupported runtime source"},
		{"git", jsonString("git"), "runtime", map[string][]string{}, "unsupported runtime source"},
		{"unknown source", jsonString("other"), "runtime", map[string][]string{}, "unsupported runtime source"},
		{"object source", json.RawMessage(`{"Other":"unknown"}`), "runtime", map[string][]string{}, "unsupported runtime source"},
		{"build dependency", jsonString("registry"), "build", map[string][]string{}, ""},
		{"unknown dependency kind", jsonString("registry"), "unknown", map[string][]string{}, ""},
		{"runtime dependency", jsonString("registry"), "runtime", map[string][]string{"rustls": {"0.23.48"}}, ""},
		{"default runtime dependency", jsonString("crates.io"), "", map[string][]string{"rustls": {"0.23.48"}}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			paths := testELFSection{Name: ".rodata", Data: []byte("/vendor/rustls-0.23.48/src/lib.rs")}
			metadata := testELFSection{Name: rustAuditableSection, Data: zlibData(t, auditableData(t,
				rustAuditablePackage{Name: "rustls", Version: "0.23.48", Source: tc.source, Kind: tc.kind},
			))}
			for _, sections := range [][]testELFSection{{paths, metadata}, {metadata, paths}} {
				t.Run(sections[0].Name+" first", func(t *testing.T) {
					crates, err := ReadCrates(testELF(t, sections))
					require.NoError(t, err)
					if tc.wantErr != "" {
						require.ErrorContains(t, crates.SourceErrors["rustls"], tc.wantErr)
					} else {
						require.Empty(t, crates.SourceErrors)
					}
					require.Equal(t, tc.want, crates.Versions)
				})
			}
		})
	}
}

func TestReadCrates(t *testing.T) {
	tests := []struct {
		name     string
		sections []testELFSection
		want     map[string][]string
		wantErr  string
	}{
		{
			name: "without optional auditable section",
			sections: []testELFSection{
				{Name: ".comment", Data: []byte("rustc version 1.91.1 (ed61e7d7e 2025-11-07)")},
				{Name: ".rodata", Data: []byte("/cargo/registry/src/rustls-0.23.47/src/runtime.rs")},
			},
			want: map[string][]string{"rustls": {"0.23.47"}},
		},
		{
			name: "source paths retain a second prerelease dependency",
			sections: []testELFSection{
				{Name: ".rodata", Data: []byte("/vendor/rustls-0.22.4/src/lib.rs /vendor/rustls-0.23.0-rc.1/src/lib.rs")},
			},
			want: map[string][]string{"rustls": {"0.22.4", "0.23.0-rc.1"}},
		},
		{
			name: "auditable list overrides stale and unrecorded source paths",
			sections: []testELFSection{
				{Name: ".rodata", Data: []byte("/cargo/registry/src/rustls-0.23.47/src/runtime.rs /vendor/rustls-0.23.48/src/lib.rs /vendor/rustls-0.21.13/src/lib.rs")},
				{Name: rustAuditableSection, Data: zlibData(t, auditableData(t,
					rustAuditablePackage{Name: "rustls", Version: "0.23.47", Source: jsonString("crates.io"), Kind: "runtime"},
					rustAuditablePackage{Name: "rustls", Version: "0.22.4", Source: jsonString("registry"), Kind: "runtime"},
				))},
			},
			want: map[string][]string{"rustls": {"0.23.47", "0.22.4"}},
		},
		{
			name: "malformed zlib discards partial crate versions",
			sections: []testELFSection{
				{Name: ".rodata", Data: []byte("/cargo/rustls-0.23.47/src/runtime.rs")},
				{Name: rustAuditableSection, Data: []byte("not zlib")},
			},
			wantErr: "reading .dep-v0",
		},
		{
			name:     "malformed JSON data",
			sections: []testELFSection{{Name: rustAuditableSection, Data: zlibData(t, []byte("not JSON"))}},
			wantErr:  "reading .dep-v0",
		},
		{
			name: "oversized decompressed data",
			sections: []testELFSection{{
				Name: rustAuditableSection,
				Data: zlibData(t, bytes.Repeat([]byte{' '}, rustAuditableMaxBytes+1)),
			}},
			wantErr: "dependency list exceeds the size limit",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			f := testELF(t, test.sections)
			crates, err := ReadCrates(f)
			require.Equal(t, test.want, crates.Versions)
			require.Empty(t, crates.SourceErrors)
			if test.wantErr == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, test.wantErr)
			}
		})
	}
}

type testELFSection struct {
	Name string
	Data []byte
}

func testELFImage(t *testing.T, sections []testELFSection) []byte {
	t.Helper()

	var names []byte
	names = append(names, 0)
	headers := make([]elf.Section64, len(sections)+2)
	for i, section := range sections {
		headers[i+1].Name = uint32(len(names))
		names = append(names, section.Name...)
		names = append(names, 0)
	}
	shstrIndex := len(headers) - 1
	headers[shstrIndex].Name = uint32(len(names))
	names = append(names, ".shstrtab\x00"...)
	headers[shstrIndex].Type = uint32(elf.SHT_STRTAB)

	var data bytes.Buffer
	header := elf.Header64{
		Type:      uint16(elf.ET_EXEC),
		Machine:   uint16(elf.EM_X86_64),
		Version:   uint32(elf.EV_CURRENT),
		Ehsize:    uint16(binary.Size(elf.Header64{})),
		Shentsize: uint16(binary.Size(elf.Section64{})),
		Shnum:     uint16(len(headers)),
		Shstrndx:  uint16(shstrIndex),
	}
	header.Ident[0] = 0x7f
	copy(header.Ident[1:], "ELF")
	header.Ident[elf.EI_CLASS] = byte(elf.ELFCLASS64)
	header.Ident[elf.EI_DATA] = byte(elf.ELFDATA2LSB)
	header.Ident[elf.EI_VERSION] = byte(elf.EV_CURRENT)
	header.Shoff = uint64(binary.Size(header)) + uint64(len(names))
	for _, section := range sections {
		header.Shoff += uint64(len(section.Data))
	}
	require.NoError(t, binary.Write(&data, binary.LittleEndian, header))

	for i, section := range sections {
		headers[i+1].Type = uint32(elf.SHT_PROGBITS)
		headers[i+1].Off = uint64(data.Len())
		headers[i+1].Size = uint64(len(section.Data))
		data.Write(section.Data)
	}
	headers[shstrIndex].Off = uint64(data.Len())
	headers[shstrIndex].Size = uint64(len(names))
	data.Write(names)
	for _, sectionHeader := range headers {
		require.NoError(t, binary.Write(&data, binary.LittleEndian, sectionHeader))
	}

	return data.Bytes()
}

func testELF(t *testing.T, sections []testELFSection) *elf.File {
	t.Helper()
	f, err := elf.NewFile(bytes.NewReader(testELFImage(t, sections)))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, f.Close()) })
	return f
}

func auditableData(t *testing.T, packages ...rustAuditablePackage) []byte {
	t.Helper()
	data, err := json.Marshal(struct {
		Packages []rustAuditablePackage `json:"packages"`
	}{Packages: packages})
	require.NoError(t, err)
	return data
}

func jsonString(value string) json.RawMessage {
	data, _ := json.Marshal(value)
	return data
}

func zlibData(t *testing.T, data []byte) []byte {
	t.Helper()
	var compressed bytes.Buffer
	writer := zlib.NewWriter(&compressed)
	_, err := writer.Write(data)
	require.NoError(t, err)
	require.NoError(t, writer.Close())
	return compressed.Bytes()
}

func TestCheckCompiler(t *testing.T) {
	// Profiles only identify a compiler by commit; supported releases need no profile.
	db := Database{Profiles: []Profile{{Arch: "amd64", Rustc: "1.98.1", CompilerCommit: "known"}}}

	for _, build := range []Build{
		{Arch: "amd64", Rustc: "1.97.0"},
		{Arch: "amd64", Rustc: "1.99.2"},
		{Arch: "arm64", Rustc: "1.100.0"},
		{Arch: "amd64", Rustc: "1.101.0"},
		{Arch: "arm64", Rustc: "1.120.3"},
		{Arch: "amd64", Rustc: "1.101.0", CompilerCommit: "unknown"},
		{Arch: "amd64", CompilerCommit: "known"},
	} {
		require.NoError(t, db.CheckCompiler(build), "%+v", build)
	}

	for _, build := range []Build{
		{Arch: "amd64", Rustc: "1.96.9"},
		{Arch: "amd64", Rustc: "1.99.0-nightly"},
		{Arch: "amd64", Rustc: "1.101.0-beta.1"},
		{Arch: "amd64", Rustc: "not-a-version"},
		{Arch: "amd64", CompilerCommit: "unknown"},
		{Arch: "arm64", CompilerCommit: "known"},
	} {
		require.ErrorIs(t, db.CheckCompiler(build), ErrUnsupportedCompiler, "%+v", build)
	}
}

func TestMixedRustlsSourcesCannotSelectRegistryOffsets(t *testing.T) {
	for _, tc := range []struct {
		name    string
		source  json.RawMessage
		kind    string
		library string
		reject  bool
	}{
		{"git runtime", jsonString("git"), "runtime", "rustls", true},
		{"local runtime", jsonString("local"), "runtime", "rustls", true},
		{"unknown source", jsonString("other"), "runtime", "rustls", true},
		{"object source", json.RawMessage(`{"Other":"private-registry"}`), "runtime", "rustls", true},
		{"missing source", nil, "runtime", "rustls", true},
		{"default runtime kind", jsonString("git"), "", "rustls", true},
		{"build dependency", jsonString("git"), "build", "rustls", false},
		{"untracked dependency", jsonString("local"), "runtime", "serde", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			registry := rustAuditablePackage{Name: "rustls", Version: fixtureRustlsVersion, Source: jsonString("crates.io"), Kind: "runtime"}
			other := rustAuditablePackage{Name: tc.library, Version: fixtureRustlsVersion, Source: tc.source, Kind: tc.kind}
			// Identical versions from different sources must not be deduplicated into a registry release.
			for _, packages := range [][]rustAuditablePackage{{registry, other}, {other, registry}} {
				f := testELF(t, []testELFSection{
					{Name: ".rodata", Data: []byte("/vendor/rustls-" + fixtureRustlsVersion + "/src/lib.rs")},
					{Name: rustAuditableSection, Data: zlibData(t, auditableData(t, packages...))},
				})
				database, build := measuredDatabase(t)
				crates, err := ReadCrates(f)
				require.NoError(t, err)
				if tc.reject {
					require.ErrorContains(t, crates.SourceErrors["rustls"], "unsupported runtime source")
					require.NotContains(t, crates.Versions, "rustls", "do not return a registry subset after rejecting another runtime copy")
				} else {
					require.Empty(t, crates.SourceErrors)
				}
				build.Crates = crates.Versions
				config, err := SelectRustlsLayouts(build, database)
				require.NoError(t, err)
				require.NotNil(t, config, "unsupported Rustls sources must preserve Tokio tracking")
				if tc.reject {
					require.Zero(t, config.RustlsEnabled)
				} else {
					require.EqualValues(t, 1, config.RustlsEnabled)
				}
			}
		})
	}
}

func TestReadCratesReportsSourcesPerLibrary(t *testing.T) {
	packages := []rustAuditablePackage{
		{Name: "hyper", Version: "1.10.1", Source: jsonString("local")},
		{Name: "tokio", Version: "1.54.1", Source: jsonString("registry")},
		{Name: "rustls", Version: "0.23.48", Source: jsonString("registry")},
		{Name: "hyper", Version: "1.10.1", Source: jsonString("registry")},
		{Name: "tokio", Version: "1.54.1", Source: jsonString("git")},
	}
	f := testELF(t, []testELFSection{{Name: rustAuditableSection, Data: zlibData(t, auditableData(t, packages...))}})
	crates, err := ReadCrates(f)
	require.NoError(t, err)
	require.Equal(t, map[string][]string{"rustls": {"0.23.48"}}, crates.Versions)
	require.Len(t, crates.SourceErrors, 2)
	require.ErrorContains(t, crates.SourceErrors["hyper"], `hyper 1.10.1 has unsupported runtime source "local"`)
	require.ErrorContains(t, crates.SourceErrors["tokio"], `tokio 1.54.1 has unsupported runtime source "git"`)
}
