// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package rustabi

import (
	"debug/dwarf"
	"debug/elf"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func rustlsFixture(t *testing.T, cratePaths string, change func(*fixtureDWARF, dwarf.Offset, dwarf.Offset)) string {
	t.Helper()
	d := fixtureDWARF{info: []byte{0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 8, dieUnit}}
	word := d.entry(dieWord)
	d.info = append(d.info, 0x07, 8)
	pointer := d.entry(diePointer)
	d.ref(word)
	change(&d, word, pointer)
	d.info = append(d.info, 0)
	binary.LittleEndian.PutUint32(d.info, uint32(len(d.info)-4))
	image := testELFImage(t, []testELFSection{
		{Name: ".comment", Data: []byte("rustc version 1.100.0 (fixture)")},
		{Name: ".rodata", Data: []byte(cratePaths)},
		{Name: ".debug_abbrev", Data: fixtureAbbrevs},
		{Name: ".debug_info", Data: d.info},
	})
	path := filepath.Join(t.TempDir(), "fixture.elf")
	require.NoError(t, os.WriteFile(path, image, 0o600))
	return path
}

type fixtureMember struct {
	name   string
	offset uint16
	typ    dwarf.Offset
}

type fixtureDWARF struct{ info []byte }

const (
	dieUnit = iota + 1
	dieNamespace
	dieWord
	diePointer
	dieStruct
	dieLeaf
	dieMember
)

const (
	formData2  = 0x05
	formString = 0x08
	formData1  = 0x0b
	formRef4   = 0x13
)

var fixtureAbbrevs = []byte{
	dieUnit, byte(dwarf.TagCompileUnit), 1, 0, 0,
	dieNamespace, byte(dwarf.TagNamespace), 1, byte(dwarf.AttrName), formString, 0, 0,
	dieWord, byte(dwarf.TagBaseType), 0, byte(dwarf.AttrEncoding), formData1, byte(dwarf.AttrByteSize), formData1, 0, 0,
	diePointer, byte(dwarf.TagPointerType), 0, byte(dwarf.AttrType), formRef4, 0, 0,
	dieStruct, byte(dwarf.TagStructType), 1, byte(dwarf.AttrName), formString, byte(dwarf.AttrByteSize), formData2, 0, 0,
	dieLeaf, byte(dwarf.TagStructType), 0, byte(dwarf.AttrName), formString, byte(dwarf.AttrByteSize), formData2, 0, 0,
	dieMember, byte(dwarf.TagMember), 0, byte(dwarf.AttrName), formString, byte(dwarf.AttrDataMemberLoc), formData2, byte(dwarf.AttrType), formRef4, 0, 0,
	0,
}

func (d *fixtureDWARF) entry(code byte) dwarf.Offset {
	offset := dwarf.Offset(len(d.info))
	d.info = append(d.info, code)
	return offset
}

func (d *fixtureDWARF) name(s string) { d.info = append(append(d.info, s...), 0) }
func (d *fixtureDWARF) ref(off dwarf.Offset) {
	d.info = binary.LittleEndian.AppendUint32(d.info, uint32(off))
}

func (d *fixtureDWARF) namespace(path string, emit func()) {
	scopes := strings.Split(path, "::")
	for _, scope := range scopes {
		d.entry(dieNamespace)
		d.name(scope)
	}
	emit()
	d.info = append(d.info, make([]byte, len(scopes))...)
}

func (d *fixtureDWARF) structHeader(code byte, name string, size uint16) {
	d.entry(code)
	d.name(name)
	d.info = binary.LittleEndian.AppendUint16(d.info, size)
}

func (d *fixtureDWARF) member(field fixtureMember) {
	d.entry(dieMember)
	d.name(field.name)
	d.info = binary.LittleEndian.AppendUint16(d.info, field.offset)
	d.ref(field.typ)
}

func (d *fixtureDWARF) structure(name string, size uint16, fields ...fixtureMember) {
	if len(fields) == 0 {
		d.structHeader(dieLeaf, name, size)
		return
	}
	d.structHeader(dieStruct, name, size)
	for _, f := range fields {
		d.member(f)
	}
	d.info = append(d.info, 0)
}

const fixtureRustlsVersion = "0.23.48"

func TestInspectRustcRustls(t *testing.T) {
	measured, err := Inspect("testdata/rustls/rustls.elf")
	require.NoError(t, err)
	require.Equal(t, "1.100.0", measured.Compiler.Rustc)
	require.Equal(t, "amd64", measured.Compiler.Arch)
	expected := map[string]map[string]uint32{
		readerType: {"buffer": 0}, commonType: {"plaintext": 80, "sendable": 136, "decrypter": 32, "encrypter": 16},
		clientType: {"common": 0}, serverType: {"common": 0}, deframerType: {"ptr": 8, "used": 24},
	}
	require.Len(t, measured.Types, len(expected))
	for _, record := range measured.Types {
		require.Equal(t, "rustls", record.Library)
		require.Equal(t, fixtureRustlsVersion, record.Version)
		require.Equal(t, expected[record.Type], record.Fields, record.Type)
	}
}

func TestMeasureRustlsReader(t *testing.T) {
	for _, tc := range []struct {
		name      string
		offsets   []uint16
		wantError string
	}{
		{"matching definitions", []uint16{0, 0}, ""},
		{"conflicting definitions", []uint16{0, 8}, "conflicting offsets"},
		{"outside containing type", []uint16{12}, "exceeds its containing type"},
		{"missing definition", nil, "is missing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := rustlsFixture(t, "/rustls-0.23.47/src/lib.rs", func(d *fixtureDWARF, _, pointer dwarf.Offset) {
				for _, offset := range tc.offsets {
					d.namespace("rustls::conn::connection", func() { d.structure("Reader", 16, fixtureMember{"received_plaintext", offset, pointer}) })
				}
			})
			f, err := elf.Open(path)
			require.NoError(t, err)
			defer f.Close()
			reader, err := newLayoutReader(f)
			require.NoError(t, err)
			measured, err := reader.measure(readerMeasurement)
			if tc.wantError != "" {
				require.ErrorContains(t, err, tc.wantError)
				return
			}
			require.NoError(t, err)
			require.Equal(t, map[string]uint32{"buffer": 0}, measured.Fields)
		})
	}
}

func TestInspectRequiresRustlsTypes(t *testing.T) {
	path := rustlsFixture(t, "/rustls-0.23.47/src/lib.rs", func(*fixtureDWARF, dwarf.Offset, dwarf.Offset) {})
	_, err := Inspect(path)
	require.ErrorContains(t, err, "rust DWARF type "+readerType+" is missing")
}

func TestInspectWithoutRustlsKeepsCompilerProfile(t *testing.T) {
	path := rustlsFixture(t, "", func(*fixtureDWARF, dwarf.Offset, dwarf.Offset) {})
	measured, err := Inspect(path)
	require.NoError(t, err)
	require.Equal(t, "1.100.0", measured.Compiler.Rustc)
	require.Empty(t, measured.Types)
}

func TestInspectRejectsMultipleRustlsVersions(t *testing.T) {
	path := rustlsFixture(t, "/rustls-0.23.47/src/lib.rs\x00/rustls-0.22.4/src/lib.rs", func(d *fixtureDWARF, _, pointer dwarf.Offset) {
		d.namespace("rustls::conn::connection", func() { d.structure("Reader", 16, fixtureMember{"received_plaintext", 0, pointer}) })
	})
	_, err := Inspect(path)
	require.ErrorContains(t, err, "multiple linked versions")
}

func TestMeasureConnectionBaseField(t *testing.T) {
	for _, tc := range []struct {
		name      string
		core      bool
		offset    uint16
		wantError string
	}{
		{"direct common state", false, 0, ""},
		{"core at base", true, 0, ""},
		{"relocated core", true, 8, "is not at the type base"},
		{"core outside containing type", true, 16, "exceeds its containing type"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := rustlsFixture(t, "", func(d *fixtureDWARF, word, _ dwarf.Offset) {
				d.namespace("fixture", func() {
					field := fixtureMember{"common_state", 8, word}
					if tc.core {
						core := dwarf.Offset(len(d.info))
						d.structure("Core", 16, field)
						field = fixtureMember{"core", tc.offset, core}
					}
					d.structure("Connection", 24, field)
				})
			})
			f, err := elf.Open(path)
			require.NoError(t, err)
			defer f.Close()
			reader, err := newLayoutReader(f)
			require.NoError(t, err)
			measured, err := reader.measure(connectionMeasurement("fixture::Connection"))
			if tc.wantError != "" {
				require.ErrorContains(t, err, tc.wantError)
				return
			}
			require.NoError(t, err)
			require.Equal(t, map[string]uint32{"common": 8}, measured.Fields)
		})
	}
}

func TestInspectRustlsFeatureVariants(t *testing.T) {
	var database Database
	for _, tc := range []struct {
		variant              string
		encrypter, decrypter uint32
	}{
		{"minimal", 192, 208},
		{"tls12", 208, 224},
		{"quic", 1088, 1104},
		{"tls12-quic", 1104, 1120},
	} {
		t.Run(tc.variant, func(t *testing.T) {
			measured, err := Inspect(filepath.Join("testdata/rustls-features", tc.variant+".elf"))
			require.NoError(t, err)
			require.Equal(t, "1.100.0", measured.Compiler.Rustc)
			found := false
			for _, record := range measured.Types {
				require.Equal(t, "0.20.0", record.Version)
				if record.Type == commonType {
					found = true
					require.Equal(t, tc.encrypter, record.Fields["encrypter"])
					require.Equal(t, tc.decrypter, record.Fields["decrypter"])
				}
			}
			require.True(t, found)
			measured.Variant = tc.variant
			require.NoError(t, database.Add(measured))
		})
	}
	build := Build{Arch: "amd64", Rustc: "1.100.0", Crates: CrateVersions{"rustls": {"0.20.0"}}}
	config, err := SelectRustlsLayouts(build, database)
	require.ErrorIs(t, err, ErrAmbiguousRustlsFeatures)
	require.Zero(t, config.RustlsEnabled)
	require.NoError(t, database.CheckCompiler(build))
}

func TestInspectRejectsMixedRustlsSources(t *testing.T) {
	image := testELFImage(t, []testELFSection{
		{Name: ".comment", Data: []byte("rustc version 1.100.0 (fixture)")},
		{Name: rustAuditableSection, Data: zlibData(t, auditableData(t,
			rustAuditablePackage{Name: "rustls", Version: "0.23.47", Source: jsonString("crates.io"), Kind: "runtime"},
			rustAuditablePackage{Name: "rustls", Version: "0.23.46", Source: jsonString("git"), Kind: "runtime"},
		))},
	})
	path := filepath.Join(t.TempDir(), "mixed-sources.elf")
	require.NoError(t, os.WriteFile(path, image, 0o600))
	_, err := Inspect(path)
	require.ErrorContains(t, err, `rustls 0.23.46 has unsupported runtime source "git"`)
}
