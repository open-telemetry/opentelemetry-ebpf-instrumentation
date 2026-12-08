// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package dotnet

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestResolveTraceProbes(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		name := "QCall"
		if legacy {
			name = "ECFunc"
		}
		t.Run(name, func(t *testing.T) {
			file := clrProbeFixture(t, legacy, false)
			_, err := file.Symbols()
			require.ErrorIs(t, err, elf.ErrNoSymbols)
			probes, err := ResolveTraceProbes(file)
			require.NoError(t, err)
			require.Equal(t, TraceProbes{ActivityControl: 0x3010, WriteEventData: 0x3020}, probes)
		})
	}
}

func TestResolveTraceProbesRejectsUnsupportedLayout(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*elf.File)
	}{
		{"architecture", func(f *elf.File) { f.Machine = elf.EM_AARCH64 }},
		{"byte order", func(f *elf.File) { f.Data = elf.ELFDATA2MSB }},
		{"class", func(f *elf.File) { f.Class = elf.ELFCLASS32 }},
		{"executable", func(f *elf.File) { f.Type = elf.ET_EXEC }},
		{"missing names", func(f *elf.File) { f.Sections[1].Type = elf.SHT_NOBITS }},
		{"missing relocations", func(f *elf.File) { f.Sections[2].Type = elf.SHT_NULL }},
		{"relocation size", func(f *elf.File) { f.Sections[2].Size-- }},
		{"relocation entry size", func(f *elf.File) { f.Sections[2].Entsize = 8 }},
		{"relocation size limit", func(f *elf.File) { f.Sections[2].Size = maximumCLRSectionSize + 1 }},
		{"data size limit", func(f *elf.File) { f.Sections[1].Size = maximumCLRSectionSize + 1 }},
		{"non executable", func(f *elf.File) { f.Progs[1].Flags = elf.PF_R }},
		{"unbacked target", func(f *elf.File) { f.Progs[1].Filesz = 8 }},
		{"ambiguous segment", func(f *elf.File) { f.Progs = append(f.Progs, f.Progs[1]) }},
		{"offset overflow", func(f *elf.File) { f.Progs[1].Off = ^uint64(0) - 1 }},
	} {
		t.Run(test.name, func(t *testing.T) {
			file := clrProbeFixture(t, false, false)
			test.change(file)
			probes, err := ResolveTraceProbes(file)
			require.Error(t, err)
			require.Zero(t, probes)
		})
	}
	_, err := ResolveTraceProbes(clrProbeFixture(t, false, true))
	require.ErrorContains(t, err, "found 2")
}

func TestResolveTraceProbesRuntimeBinary(t *testing.T) {
	path := os.Getenv("OBI_TEST_CORECLR")
	if path == "" {
		t.Skip("set OBI_TEST_CORECLR to check a runtime binary")
	}
	file, err := elf.Open(path)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, file.Close()) })
	probes, err := ResolveTraceProbes(file)
	require.NoError(t, err)
	require.NotZero(t, probes.ActivityControl)
	require.NotZero(t, probes.WriteEventData)
	t.Logf("ActivityControl=%#x WriteEventData=%#x", probes.ActivityControl, probes.WriteEventData)
}

func clrProbeFixture(t *testing.T, legacy, ambiguous bool) *elf.File {
	t.Helper()
	data := make([]byte, 0x4000)
	header := elf.Header64{
		Type: uint16(elf.ET_DYN), Machine: uint16(elf.EM_X86_64), Version: 1,
		Phoff: 64, Shoff: 0x3800, Ehsize: 64, Phentsize: 56, Phnum: 2, Shentsize: 64, Shnum: 3,
	}
	copy(header.Ident[:], "\x7fELF\x02\x01\x01")
	var encoded bytes.Buffer
	require.NoError(t, binary.Write(&encoded, binary.LittleEndian, header))
	copy(data, encoded.Bytes())
	encoded.Reset()
	for _, program := range []elf.Prog64{
		{Type: uint32(elf.PT_LOAD), Flags: uint32(elf.PF_R), Off: 0x1000, Vaddr: 0x10000, Filesz: 0x1000, Memsz: 0x1000},
		{Type: uint32(elf.PT_LOAD), Flags: uint32(elf.PF_R | elf.PF_X), Off: 0x3000, Vaddr: 0x30000, Filesz: 0x100, Memsz: 0x200},
	} {
		require.NoError(t, binary.Write(&encoded, binary.LittleEndian, program))
	}
	copy(data[header.Phoff:], encoded.Bytes())
	var relocations []elf.Rela64
	position := uint64(1)
	for index, name := range []string{"EventActivityIdControl", "WriteEventData"} {
		if !legacy {
			name = "EventPipeInternal_" + name
		}
		copy(data[0x1000+position:], name+"\x00")
		address := uint64(0x11000 + index*0x40)
		targetAddress := address + 8
		if legacy {
			targetAddress = address - 8
		}
		relocations = append(relocations,
			elf.Rela64{Off: address, Info: uint64(elf.R_X86_64_RELATIVE), Addend: int64(0x10000 + position)},
			elf.Rela64{Off: targetAddress, Info: uint64(elf.R_X86_64_RELATIVE), Addend: int64(0x30010 + index*0x10)},
		)
		if ambiguous {
			relocations = append(relocations,
				elf.Rela64{Off: address + 0x100, Info: uint64(elf.R_X86_64_RELATIVE), Addend: int64(0x10000 + position)},
				elf.Rela64{Off: targetAddress + 0x100, Info: uint64(elf.R_X86_64_RELATIVE), Addend: 0x30030},
			)
		}
		position += uint64(len(name) + 1)
	}
	encoded.Reset()
	require.NoError(t, binary.Write(&encoded, binary.LittleEndian, relocations))
	copy(data[0x2000:], encoded.Bytes())
	sections := []elf.Section64{
		{},
		{Type: uint32(elf.SHT_PROGBITS), Flags: uint64(elf.SHF_ALLOC), Addr: 0x10000, Off: 0x1000, Size: position},
		{Type: uint32(elf.SHT_RELA), Flags: uint64(elf.SHF_ALLOC), Off: 0x2000, Size: uint64(encoded.Len()), Entsize: clrRelaSize},
	}
	encoded.Reset()
	require.NoError(t, binary.Write(&encoded, binary.LittleEndian, sections))
	copy(data[header.Shoff:], encoded.Bytes())
	file, err := elf.NewFile(bytes.NewReader(data))
	require.NoError(t, err)
	return file
}
