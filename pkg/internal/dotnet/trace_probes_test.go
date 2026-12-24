// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package dotnet

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestResolveTraceProbes(t *testing.T) {
	for _, machine := range []elf.Machine{elf.EM_X86_64, elf.EM_AARCH64} {
		t.Run(machine.String(), func(t *testing.T) {
			for _, byteOrder := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
				t.Run(byteOrder.String(), func(t *testing.T) {
					for _, legacy := range []bool{false, true} {
						name := "QCall"
						if legacy {
							name = "ECFunc"
						}
						t.Run(name, func(t *testing.T) {
							file := clrProbeFixtureMachine(t, legacy, false, machine, byteOrder)
							require.Equal(t, byteOrder, file.ByteOrder)
							_, err := file.Symbols()
							require.ErrorIs(t, err, elf.ErrNoSymbols)
							probes, err := ResolveTraceProbes(file)
							require.NoError(t, err)
							require.Equal(t, TraceProbes{ActivityControl: 0x3010, WriteEventData: 0x3020}, probes)

							t.Run("suffix-pooled name", func(t *testing.T) {
								data, err := file.Sections[1].Data()
								require.NoError(t, err)
								data[0] = 'x'
								file.Sections[1].ReaderAt = bytes.NewReader(data)

								probes, err := ResolveTraceProbes(file)
								require.NoError(t, err)
								require.Equal(t, TraceProbes{ActivityControl: 0x3010, WriteEventData: 0x3020}, probes)

								// A pointer to the longer string must not match its suffix.
								relocations, err := file.Sections[2].Data()
								require.NoError(t, err)
								file.ByteOrder.PutUint64(relocations[16:], file.Sections[1].Addr)
								file.Sections[2].ReaderAt = bytes.NewReader(relocations)
								probes, err = ResolveTraceProbes(file)
								require.ErrorContains(t, err, "found 0")
								require.Zero(t, probes)
							})
						})
					}
				})
			}
		})
	}
}

func TestResolveTraceProbesFileBacked(t *testing.T) {
	for _, machine := range []elf.Machine{elf.EM_X86_64, elf.EM_AARCH64} {
		t.Run(machine.String(), func(t *testing.T) {
			for _, byteOrder := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
				t.Run(byteOrder.String(), func(t *testing.T) {
					for _, legacy := range []bool{false, true} {
						name := "QCall"
						if legacy {
							name = "ECFunc"
						}
						t.Run(name, func(t *testing.T) {
							data := clrProbeFixtureData(t, legacy, false, machine, byteOrder)
							backing, err := os.CreateTemp(t.TempDir(), "coreclr-*")
							require.NoError(t, err)
							t.Cleanup(func() { require.NoError(t, backing.Close()) })
							_, err = backing.Write(data)
							require.NoError(t, err)
							file, err := elf.NewFile(backing)
							require.NoError(t, err)
							count, scratchSize, err := clrResolverBudget(file)
							require.NoError(t, err)
							reader := newCLRSectionReader(file, count, scratchSize)
							if byteOrder.Uint16([]byte{1, 0}) == binary.NativeEndian.Uint16([]byte{1, 0}) {
								require.NotNil(t, reader.mapped)
								require.Empty(t, reader.scratch)
								section, err := reader.read(file.Sections[1])
								require.NoError(t, err)
								require.Equal(t, data[0x1000:0x1000+len(section)], section)
								invalid := *file.Sections[1]
								invalid.Offset = uint64(len(data))
								_, err = reader.read(&invalid)
								require.ErrorContains(t, err, "mapped file bounds")
								require.NoError(t, reader.mapped.Close())
							} else {
								require.Nil(t, reader.mapped)
								require.Len(t, reader.scratch, scratchSize)
							}
							probes, err := ResolveTraceProbes(file)
							require.NoError(t, err)
							require.Equal(t, TraceProbes{ActivityControl: 0x3010, WriteEventData: 0x3020}, probes)
							_, err = file.Sections[1].Data()
							require.NoError(t, err, "resolution must leave the caller's file open")

							// Mapping the file plus its indexes would exceed the budget,
							// but its scanned sections still fit the buffered path.
							require.NoError(t, backing.Truncate(maximumCLRResolverBytes))
							reader = newCLRSectionReader(file, count, scratchSize)
							require.Nil(t, reader.mapped)
							require.Len(t, reader.scratch, scratchSize)
							probes, err = ResolveTraceProbes(file)
							require.NoError(t, err)
							require.Equal(t, TraceProbes{ActivityControl: 0x3010, WriteEventData: 0x3020}, probes)
						})
					}
				})
			}
		})
	}
}

func TestResolveTraceProbesRejectsForeignRelocations(t *testing.T) {
	for _, machine := range []elf.Machine{elf.EM_X86_64, elf.EM_AARCH64} {
		t.Run(machine.String(), func(t *testing.T) {
			file := clrProbeFixture(t, false)
			if machine == elf.EM_X86_64 {
				file = clrProbeFixtureMachine(t, false, false, elf.EM_AARCH64, binary.LittleEndian)
			}
			file.Machine = machine
			probes, err := ResolveTraceProbes(file)
			require.Error(t, err)
			require.Zero(t, probes)
		})
	}
}

func TestResolveTraceProbesRejectsUnsupportedLayout(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*elf.File)
	}{
		{"architecture", func(f *elf.File) { f.Machine = elf.EM_RISCV }},
		{"class", func(f *elf.File) { f.Class = elf.ELFCLASS32 }},
		{"executable", func(f *elf.File) { f.Type = elf.ET_EXEC }},
		{"missing names", func(f *elf.File) { f.Sections[1].Type = elf.SHT_NOBITS }},
		{"missing relocations", func(f *elf.File) { f.Sections[2].Type = elf.SHT_NULL }},
		{"relocation size", func(f *elf.File) { f.Sections[2].Size-- }},
		{"relocation entry size", func(f *elf.File) { f.Sections[2].Entsize = 8 }},
		{"relocation size limit", func(f *elf.File) { f.Sections[2].Size = maximumCLRResolverBytes + 1 }},
		{"data size limit", func(f *elf.File) { f.Sections[1].Size = maximumCLRResolverBytes + 1 }},
		{"non executable", func(f *elf.File) { f.Progs[1].Flags = elf.PF_R }},
		{"unbacked target", func(f *elf.File) { f.Progs[1].Filesz = 8 }},
		{"ambiguous segment", func(f *elf.File) { f.Progs = append(f.Progs, f.Progs[1]) }},
		{"offset overflow", func(f *elf.File) { f.Progs[1].Off = ^uint64(0) - 1 }},
	} {
		t.Run(test.name, func(t *testing.T) {
			file := clrProbeFixture(t, false)
			test.change(file)
			probes, err := ResolveTraceProbes(file)
			require.Error(t, err)
			require.Zero(t, probes)
		})
	}
	_, err := ResolveTraceProbes(clrProbeFixture(t, true))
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

func clrProbeFixture(t *testing.T, ambiguous bool) *elf.File {
	t.Helper()
	return clrProbeFixtureMachine(t, false, ambiguous, elf.EM_X86_64, binary.LittleEndian)
}

func clrProbeFixtureMachine(t *testing.T, legacy, ambiguous bool, machine elf.Machine, byteOrder binary.ByteOrder) *elf.File {
	t.Helper()
	file, err := elf.NewFile(bytes.NewReader(clrProbeFixtureData(t, legacy, ambiguous, machine, byteOrder)))
	require.NoError(t, err)
	return file
}

func clrProbeFixtureData(t *testing.T, legacy, ambiguous bool, machine elf.Machine, byteOrder binary.ByteOrder) []byte {
	t.Helper()
	relative := uint64(elf.R_X86_64_RELATIVE)
	if machine == elf.EM_AARCH64 {
		relative = uint64(elf.R_AARCH64_RELATIVE)
	}
	data := make([]byte, 0x4000)
	header := elf.Header64{
		Type: uint16(elf.ET_DYN), Machine: uint16(machine), Version: 1,
		Phoff: 64, Shoff: 0x3800, Ehsize: 64, Phentsize: 56, Phnum: 2, Shentsize: 64, Shnum: 3,
	}
	copy(header.Ident[:], "\x7fELF\x02\x01\x01")
	if byteOrder == binary.BigEndian {
		header.Ident[elf.EI_DATA] = byte(elf.ELFDATA2MSB)
	}
	var encoded bytes.Buffer
	require.NoError(t, binary.Write(&encoded, byteOrder, header))
	copy(data, encoded.Bytes())
	encoded.Reset()
	for _, program := range []elf.Prog64{
		{Type: uint32(elf.PT_LOAD), Flags: uint32(elf.PF_R), Off: 0x1000, Vaddr: 0x10000, Filesz: 0x1000, Memsz: 0x1000},
		{Type: uint32(elf.PT_LOAD), Flags: uint32(elf.PF_R | elf.PF_X), Off: 0x3000, Vaddr: 0x30000, Filesz: 0x100, Memsz: 0x200},
	} {
		require.NoError(t, binary.Write(&encoded, byteOrder, program))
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
			elf.Rela64{Off: address, Info: relative, Addend: int64(0x10000 + position)},
			elf.Rela64{Off: targetAddress, Info: relative, Addend: int64(0x30010 + index*0x10)},
		)
		if ambiguous {
			relocations = append(relocations,
				elf.Rela64{Off: address + 0x100, Info: relative, Addend: int64(0x10000 + position)},
				elf.Rela64{Off: targetAddress + 0x100, Info: relative, Addend: 0x30030},
			)
		}
		position += uint64(len(name) + 1)
	}
	encoded.Reset()
	require.NoError(t, binary.Write(&encoded, byteOrder, relocations))
	copy(data[0x2000:], encoded.Bytes())
	sections := []elf.Section64{
		{},
		{Type: uint32(elf.SHT_PROGBITS), Flags: uint64(elf.SHF_ALLOC), Addr: 0x10000, Off: 0x1000, Size: position},
		{Type: uint32(elf.SHT_RELA), Flags: uint64(elf.SHF_ALLOC), Off: 0x2000, Size: uint64(encoded.Len()), Entsize: clrRelaSize},
	}
	encoded.Reset()
	require.NoError(t, binary.Write(&encoded, byteOrder, sections))
	copy(data[header.Shoff:], encoded.Bytes())
	return data
}

func TestCLRResolverBudget(t *testing.T) {
	t.Run("aggregate input", func(t *testing.T) {
		file := clrProbeFixture(t, false)
		reader := &clrUnexpectedRead{}
		for range 3 {
			section := *file.Sections[1]
			section.Size = maximumCLRResolverBytes / 2
			section.ReaderAt = reader
			file.Sections = append(file.Sections, &section)
		}
		_, err := ResolveTraceProbes(file)
		require.ErrorContains(t, err, "input exceeds byte budget")
		require.Zero(t, reader.calls)
	})
	t.Run("index storage", func(t *testing.T) {
		file := clrProbeFixture(t, false)
		reader := &clrUnexpectedRead{}
		file.Sections[2].Size = 36 << 20
		file.Sections[2].ReaderAt = reader
		_, err := ResolveTraceProbes(file)
		require.ErrorContains(t, err, "scratch exceeds byte budget")
		require.Zero(t, reader.calls)
	})
	t.Run("overlapping sections", func(t *testing.T) {
		file := clrProbeFixture(t, false)
		file.Sections = append(file.Sections, file.Sections[1])
		_, err := ResolveTraceProbes(file)
		require.ErrorContains(t, err, "overlapping CoreCLR allocated sections")
	})
	t.Run("section address overflow", func(t *testing.T) {
		file := clrProbeFixture(t, false)
		file.Sections[1].Addr = ^uint64(0)
		_, err := ResolveTraceProbes(file)
		require.ErrorContains(t, err, "section address overflow")
	})
	t.Run("exact input limit", func(t *testing.T) {
		file := clrProbeFixture(t, false)
		file.Sections[2].Size = 50 * clrRelaSize
		file.Sections[1].Size = maximumCLRResolverBytes - file.Sections[2].Size
		count, scratch, err := clrResolverBudget(file)
		require.NoError(t, err)
		require.Equal(t, 50, count)
		require.EqualValues(t, file.Sections[1].Size, scratch)
	})
	t.Run("compressed allocation", func(t *testing.T) {
		file := clrProbeFixture(t, false)
		file.Sections[1].Flags |= elf.SHF_COMPRESSED
		_, err := ResolveTraceProbes(file)
		require.ErrorContains(t, err, "unsupported CoreCLR allocated section")
	})
	t.Run("missing reader", func(t *testing.T) {
		file := clrProbeFixture(t, false)
		file.Sections[1].ReaderAt = nil
		_, err := ResolveTraceProbes(file)
		require.ErrorContains(t, err, "unsupported CoreCLR allocated section")
	})
}

func TestCLRDuplicateRelativeRelocations(t *testing.T) {
	file := clrProbeFixture(t, false)
	data, err := file.Sections[2].Data()
	require.NoError(t, err)
	copy(data[clrRelaSize:clrRelaSize+8], data[:8])
	file.Sections[2].ReaderAt = bytes.NewReader(data)
	_, err = ResolveTraceProbes(file)
	require.ErrorContains(t, err, "duplicate CoreCLR relative relocation")
}

type clrUnexpectedRead struct{ calls int }

func (r *clrUnexpectedRead) ReadAt([]byte, int64) (int, error) {
	r.calls++
	return 0, errors.New("unexpected section read")
}
