// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package goexec

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/internal/test/tools"
)

func TestFindGoPointerType(t *testing.T) {
	for _, flags := range [][]string{nil, {"-ldflags", "-s -w"}, {"-buildmode=pie", "-ldflags", "-s -w"}} {
		t.Run(fmt.Sprint(flags), func(t *testing.T) {
			executable := compileELF(tools.ProjectDir()+"/pkg/internal/goexec/testdata/itab/main.go", flags...)
			defer executable.Close()
			in := newInspection(executable)
			for _, name := range []string{"*main.workerImpl", "*main.structWorker", "*main.funcWorker", "*main.mapWorker"} {
				address, err := in.findGoPointerType(name)
				require.NoError(t, err)
				require.NotZero(t, address, name)
			}
			address, err := in.findGoPointerType("*main.doesNotExist")
			require.NoError(t, err)
			require.Zero(t, address)
		})
	}
}

func TestFindLegacyGoPointerType(t *testing.T) {
	for _, pie := range []bool{false, true} {
		t.Run(fmt.Sprint("pie=", pie), func(t *testing.T) {
			executable := legacyGoTypeELF(t, pie)
			address, err := newInspection(executable).findGoPointerType("*example.Message")
			require.NoError(t, err)
			require.Equal(t, uint64(0x1040), address)
			address, err = newInspection(executable).findGoPointerType("*example.Absent")
			require.NoError(t, err)
			require.Zero(t, address)
		})
	}
}

func legacyGoTypeELF(t *testing.T, pie bool) *elf.File {
	t.Helper()
	const typesOffset = 0x100
	const typesAddress = 0x1000
	const stringsOffset = 0x200
	const linksOffset = 0x300
	const sectionsOffset = 0x400
	data := make([]byte, 0x600)
	header := elf.Header64{Type: uint16(elf.ET_EXEC), Machine: uint16(elf.EM_X86_64), Version: uint32(elf.EV_CURRENT), Phoff: 64, Phentsize: 56, Phnum: 1, Shoff: sectionsOffset, Shentsize: 64, Shnum: 5, Shstrndx: 4, Ehsize: 64}
	copy(header.Ident[:], elf.ELFMAG)
	header.Ident[elf.EI_CLASS] = byte(elf.ELFCLASS64)
	header.Ident[elf.EI_DATA] = byte(elf.ELFDATA2LSB)
	header.Ident[elf.EI_VERSION] = byte(elf.EV_CURRENT)
	if pie {
		header.Type = uint16(elf.ET_DYN)
	}
	_, err := binary.Encode(data, binary.LittleEndian, header)
	require.NoError(t, err)
	program := elf.Prog64{Type: uint32(elf.PT_LOAD), Flags: uint32(elf.PF_R), Off: typesOffset, Vaddr: typesAddress, Filesz: 0x204, Memsz: 0x204, Align: 8}
	_, err = binary.Encode(data[64:], binary.LittleEndian, program)
	require.NoError(t, err)
	names := "\x00.rodata\x00.data.rel.ro\x00.typelink\x00.data.rel.ro.typelink\x00.shstrtab\x00"
	copy(data[stringsOffset:], names)
	sectionName := func(name string) uint32 { return uint32(strings.Index(names, name+"\x00")) }
	typeSection := ".rodata"
	linkSection := ".typelink"
	if pie {
		typeSection = ".data.rel.ro"
		linkSection = ".data.rel.ro.typelink"
	}
	sections := []elf.Section64{
		{},
		{Name: sectionName(typeSection), Type: uint32(elf.SHT_PROGBITS), Addr: typesAddress, Off: typesOffset, Size: 0x100},
		{Name: sectionName(linkSection), Type: uint32(elf.SHT_PROGBITS), Addr: typesAddress + 0x200, Off: linksOffset, Size: 4},
		{Name: sectionName(".rodata"), Type: uint32(elf.SHT_PROGBITS), Addr: 0xdead, Off: typesOffset, Size: 0},
		{Name: sectionName(".shstrtab"), Type: uint32(elf.SHT_STRTAB), Off: stringsOffset, Size: uint64(len(names))},
	}
	_, err = binary.Encode(data[sectionsOffset:], binary.LittleEndian, sections)
	require.NoError(t, err)
	typ := goABIType{Size: 8, PtrBytes: 8, Kind: uint8(reflect.Pointer), Str: 0x80}
	_, err = binary.Encode(data[typesOffset+0x40:], binary.LittleEndian, typ)
	require.NoError(t, err)
	name := "*example.Message"
	data[typesOffset+0x80+1] = byte(len(name))
	copy(data[typesOffset+0x80+2:], name)
	binary.LittleEndian.PutUint32(data[linksOffset:], 0x40)
	executable, err := elf.NewFile(bytes.NewReader(data))
	require.NoError(t, err)
	return executable
}
