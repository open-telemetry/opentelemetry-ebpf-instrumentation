// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package procs

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func elfWithSection(t *testing.T, name string) *elf.File {
	t.Helper()

	names := append([]byte{0}, name+"\x00.shstrtab\x00"...)
	headerSize, sectionSize := binary.Size(elf.Header64{}), binary.Size(elf.Section64{})
	sections := []elf.Section64{
		{},
		{Name: 1, Type: uint32(elf.SHT_PROGBITS)},
		{Name: uint32(len(name)) + 2, Type: uint32(elf.SHT_STRTAB), Off: uint64(headerSize + 3*sectionSize), Size: uint64(len(names))},
	}

	var ident [elf.EI_NIDENT]byte
	copy(ident[:], elf.ELFMAG)
	ident[elf.EI_CLASS], ident[elf.EI_DATA], ident[elf.EI_VERSION] = byte(elf.ELFCLASS64), byte(elf.ELFDATA2LSB), byte(elf.EV_CURRENT)

	var data bytes.Buffer
	require.NoError(t, binary.Write(&data, binary.LittleEndian, elf.Header64{
		Ident: ident, Version: uint32(elf.EV_CURRENT), Shoff: uint64(headerSize),
		Ehsize: uint16(headerSize), Shentsize: uint16(sectionSize), Shnum: uint16(len(sections)), Shstrndx: 2,
	}))
	require.NoError(t, binary.Write(&data, binary.LittleEndian, sections))
	data.Write(names)

	f, err := elf.NewFile(bytes.NewReader(data.Bytes()))
	require.NoError(t, err)

	return f
}

func TestShouldSkipUprobes(t *testing.T) {
	assert.True(t, ShouldSkipUprobes(elfWithSection(t, ".clickhouse.hash")))
	assert.True(t, ShouldSkipUprobes(elfWithSection(t, ".note.ClickHouse.hash")))
	assert.False(t, ShouldSkipUprobes(elfWithSection(t, ".rodata")))
}
