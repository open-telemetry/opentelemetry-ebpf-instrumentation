// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package dotnet

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"os"
	"testing"
)

func BenchmarkResolveTraceProbes(b *testing.B) {
	path := os.Getenv("OBI_TEST_CORECLR")
	if path == "" {
		b.Skip("set OBI_TEST_CORECLR to benchmark a runtime binary")
	}
	file, err := elf.Open(path)
	if err != nil {
		b.Fatal(err)
	}
	defer file.Close()
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, err := ResolveTraceProbes(file); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCLRRelocationLimit(b *testing.B) {
	for _, size := range []int{1 << 20, 16 << 20, 32 << 20, 64 << 20} {
		b.Run(fmt.Sprintf("%dMiB", size>>20), func(b *testing.B) {
			file := relocationBenchmarkFile(b, size)
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				_, _ = ResolveTraceProbes(file)
			}
		})
	}
}

func relocationBenchmarkFile(tb testing.TB, size int) *elf.File {
	tb.Helper()
	size -= size % clrRelaSize
	data := make([]byte, 128+size+128)
	copy(data, "\x7fELF\x02\x01\x01")
	binary.LittleEndian.PutUint16(data[16:], uint16(elf.ET_DYN))
	binary.LittleEndian.PutUint16(data[18:], uint16(elf.EM_X86_64))
	binary.LittleEndian.PutUint32(data[20:], 1)
	binary.LittleEndian.PutUint64(data[40:], uint64(128+size))
	binary.LittleEndian.PutUint16(data[52:], 64)
	binary.LittleEndian.PutUint16(data[58:], 64)
	binary.LittleEndian.PutUint16(data[60:], 2)
	for offset := 0; offset < size; offset += clrRelaSize {
		record := data[128+offset:]
		binary.LittleEndian.PutUint64(record, uint64(0x1000+offset))
		binary.LittleEndian.PutUint64(record[8:], uint64(elf.R_X86_64_RELATIVE))
	}
	section := data[128+size+64:]
	binary.LittleEndian.PutUint32(section[4:], uint32(elf.SHT_RELA))
	binary.LittleEndian.PutUint64(section[8:], uint64(elf.SHF_ALLOC))
	binary.LittleEndian.PutUint64(section[24:], 128)
	binary.LittleEndian.PutUint64(section[32:], uint64(size))
	binary.LittleEndian.PutUint64(section[56:], clrRelaSize)
	file, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		tb.Fatal(err)
	}
	return file
}
