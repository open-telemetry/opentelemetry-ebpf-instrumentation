// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package procs // import "go.opentelemetry.io/obi/pkg/internal/procs"

import (
	"debug/elf"
	"errors"
	"fmt"
)

// ExecutableFileOffset translates a link-time virtual address to a nonzero file
// offset in exactly one executable PT_LOAD segment. The address must be backed by
// file data; zero-filled memory beyond the segment's Filesz is excluded.
func ExecutableFileOffset(file *elf.File, address uint64) (uint64, error) {
	var offset uint64
	matches := 0
	for _, program := range file.Progs {
		if program.Type != elf.PT_LOAD || program.Flags&elf.PF_X == 0 ||
			address < program.Vaddr || address-program.Vaddr >= program.Filesz {
			continue
		}
		candidate := program.Off + (address - program.Vaddr)
		if candidate < program.Off || candidate == 0 {
			return 0, errors.New("invalid executable file offset")
		}
		offset = candidate
		matches++
	}
	if matches != 1 {
		return 0, fmt.Errorf("executable address maps to %d file segments", matches)
	}
	return offset, nil
}
