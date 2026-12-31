// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package procs

import (
	"debug/elf"
	"math"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestExecutableFileOffset(t *testing.T) {
	for _, test := range []struct {
		name    string
		address uint64
		change  func(*elf.File)
		want    uint64
		wantErr string
	}{
		{name: "segment start", address: 0x1000, want: 0x200},
		{name: "inside segment", address: 0x1010, want: 0x210},
		{name: "last file byte", address: 0x107f, want: 0x27f},
		{
			name: "missing segment", address: 0x1010,
			change:  func(file *elf.File) { file.Progs = nil },
			wantErr: "maps to 0 file segments",
		},
		{
			name: "not loadable", address: 0x1010,
			change:  func(file *elf.File) { file.Progs[0].Type = elf.PT_DYNAMIC },
			wantErr: "maps to 0 file segments",
		},
		{
			name: "not executable", address: 0x1010,
			change:  func(file *elf.File) { file.Progs[0].Flags = elf.PF_R },
			wantErr: "maps to 0 file segments",
		},
		{name: "before segment", address: 0xfff, wantErr: "maps to 0 file segments"},
		{name: "first zero-filled byte", address: 0x1080, wantErr: "maps to 0 file segments"},
		{name: "inside zero-filled range", address: 0x1090, wantErr: "maps to 0 file segments"},
		{
			name: "zero offset", address: 0x1000,
			change:  func(file *elf.File) { file.Progs[0].Off = 0 },
			wantErr: "invalid executable file offset",
		},
		{
			name: "offset overflow", address: 0x1010,
			change:  func(file *elf.File) { file.Progs[0].Off = math.MaxUint64 - 7 },
			wantErr: "invalid executable file offset",
		},
		{
			name: "duplicate segment", address: 0x1010,
			change:  func(file *elf.File) { file.Progs = append(file.Progs, file.Progs[0]) },
			wantErr: "maps to 2 file segments",
		},
		{
			name: "overlapping executable segments", address: 0x1010,
			change: func(file *elf.File) {
				other := *file.Progs[0]
				other.Off = 0x400
				file.Progs = append(file.Progs, &other)
			},
			wantErr: "maps to 2 file segments",
		},
		{
			name: "overlapping non-executable segment", address: 0x1010,
			change: func(file *elf.File) {
				other := *file.Progs[0]
				other.Flags = elf.PF_R
				file.Progs = append(file.Progs, &other)
			},
			want: 0x210,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			file := &elf.File{Progs: []*elf.Prog{{ProgHeader: elf.ProgHeader{
				Type: elf.PT_LOAD, Flags: elf.PF_R | elf.PF_X,
				Off: 0x200, Vaddr: 0x1000, Filesz: 0x80, Memsz: 0x100,
			}}}}
			if test.change != nil {
				test.change(file)
			}
			offset, err := ExecutableFileOffset(file, test.address)
			if test.wantErr != "" {
				require.ErrorContains(t, err, test.wantErr)
				require.Zero(t, offset)
				return
			}
			require.NoError(t, err)
			require.Equal(t, test.want, offset)
		})
	}
}
