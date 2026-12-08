// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package dotnet // import "go.opentelemetry.io/obi/pkg/internal/dotnet"

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	maximumCLRSectionSize = 64 << 20
	clrRelaSize           = 24 // Elf64_Rela: offset, info, and addend.
)

// TraceProbes contains file offsets for native CoreCLR entry points, including
// stripped binaries whose QCall registrations retain the function names.
type TraceProbes struct {
	ActivityControl uint64
	WriteEventData  uint64
}

// ResolveTraceProbes accepts the Linux amd64 QCall layouts used by .NET 6–8.
// Missing, ambiguous, or non-executable targets leave both offsets unset.
func ResolveTraceProbes(file *elf.File) (TraceProbes, error) {
	if file.Class != elf.ELFCLASS64 || file.Data != elf.ELFDATA2LSB || file.Machine != elf.EM_X86_64 || file.Type != elf.ET_DYN {
		return TraceProbes{}, errors.New("CoreCLR tracing requires a Linux amd64 shared library")
	}
	relocations, err := clrRelocations(file)
	if err != nil {
		return TraceProbes{}, err
	}
	var probes TraceProbes
	for _, probe := range []struct {
		name   string
		offset *uint64
	}{
		{"EventActivityIdControl", &probes.ActivityControl},
		{"WriteEventData", &probes.WriteEventData},
	} {
		offset, err := resolveCLRRegistration(file, relocations, probe.name)
		if err != nil {
			return TraceProbes{}, fmt.Errorf("resolving CoreCLR %s: %w", probe.name, err)
		}
		*probe.offset = offset
	}
	return probes, nil
}

func clrRelocations(file *elf.File) (map[uint64]uint64, error) {
	relocations := make(map[uint64]uint64)
	for _, section := range file.Sections {
		if section.Type != elf.SHT_RELA || section.Flags&elf.SHF_ALLOC == 0 {
			continue
		}
		if section.Entsize != clrRelaSize || section.Size%clrRelaSize != 0 || section.Size > maximumCLRSectionSize {
			return nil, errors.New("invalid CoreCLR relocation section")
		}
		data, err := section.Data()
		if err != nil {
			return nil, fmt.Errorf("reading CoreCLR relocations: %w", err)
		}
		for len(data) >= clrRelaSize {
			address := binary.LittleEndian.Uint64(data)
			info := binary.LittleEndian.Uint64(data[8:])
			value := binary.LittleEndian.Uint64(data[16:])
			if info == uint64(elf.R_X86_64_RELATIVE) {
				if _, exists := relocations[address]; exists {
					return nil, errors.New("duplicate CoreCLR relative relocation")
				}
				relocations[address] = value
			}
			data = data[clrRelaSize:]
		}
	}
	return relocations, nil
}

func resolveCLRRegistration(file *elf.File, relocations map[uint64]uint64, name string) (uint64, error) {
	candidates := make(map[uint64]struct{})
	for _, section := range file.Sections {
		if section.Type != elf.SHT_PROGBITS || section.Flags&elf.SHF_ALLOC == 0 || section.Flags&elf.SHF_EXECINSTR != 0 {
			continue
		}
		if section.Size > maximumCLRSectionSize {
			return 0, errors.New("CoreCLR data section exceeds size limit")
		}
		data, err := section.Data()
		if err != nil {
			return 0, err
		}
		for _, layout := range []struct {
			name  string
			delta int64
		}{
			// minipal::Entry stores {name, method}; .NET 6 ECFunc stores
			// the function pointer immediately before its name pointer.
			{"EventPipeInternal_" + name, 8},
			{name, -8},
		} {
			token := append([]byte(layout.name), 0)
			for start := 0; start < len(data); {
				position := bytes.Index(data[start:], token)
				if position < 0 {
					break
				}
				position += start
				start = position + len(token)
				if position != 0 && data[position-1] != 0 {
					continue
				}
				nameAddress := section.Addr + uint64(position)
				if nameAddress < section.Addr {
					return 0, errors.New("CoreCLR name address overflow")
				}
				for address, value := range relocations {
					if value != nameAddress || address < 8 || address > ^uint64(0)-8 {
						continue
					}
					target, ok := relocations[uint64(int64(address)+layout.delta)]
					if !ok {
						continue
					}
					if offset, ok := clrExecutableOffset(file, target); ok {
						candidates[offset] = struct{}{}
					}
				}
			}
		}
	}
	if len(candidates) != 1 {
		return 0, fmt.Errorf("expected one executable registration, found %d", len(candidates))
	}
	var selected uint64
	for offset := range candidates {
		selected = offset
	}
	return selected, nil
}

func clrExecutableOffset(file *elf.File, address uint64) (uint64, bool) {
	var offset uint64
	matches := 0
	for _, program := range file.Progs {
		if program.Type != elf.PT_LOAD || program.Flags&elf.PF_X == 0 || address < program.Vaddr || address-program.Vaddr >= program.Filesz {
			continue
		}
		candidate := program.Off + (address - program.Vaddr)
		if candidate < program.Off || candidate == 0 {
			return 0, false
		}
		offset = candidate
		matches++
	}
	return offset, matches == 1
}
