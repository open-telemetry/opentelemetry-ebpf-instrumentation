// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package dotnet // import "go.opentelemetry.io/obi/pkg/internal/dotnet"

import (
	"bytes"
	"cmp"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"sync"
	"unsafe"
)

const (
	// This is an aggregate input and scratch-allocation budget, not a CLR limit.
	// See devdocs/runtimes/dotnet-probe-resolution.md for the accounting.
	maximumCLRResolverBytes = 64 << 20
	clrRelaSize             = 24 // Elf64_Rela: offset, info, and addend.
)

// Keep simultaneous process discovery from multiplying the resolver's scratch budget.
var clrResolverMu sync.Mutex

type clrRelocation struct{ address, value uint64 }

type clrRelocationIndex struct {
	entries []clrRelocation
	byValue []uint32
}

// TraceProbes contains file offsets for native CoreCLR entry points, including
// stripped binaries whose QCall registrations retain the function names.
type TraceProbes struct {
	ActivityControl uint64
	WriteEventData  uint64
}

// ResolveTraceProbes accepts the Linux amd64 and arm64 QCall layouts used by .NET 6–8.
// Missing, ambiguous, or non-executable targets leave both offsets unset.
func ResolveTraceProbes(file *elf.File) (TraceProbes, error) {
	if file.Class != elf.ELFCLASS64 || file.Data != elf.ELFDATA2LSB || (file.Machine != elf.EM_X86_64 && file.Machine != elf.EM_AARCH64) || file.Type != elf.ET_DYN {
		return TraceProbes{}, errors.New("CoreCLR tracing requires a Linux amd64 or arm64 shared library")
	}
	clrResolverMu.Lock()
	defer clrResolverMu.Unlock()
	count, scratchSize, err := clrResolverBudget(file)
	if err != nil {
		return TraceProbes{}, err
	}
	scratch := make([]byte, scratchSize)
	relocations, err := clrRelocations(file, count, scratch)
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
		offset, err := resolveCLRRegistration(file, relocations, scratch, probe.name)
		if err != nil {
			return TraceProbes{}, fmt.Errorf("resolving CoreCLR %s: %w", probe.name, err)
		}
		*probe.offset = offset
	}
	return probes, nil
}

func clrResolverBudget(file *elf.File) (int, int, error) {
	var input, count, scratch, sections uint64
	for _, section := range file.Sections {
		if !clrScannedSection(section) {
			continue
		}
		if section.Size > maximumCLRResolverBytes-input {
			return 0, 0, errors.New("CoreCLR resolver input exceeds byte budget")
		}
		if section.Flags&elf.SHF_COMPRESSED != 0 || section.ReaderAt == nil {
			return 0, 0, errors.New("unsupported CoreCLR allocated section")
		}
		if section.Size > ^uint64(0)-section.Addr {
			return 0, 0, errors.New("CoreCLR section address overflow")
		}
		sections++
		input += section.Size
		scratch = max(scratch, section.Size)
		if section.Type == elf.SHT_RELA {
			if section.Entsize != clrRelaSize || section.Size%clrRelaSize != 0 {
				return 0, 0, errors.New("invalid CoreCLR relocation section")
			}
			count += section.Size / clrRelaSize
		}
	}
	// The two indexes have fixed capacity; section reads reuse one scratch buffer.
	const bytesPerRelocation = uint64(unsafe.Sizeof(clrRelocation{}) + unsafe.Sizeof(uint32(0)))
	rangeBytes := sections * uint64(unsafe.Sizeof((*elf.Section)(nil)))
	if rangeBytes > maximumCLRResolverBytes-scratch || count > (maximumCLRResolverBytes-scratch-rangeBytes)/bytesPerRelocation {
		return 0, 0, errors.New("CoreCLR resolver scratch exceeds byte budget")
	}
	ranges := make([]*elf.Section, 0, int(sections))
	for _, section := range file.Sections {
		if clrScannedSection(section) && section.Size != 0 {
			ranges = append(ranges, section)
		}
	}
	slices.SortFunc(ranges, func(a, b *elf.Section) int { return cmp.Compare(a.Addr, b.Addr) })
	for i := 1; i < len(ranges); i++ {
		if ranges[i-1].Addr+ranges[i-1].Size > ranges[i].Addr {
			return 0, 0, errors.New("overlapping CoreCLR allocated sections")
		}
	}
	return int(count), int(scratch), nil
}

func clrScannedSection(section *elf.Section) bool {
	return section.Flags&elf.SHF_ALLOC != 0 && (section.Type == elf.SHT_RELA ||
		(section.Type == elf.SHT_PROGBITS && section.Flags&elf.SHF_EXECINSTR == 0))
}

func readCLRSection(section *elf.Section, scratch []byte) ([]byte, error) {
	data := scratch[:int(section.Size)]
	if len(data) == 0 {
		return data, nil
	}
	_, err := section.ReadAt(data, 0)
	return data, err
}

func clrRelocations(file *elf.File, count int, scratch []byte) (clrRelocationIndex, error) {
	relative := uint64(elf.R_X86_64_RELATIVE)
	if file.Machine == elf.EM_AARCH64 {
		relative = uint64(elf.R_AARCH64_RELATIVE)
	}
	index := clrRelocationIndex{entries: make([]clrRelocation, 0, count)}
	for _, section := range file.Sections {
		if section.Type != elf.SHT_RELA || section.Flags&elf.SHF_ALLOC == 0 {
			continue
		}
		data, err := readCLRSection(section, scratch)
		if err != nil {
			return clrRelocationIndex{}, fmt.Errorf("reading CoreCLR relocations: %w", err)
		}
		for len(data) >= clrRelaSize {
			address := binary.LittleEndian.Uint64(data)
			info := binary.LittleEndian.Uint64(data[8:])
			value := binary.LittleEndian.Uint64(data[16:])
			if info == relative {
				index.entries = append(index.entries, clrRelocation{address: address, value: value})
			}
			data = data[clrRelaSize:]
		}
	}
	slices.SortFunc(index.entries, func(a, b clrRelocation) int { return cmp.Compare(a.address, b.address) })
	index.byValue = make([]uint32, len(index.entries))
	for i := range index.entries {
		if i != 0 && index.entries[i-1].address == index.entries[i].address {
			return clrRelocationIndex{}, errors.New("duplicate CoreCLR relative relocation")
		}
		index.byValue[i] = uint32(i)
	}
	slices.SortFunc(index.byValue, func(a, b uint32) int { return cmp.Compare(index.entries[a].value, index.entries[b].value) })
	return index, nil
}

func (r clrRelocationIndex) lookup(address uint64) (uint64, bool) {
	i, ok := slices.BinarySearchFunc(r.entries, address, func(entry clrRelocation, value uint64) int { return cmp.Compare(entry.address, value) })
	if !ok {
		return 0, false
	}
	return r.entries[i].value, true
}

func (r clrRelocationIndex) references(value uint64) []uint32 {
	first, ok := slices.BinarySearchFunc(r.byValue, value, func(i uint32, value uint64) int { return cmp.Compare(r.entries[i].value, value) })
	if !ok {
		return nil
	}
	end := first + 1
	for end < len(r.byValue) && r.entries[r.byValue[end]].value == value {
		end++
	}
	return r.byValue[first:end]
}

func resolveCLRRegistration(file *elf.File, relocations clrRelocationIndex, scratch []byte, name string) (uint64, error) {
	var selected uint64
	// minipal::Entry stores {name, method}; .NET 6 ECFunc stores the
	// function pointer immediately before its name pointer.
	layouts := [...]struct {
		token []byte
		delta int64
	}{
		{append([]byte("EventPipeInternal_"+name), 0), 8},
		{append([]byte(name), 0), -8},
	}
	for _, section := range file.Sections {
		if section.Type != elf.SHT_PROGBITS || section.Flags&elf.SHF_ALLOC == 0 || section.Flags&elf.SHF_EXECINSTR != 0 {
			continue
		}
		data, err := readCLRSection(section, scratch)
		if err != nil {
			return 0, err
		}
		for _, layout := range layouts {
			token := layout.token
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
				for _, reference := range relocations.references(nameAddress) {
					address := relocations.entries[reference].address
					if address < 8 || address > ^uint64(0)-8 {
						continue
					}
					target, ok := relocations.lookup(uint64(int64(address) + layout.delta))
					if !ok {
						continue
					}
					if offset, ok := clrExecutableOffset(file, target); ok {
						if selected != 0 && selected != offset {
							return 0, errors.New("expected one executable registration, found 2")
						}
						selected = offset
					}
				}
			}
		}
	}
	if selected == 0 {
		return 0, errors.New("expected one executable registration, found 0")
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
