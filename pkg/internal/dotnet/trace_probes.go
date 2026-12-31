// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package dotnet // import "go.opentelemetry.io/obi/pkg/internal/dotnet"

import (
	"bytes"
	"cmp"
	"debug/elf"
	"errors"
	"fmt"
	"slices"
	"unsafe"

	"go.opentelemetry.io/obi/pkg/internal/fastelf"
	"go.opentelemetry.io/obi/pkg/internal/procs"
)

const (
	// maximumCLRResolverBytes caps the section input and the combined buffer or
	// mapping and index payloads. It excludes ELF metadata and Go runtime overhead.
	// See devdocs/runtimes/dotnet-probe-resolution.md for the accounting.
	maximumCLRResolverBytes = 64 << 20
	clrRelocationIndexBytes = uint64(unsafe.Sizeof(clrRelocation{}) + unsafe.Sizeof(uint32(0)))
	clrRelaSize             = 24 // Elf64_Rela: offset, info, and addend.
)

// clrRelocation describes a pointer before the loader adds the library's base
// address. address is the pointer slot's virtual address; value is the target's
// virtual address from the relocation addend. Neither is a file offset.
type clrRelocation struct{ address, value uint64 }

// clrRelocationIndex supports following registration pointers in either direction.
// entries is sorted by slot address; byValue indexes entries by target address.
type clrRelocationIndex struct {
	entries []clrRelocation
	byValue []uint32
}

// TraceProbes contains offsets into a CoreCLR library file for attaching uprobes
// that observe activity IDs and EventPipe writes.
type TraceProbes struct {
	// ActivityControl identifies EventActivityIdControl, which gets or sets the
	// current thread's activity ID.
	ActivityControl uint64

	// WriteEventData identifies the native entry point for writing EventPipe events.
	WriteEventData uint64
}

// ResolveTraceProbes locates the native tracing entry points in a CoreCLR shared
// library, including builds without a symbol table. It follows the ECFunc and
// QCall registrations used by .NET 6–10 on Linux amd64 and arm64.
//
// On success, both offsets identify executable targets backed by file data.
// Resolution errors, including missing or ambiguous registrations and exceeded
// per-call resource limits, leave both offsets zero. The caller must keep file's
// backing reader open for the duration of the call.
func ResolveTraceProbes(file *elf.File) (TraceProbes, error) {
	if file.Class != elf.ELFCLASS64 || (file.Machine != elf.EM_X86_64 && file.Machine != elf.EM_AARCH64) || file.Type != elf.ET_DYN {
		return TraceProbes{}, errors.New("CoreCLR tracing requires a Linux amd64 or arm64 shared library")
	}
	count, scratchSize, err := clrResolverBudget(file)
	if err != nil {
		return TraceProbes{}, err
	}
	reader := newCLRSectionReader(file, count, scratchSize)
	if reader.mapped != nil {
		defer reader.mapped.Close()
	}
	relocations, err := clrRelocations(file, count, reader)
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
		offset, err := resolveCLRRegistration(file, relocations, reader, probe.name)
		if err != nil {
			return TraceProbes{}, fmt.Errorf("resolving CoreCLR %s: %w", probe.name, err)
		}
		*probe.offset = offset
	}
	return probes, nil
}

// clrResolverBudget validates section ranges and sizes before reading contents.
// It returns the total RELA entry count, including entries the resolver may skip,
// and the largest scanned section size. These bound the relocation indexes and
// reusable section buffer under the per-call input and allocation limits.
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
	rangeBytes := sections * uint64(unsafe.Sizeof((*elf.Section)(nil)))
	if rangeBytes > maximumCLRResolverBytes-scratch || count > (maximumCLRResolverBytes-scratch-rangeBytes)/clrRelocationIndexBytes {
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

// clrScannedSection selects allocated relocation tables and data that may contain
// registration names. Executable code and sections absent from memory are skipped.
func clrScannedSection(section *elf.Section) bool {
	return section.Flags&elf.SHF_ALLOC != 0 && (section.Type == elf.SHT_RELA ||
		(section.Type == elf.SHT_PROGBITS && section.Flags&elf.SHF_EXECINSTR == 0))
}

// clrSectionReader borrows mapped contents when possible, otherwise reusing one
// buffer. Slices returned by read remain valid only until the next read or unmap.
type clrSectionReader struct {
	mapped  *fastelf.ElfContext
	scratch []byte
}

// The budget must be validated before opening a reader. Count all section pointers
// conservatively when reserving room for indexes alongside the mapped file.
func newCLRSectionReader(file *elf.File, count, scratchSize int) clrSectionReader {
	indexBytes := uint64(count)*clrRelocationIndexBytes + uint64(len(file.Sections))*uint64(unsafe.Sizeof((*elf.Section)(nil)))
	if indexBytes < maximumCLRResolverBytes {
		mapped, err := fastelf.NewElfContextFromELF(file, int64(maximumCLRResolverBytes-indexBytes))
		if err == nil {
			return clrSectionReader{mapped: mapped}
		}
	}
	// Non-native byte order, non-file readers, and files too large to map retain
	// the bounded buffered path.
	return clrSectionReader{scratch: make([]byte, scratchSize)}
}

func (r clrSectionReader) read(section *elf.Section) ([]byte, error) {
	if r.mapped != nil {
		data, ok := r.mapped.SectionData(&fastelf.Elf64_Shdr{Offset: section.Offset, Size: section.Size})
		if !ok {
			return nil, errors.New("CoreCLR section exceeds mapped file bounds")
		}
		return data, nil
	}
	data := r.scratch[:int(section.Size)]
	if len(data) == 0 {
		return data, nil
	}
	_, err := section.ReadAt(data, 0)
	return data, err
}

// clrRelocations indexes relative relocations for file's machine and rejects
// duplicate pointer slots. Other relocation types are ignored. The caller must
// first validate file with clrResolverBudget, then supply its entry count and
// a reader opened within that budget.
func clrRelocations(file *elf.File, count int, reader clrSectionReader) (clrRelocationIndex, error) {
	relative := uint64(elf.R_X86_64_RELATIVE)
	if file.Machine == elf.EM_AARCH64 {
		relative = uint64(elf.R_AARCH64_RELATIVE)
	}
	index := clrRelocationIndex{entries: make([]clrRelocation, 0, count)}
	for _, section := range file.Sections {
		if section.Type != elf.SHT_RELA || section.Flags&elf.SHF_ALLOC == 0 {
			continue
		}
		data, err := reader.read(section)
		if err != nil {
			return clrRelocationIndex{}, fmt.Errorf("reading CoreCLR relocations: %w", err)
		}
		for len(data) >= clrRelaSize {
			address := file.ByteOrder.Uint64(data)
			info := file.ByteOrder.Uint64(data[8:])
			value := file.ByteOrder.Uint64(data[16:])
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

// lookup follows the pointer at address. Both address and the returned target
// are virtual addresses before the loader adds the library's base address.
func (r clrRelocationIndex) lookup(address uint64) (uint64, bool) {
	i, ok := slices.BinarySearchFunc(r.entries, address, func(entry clrRelocation, value uint64) int { return cmp.Compare(entry.address, value) })
	if !ok {
		return 0, false
	}
	return r.entries[i].value, true
}

// references finds pointer slots targeting value. The result contains indexes
// into r.entries and aliases r.byValue; callers must not modify it.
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

// resolveCLRRegistration follows a method name's registration to an executable
// file offset. Multiple registrations may resolve to the same offset; different
// offsets for one name are ambiguous.
func resolveCLRRegistration(file *elf.File, relocations clrRelocationIndex, reader clrSectionReader, name string) (uint64, error) {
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
		data, err := reader.read(section)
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
					if offset, err := procs.ExecutableFileOffset(file, target); err == nil {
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
