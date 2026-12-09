// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package goexec // import "go.opentelemetry.io/obi/pkg/internal/goexec"

import (
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"reflect"

	"go.opentelemetry.io/obi/internal/goabi"
)

// Empty interfaces contain a type pointer, rather than an itab. Locate the
// Redis message type even when no static Stringer itab or DWARF was retained.
func (in *inspection) findGoPointerType(name string) (uint64, error) {
	ef := in.elf
	links := ef.Section(".typelink")
	if links == nil {
		links = ef.Section(".data.rel.ro.typelink")
	}
	if links != nil {
		types := ef.Section(".rodata")
		if relro := ef.Section(".data.rel.ro"); relro != nil {
			types = relro
		}
		if types == nil {
			return 0, errors.New("missing Go types section")
		}
		data, err := links.Data()
		if err != nil {
			return 0, err
		}
		if len(data)%4 != 0 {
			return 0, errors.New("truncated Go type links")
		}
		// These type headers have the same layout on the supported 64-bit Go ABIs.
		metadata := goabi.TypeMetadata{
			TypeTFlagOffset: 20, TypeKindOffset: 23,
			TypeNameOffset: 40, TFlagSize: 1, KindSize: 1, NameOffsetSize: 4,
			TFlagExtraStarMask: 2, TFlagUncommonMask: 1, PointerKind: 22,
			PointerUncommonOffset: 56, UncommonPkgPathOffset: 0,
		}
		for len(data) > 0 {
			offset := int32(ef.ByteOrder.Uint32(data))
			data = data[4:]
			if offset < 0 {
				continue
			}
			addr := types.Addr + uint64(offset)
			n, err := goTypeName(ef, types.Addr, addr, &metadata)
			if err == nil && n == name {
				return addr, nil
			}
		}
		return 0, nil
	}
	abi, err := in.runtimeABI()
	if err != nil {
		return 0, err
	}
	md, err := in.moduledata()
	if err != nil {
		return 0, err
	}
	types := resolveAddr(ef, md.addr+abi.Moduledata.Types, buildRelocationInfo(ef))
	length := readAddr(ef, md.addr+abi.Moduledata.TypeDescLen)
	if types == 0 || length < 8 || length > ^uint64(0)-types {
		return 0, errors.New("invalid Go type descriptors")
	}
	metadata := abi.TypeMetadata
	if metadata == nil {
		return 0, errors.New("missing Go type metadata ABI")
	}
	end := types + length
	for addr := types + 8; addr < end; {
		var typ goABIType
		data, err := readVirtualMemory(ef, addr, uint64(binary.Size(typ)))
		if err != nil {
			return 0, err
		}
		if _, err := binary.Decode(data, ef.ByteOrder, &typ); err != nil {
			return 0, err
		}
		if reflect.Kind(typ.Kind&goKindMask) == reflect.Pointer {
			n, err := goTypeName(ef, types, addr, metadata)
			if err != nil {
				return 0, err
			}
			if n == name {
				return addr, nil
			}
		}
		size, err := goTypeDescriptorSize(ef, addr, typ, metadata)
		if err != nil {
			return 0, err
		}
		if size == 0 || size > end-addr {
			return 0, errors.New("truncated Go type descriptor")
		}
		addr = (addr + size + 7) &^ 7
	}
	return 0, nil
}

// Match internal/abi.Type.DescriptorSize: kind header, uncommon metadata,
// trailing parameters/fields, then methods. Go 1.27 packs these contiguously.
func goTypeDescriptorSize(ef *elf.File, addr uint64, typ goABIType, abi *goabi.TypeMetadata) (uint64, error) {
	kind := reflect.Kind(typ.Kind & goKindMask)
	if kind < reflect.Bool || kind > reflect.UnsafePointer {
		return 0, fmt.Errorf("invalid Go type kind %d", kind)
	}
	base := abi.UncommonTypeOffset(typ.Kind)
	size := base
	if typ.TFlag&goTFlagUncommon != 0 {
		var uncommon goUncommonType
		data, err := readVirtualMemory(ef, addr+base, uint64(binary.Size(uncommon)))
		if err != nil {
			return 0, err
		}
		if _, err := binary.Decode(data, ef.ByteOrder, &uncommon); err != nil {
			return 0, err
		}
		size += uint64(binary.Size(uncommon)) + uint64(uncommon.Mcount)*uint64(binary.Size(goMethod{}))
	}
	switch kind {
	case reflect.Func:
		data, err := readVirtualMemory(ef, addr+abi.TypeSize, 4)
		if err != nil {
			return 0, err
		}
		size += (uint64(ef.ByteOrder.Uint16(data)) + uint64(ef.ByteOrder.Uint16(data[2:])&0x7fff)) * 8
	case reflect.Interface, reflect.Struct:
		count := readAddr(ef, addr+base-8)
		entrySize := uint64(8) // internal/abi.Imethod
		if kind == reflect.Struct {
			entrySize = 24
		} // internal/abi.StructField
		if count > (^uint64(0)-size)/entrySize {
			return 0, errors.New("go type descriptor overflows")
		}
		size += count * entrySize
	}
	return size, nil
}
