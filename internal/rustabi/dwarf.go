// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// dwarf.go measures fixed library types in DWARF-enabled build fixtures.
// Application-dependent request and channel payloads are deliberately excluded.

package rustabi // import "go.opentelemetry.io/obi/internal/rustabi"

import (
	"debug/dwarf"
	"debug/elf"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"go.opentelemetry.io/obi/internal/dwarfutil"
)

const maxRustFieldOffset = 1 << 20

// typeOffset finds the DWARF entry for a decoded type even when several types share its name.
func (d *rustDwarfTypes) typeOffset(t dwarf.Type) (dwarf.Offset, error) {
	name := t.Common().Name
	if s, ok := t.(*dwarf.StructType); ok {
		name = s.StructName
	}

	for _, offset := range d.names[name] {
		candidate, err := d.data.Type(offset)
		if err == nil && candidate == t {
			return offset, nil
		}
	}

	return 0, fmt.Errorf("rust DWARF offset missing for %s", t)
}

// variant returns the payload type and byte offset of a named Rust enum variant.
func (d *rustDwarfTypes) variant(offset dwarf.Offset, name string) (uint32, dwarf.Type, error) {
	r := d.data.Reader()
	r.Seek(offset)

	parent, err := r.Next()
	if err != nil {
		return 0, nil, err
	}
	if parent == nil || !parent.Children {
		return 0, nil, fmt.Errorf("rust variant %s is missing", name)
	}

	// Rust stores each variant as enum -> variant part -> variant -> member.
	variantTags := [...]dwarf.Tag{dwarf.TagVariantPart, dwarf.TagVariant, dwarf.TagMember}
	for depth := 1; depth > 0; {
		e, err := r.Next()
		if err != nil {
			return 0, nil, err
		}
		if e == nil {
			break
		}

		if e.Tag == 0 {
			depth--
			continue
		}

		if e.Tag != variantTags[depth-1] {
			r.SkipChildren()
			continue
		}

		if depth == len(variantTags) && e.Val(dwarf.AttrName) == name {
			off, ok := e.Val(dwarf.AttrType).(dwarf.Offset)
			if !ok {
				return 0, nil, errors.New("rust variant type is missing")
			}

			base, ok := e.Val(dwarf.AttrDataMemberLoc).(int64)
			if !ok || base < 0 || base > maxRustFieldOffset {
				return 0, nil, errors.New("rust variant offset is invalid")
			}

			t, err := d.data.Type(off)
			return uint32(base), t, err
		}

		if depth == len(variantTags) {
			r.SkipChildren()
			continue
		}

		if e.Children {
			depth++
		}
	}

	return 0, nil, fmt.Errorf("rust variant %s is missing", name)
}

// path follows struct fields and enum variants to find the final type and its byte offset from the starting type.
func (d *rustDwarfTypes) path(t dwarf.Type, path ...string) (uint32, dwarf.Type, error) {
	var total uint32

	for _, name := range path {
		offset, field, err := rustDwarfField(t, name)
		if errors.Is(err, dwarfutil.ErrFieldNotFound) {
			typeOffset, lookupErr := d.typeOffset(t)
			if lookupErr != nil {
				return 0, nil, lookupErr
			}
			offset, field, err = d.variant(typeOffset, name)
		}
		if err != nil {
			return 0, nil, err
		}

		total += offset
		t = field
	}

	return total, t, nil
}

// The layout reader uses the qualified type names to find every linked definition.
// Nested fields and enum variants follow the type references within each definition.
type layoutReader struct {
	rustDwarfTypes
	typeEntryOffsets map[string][]dwarf.Offset
}

type rustDwarfTypes struct {
	data  *dwarf.Data
	names map[string][]dwarf.Offset
}

// newLayoutReader indexes the fixture's struct definitions by qualified and short name in one DWARF scan.
func newLayoutReader(f *elf.File) (*layoutReader, error) {
	d, err := f.DWARF()
	if err != nil {
		return nil, err
	}

	index := &layoutReader{
		rustDwarfTypes:   rustDwarfTypes{data: d, names: map[string][]dwarf.Offset{}},
		typeEntryOffsets: map[string][]dwarf.Offset{},
	}

	reader := d.Reader()
	var scopes []string
	for {
		entry, err := reader.Next()
		if err != nil || entry == nil {
			return index, err
		}

		if entry.Tag == 0 {
			if len(scopes) > 0 {
				scopes = scopes[:len(scopes)-1]
			}
			continue
		}

		name, _ := entry.Val(dwarf.AttrName).(string)
		if entry.Tag == dwarf.TagStructType && entry.Val(dwarf.AttrDeclaration) != true {
			var parts []string

			for _, scope := range scopes {
				if scope != "" {
					parts = append(parts, scope)
				}
			}

			parts = append(parts, name)
			qualifiedName := strings.Join(parts, "::")
			index.typeEntryOffsets[qualifiedName] = append(index.typeEntryOffsets[qualifiedName], entry.Offset)
			index.names[name] = append(index.names[name], entry.Offset)
		}

		if entry.Children {
			scope := ""
			if entry.Tag == dwarf.TagNamespace {
				scope = name
			}
			scopes = append(scopes, scope)
		}
	}
}

// rustDwarfField returns a nested struct field's type and byte offset, rejecting offsets above the Rust limit.
func rustDwarfField(t dwarf.Type, path ...string) (uint32, dwarf.Type, error) {
	offset, leaf, err := dwarfutil.FieldPath(t, path...)
	if err != nil {
		return 0, nil, err
	}

	if offset > maxRustFieldOffset {
		return 0, nil, fmt.Errorf("rust field %s offset %d exceeds %d", strings.Join(path, "."), offset, maxRustFieldOffset)
	}

	return uint32(offset), leaf, nil
}

const (
	vecType       = "alloc::vec::Vec<u8, alloc::alloc::Global>"
	bytesType     = "bytes::bytes::Bytes"
	headerMapType = "http::header::map::HeaderMap<http::header::value::HeaderValue>"
	bucketType    = "http::header::map::Bucket<http::header::value::HeaderValue>"
)

type measuredField struct {
	path string
	size int64
}

type typeMeasurement struct {
	library, name string
	fields        map[string]measuredField
}

// The pointer and usize fields are eight bytes on both supported architectures.
const rustWordSize = 8

var (
	vectorMeasurement = typeMeasurement{"rustc", vecType, map[string]measuredField{
		"ptr": {"buf.inner.ptr.pointer", rustWordSize}, "len": {"len", rustWordSize}, "cap": {"buf.inner.cap.__0", rustWordSize},
	}}
	bytesMeasurement = typeMeasurement{"bytes", bytesType, map[string]measuredField{
		"ptr": {"ptr", rustWordSize}, "len": {"len", rustWordSize},
	}}
	headersMeasurement = typeMeasurement{"http", headerMapType, map[string]measuredField{
		"ptr": {"entries.buf.inner.ptr.pointer", rustWordSize}, "len": {"entries.len", rustWordSize},
	}}
	bucketMeasurement = typeMeasurement{"http", bucketType, map[string]measuredField{
		"name": {"key.inner.Custom.__0.__0.bytes", 0}, "value": {"value.inner", 0},
	}}
	measuredTypes = []typeMeasurement{vectorMeasurement, bytesMeasurement, headersMeasurement, bucketMeasurement}
)

func (r *layoutReader) measure(spec typeMeasurement) (TypeOffsets, error) {
	var first TypeOffsets
	for i, offset := range r.typeEntryOffsets[spec.name] {
		t, err := r.data.Type(offset)
		if err != nil {
			return first, err
		}

		if t.Size() < 0 || t.Size() > maxRustFieldOffset {
			return first, fmt.Errorf("invalid size for %s", spec.name)
		}

		measured := TypeOffsets{Library: spec.library, Type: spec.name, Size: uint32(t.Size()), Fields: map[string]uint32{}}
		for field, spec := range spec.fields {
			offset, leaf, err := r.path(t, strings.Split(spec.path, ".")...)
			if err != nil {
				return first, fmt.Errorf("%s %s: %w", measured.Type, field, err)
			}

			if spec.size != 0 && leaf.Size() != spec.size {
				return first, fmt.Errorf("%s.%s has size %d, expected %d", measured.Type, field, leaf.Size(), spec.size)
			}

			if leaf.Size() < 0 || int64(offset)+leaf.Size() > t.Size() {
				return first, fmt.Errorf("%s.%s exceeds its containing type", measured.Type, field)
			}

			if measured.Type == bucketType {
				size, err := r.bucketBytesSize(leaf)
				if err != nil {
					return first, fmt.Errorf("%s.%s: %w", measured.Type, field, err)
				}
				if measured.BytesSize != 0 && measured.BytesSize != size {
					return first, errors.New("header bucket name and value have different Bytes sizes")
				}
				measured.BytesSize = size
			}

			measured.Fields[field] = offset
		}

		if i > 0 && (first.Size != measured.Size || first.BytesSize != measured.BytesSize || !maps.Equal(first.Fields, measured.Fields)) {
			return first, fmt.Errorf("conflicting offsets for %s", spec.name)
		}

		first = measured
	}

	return first, nil
}

func (r *layoutReader) bucketBytesSize(leaf dwarf.Type) (uint32, error) {
	offset, err := r.typeOffset(leaf)
	if err != nil {
		return 0, err
	}
	if !slices.Contains(r.typeEntryOffsets[bytesType], offset) {
		return 0, fmt.Errorf("expected %s", bytesType)
	}
	if leaf.Size() <= 0 || leaf.Size() > maxRustFieldOffset {
		return 0, errors.New("invalid embedded Bytes size")
	}
	return uint32(leaf.Size()), nil
}
