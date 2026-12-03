// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// select.go assembles the process configuration from independently measured
// library types. Missing offsets leave compiler-only Tokio tracking available.

package rustabi // import "go.opentelemetry.io/obi/internal/rustabi"

import (
	"errors"
	"fmt"
	"maps"
)

// SelectLayouts selects each library's offsets for this compiler and architecture.
// Multiple linked versions must agree because a probe does not identify the owning crate version.
func SelectLayouts(build Build, database Database) (*Layouts, error) {
	build = database.InferBuild(build)
	if err := database.CheckCompiler(build); err != nil {
		return nil, err
	}

	var config Layouts
	if len(build.Crates["http"]) == 0 {
		return &config, nil
	}

	vector, vectorErr := selectType(build, database, vectorMeasurement)
	if vectorErr == nil {
		config.VecPtr, config.VecLen, config.VecCap = vector.Fields["ptr"], vector.Fields["len"], vector.Fields["cap"]
	}

	bytes, bytesErr := selectType(build, database, bytesMeasurement)
	headers, headerErr := selectType(build, database, headersMeasurement)
	bucket, bucketErr := selectType(build, database, bucketMeasurement)
	if err := errors.Join(vectorErr, bytesErr, headerErr, bucketErr); err != nil {
		return &config, err
	}

	if bucket.BytesSize != bytes.Size {
		return &config, fmt.Errorf("header bucket requires Bytes size %d, selected %d", bucket.BytesSize, bytes.Size)
	}

	config.HeaderEntries = headers.Fields["ptr"]
	config.HeaderCount = headers.Fields["len"]
	config.BucketSize = bucket.Size
	config.NamePtr = bucket.Fields["name"] + bytes.Fields["ptr"]
	config.NameLen = bucket.Fields["name"] + bytes.Fields["len"]
	config.ValuePtr = bucket.Fields["value"] + bytes.Fields["ptr"]
	config.ValueLen = bucket.Fields["value"] + bytes.Fields["len"]
	for _, offset := range []uint32{config.NamePtr, config.NameLen, config.ValuePtr, config.ValueLen} {
		if uint64(offset)+rustWordSize > uint64(config.BucketSize) {
			return &Layouts{VecPtr: config.VecPtr, VecLen: config.VecLen, VecCap: config.VecCap}, errors.New("recorded header fields exceed bucket size")
		}
	}

	config.HTTP1 = 1
	return &config, nil
}

func selectType(build Build, database Database, spec typeMeasurement) (TypeOffsets, error) {
	versions := build.Crates[spec.library]
	if spec.library == "rustc" {
		versions = []string{build.Rustc}
	}

	if len(versions) == 0 {
		return TypeOffsets{}, fmt.Errorf("cannot identify %s version", spec.library)
	}

	var selected TypeOffsets
	for _, version := range versions {
		found := false
		for _, record := range database.Types {
			if record.Arch != build.Arch || record.Rustc != build.Rustc || record.Library != spec.library || record.Version != version || record.Type != spec.name {
				continue
			}

			if build.CompilerCommit != "" && record.CompilerCommit != "" && record.CompilerCommit != build.CompilerCommit {
				continue
			}

			if err := validateType(record, spec); err != nil {
				return TypeOffsets{}, err
			}

			if selected.Type != "" && (selected.Size != record.Size || selected.BytesSize != record.BytesSize || !maps.Equal(selected.Fields, record.Fields)) {
				return TypeOffsets{}, fmt.Errorf("conflicting recorded offsets for %s", spec.name)
			}

			selected = record
			found = true
		}

		if !found {
			return TypeOffsets{}, fmt.Errorf("no recorded offsets for %s %s %s on rustc %s/%s", spec.library, version, spec.name, build.Rustc, build.Arch)
		}
	}

	return selected, nil
}

func validateType(record TypeOffsets, spec typeMeasurement) error {
	if record.Size == 0 || record.Size > maxRustFieldOffset {
		return fmt.Errorf("invalid recorded size for %s", record.Type)
	}

	for field, spec := range spec.fields {
		offset, ok := record.Fields[field]
		if !ok || offset >= record.Size || uint64(offset)+uint64(spec.size) > uint64(record.Size) {
			return fmt.Errorf("missing or invalid recorded %s.%s offset", record.Type, field)
		}
	}

	return nil
}
