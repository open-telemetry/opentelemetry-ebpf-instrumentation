// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// select.go assembles the process configuration from independently measured
// library types. Missing offsets leave compiler-only Tokio tracking available.

package rustabi // import "go.opentelemetry.io/obi/internal/rustabi"

import (
	"errors"
	"fmt"
	"maps"
	"slices"

	"golang.org/x/mod/semver"
)

// SelectLayouts selects each library's offsets for this compiler and architecture.
// Multiple linked versions must agree because a probe does not identify the owning crate version.
func SelectLayouts(build Build, database Database) (*Layouts, error) {
	build = database.InferBuild(build)
	if err := database.CheckCompiler(build); err != nil {
		return nil, err
	}

	if len(build.Crates["rustls"]) == 0 {
		return &Layouts{}, nil
	}

	records := map[string]TypeOffsets{}
	for _, spec := range rustlsTypes(build.Crates["rustls"]) {
		record, err := selectType(build, database, spec)
		if err != nil {
			return &Layouts{}, err
		}
		records[spec.name] = record
	}

	reader, common := records[readerType], records[commonType]
	client, server := records[clientType], records[serverType]
	if client.Fields["common"] != server.Fields["common"] {
		return &Layouts{}, errors.New("rustls client and server CommonState offsets differ")
	}

	config := Layouts{
		ReaderBuffer: reader.Fields["buffer"], TLSCommon: client.Fields["common"],
		TLSPlaintext: common.Fields["plaintext"], TLSSendable: common.Fields["sendable"],
		TLSDecrypter: common.Fields["decrypter"], TLSEncrypter: common.Fields["encrypter"], Rustls: 1,
	}

	for _, version := range build.Crates["rustls"] {
		external := uint8(0)
		if newRustTLS(version) {
			external = 1
		}
		if version != build.Crates["rustls"][0] && external != config.TLSExternalDeframer {
			return &Layouts{}, errors.New("linked Rustls versions use different deframer arguments")
		}
		config.TLSExternalDeframer = external
	}

	if config.TLSExternalDeframer != 0 {
		deframer := records[deframerType]
		config.TLSDeframerPointer, config.TLSDeframerUsed = deframer.Fields["ptr"], deframer.Fields["used"]
	}

	return &config, nil
}

func selectType(build Build, database Database, spec typeMeasurement) (TypeOffsets, error) {
	versions := build.Crates[spec.library]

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

			if !compilerCommitsMatch(build.CompilerCommit, record.CompilerCommit) {
				continue
			}

			if err := validateType(record, spec); err != nil {
				return TypeOffsets{}, err
			}

			if selected.Type != "" && !maps.Equal(selected.Fields, record.Fields) {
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
	for field := range spec.fields {
		offset, ok := record.Fields[field]
		if !ok || offset > maxRustFieldOffset-rustWordSize {
			return fmt.Errorf("missing or invalid recorded %s.%s offset", record.Type, field)
		}
	}

	return nil
}

func rustlsTypes(versions []string) []typeMeasurement {
	specs := []typeMeasurement{readerMeasurement, commonMeasurement, clientMeasurement, serverMeasurement}
	if slices.ContainsFunc(versions, newRustTLS) {
		return append(specs, deframerMeasurement)
	}

	return specs
}

func newRustTLS(version string) bool {
	return semver.Compare("v"+version, "v0.22.1") >= 0
}
