// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// database.go builds and maintains the JSON offset database used by make update-offsets.
// It retains compiler identities and independent library measurements, and writes database
// updates atomically.

package rustabi // import "go.opentelemetry.io/obi/internal/rustabi"

import (
	"bytes"
	"debug/elf"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
)

func Inspect(path string) (Measurement, error) {
	f, err := elf.Open(path)
	if err != nil {
		return Measurement{}, err
	}

	defer f.Close()

	build, err := ReadCompiler(f)
	if err != nil {
		return Measurement{}, err
	}

	if build.Rustc == "" {
		return Measurement{}, fmt.Errorf("rust compiler version missing in %s", path)
	}

	crates, err := ReadCrates(f)
	if err != nil {
		return Measurement{}, err
	}

	reader, err := newLayoutReader(f)
	if err != nil {
		return Measurement{}, err
	}

	result := Measurement{Compiler: Profile{Arch: build.Arch, Rustc: build.Rustc, CompilerCommit: build.CompilerCommit}}
	for _, spec := range measuredTypes {
		if len(reader.typeEntryOffsets[spec.name]) == 0 {
			continue
		}

		record, err := reader.measure(spec)
		if err != nil {
			return Measurement{}, err
		}

		versions := crates[spec.library]
		if spec.library == "rustc" {
			versions = []string{build.Rustc}
		}

		if len(versions) == 0 {
			return Measurement{}, fmt.Errorf("version missing for %s", spec.library)
		}

		for _, version := range versions {
			record.Arch, record.Rustc, record.CompilerCommit = build.Arch, build.Rustc, build.CompilerCommit
			record.Version = version
			result.Types = append(result.Types, record)
		}
	}

	return result, nil
}

func Load(path string) (Database, error) {
	var database Database

	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return database, nil
	}

	if err != nil {
		return database, err
	}

	err = json.Unmarshal(data, &database)

	return database, err
}

func (d *Database) Add(measured Measurement) error {
	next := *d
	next.Profiles = slices.Clone(d.Profiles)
	next.Types = slices.Clone(d.Types)
	compiler := measured.Compiler

	if !slices.Contains(next.Profiles, compiler) {
		next.Profiles = append(next.Profiles, compiler)
	}

	for _, record := range measured.Types {
		found := false
		for _, existing := range next.Types {
			if existing.Arch != record.Arch || existing.Rustc != record.Rustc || existing.CompilerCommit != record.CompilerCommit ||
				existing.Library != record.Library || existing.Version != record.Version || existing.Type != record.Type {
				continue
			}

			if existing.Size != record.Size || existing.BytesSize != record.BytesSize || !maps.Equal(existing.Fields, record.Fields) {
				return fmt.Errorf("conflicting offsets for %s %s %s on rustc %s/%s",
					record.Library, record.Version, record.Type, record.Rustc, record.Arch)
			}

			found = true
			break
		}

		if !found {
			next.Types = append(next.Types, record)
		}
	}

	*d = next

	return nil
}

func compareJSON[T any](a, b T) int {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)

	return bytes.Compare(x, y)
}

func (d *Database) Write(path string) error {
	slices.SortFunc(d.Profiles, compareJSON[Profile])
	slices.SortFunc(d.Types, compareJSON[TypeOffsets])

	var data bytes.Buffer
	encoder := json.NewEncoder(&data)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")

	if err := encoder.Encode(d); err != nil {
		return err
	}

	temporary, err := os.CreateTemp(filepath.Dir(path), ".rust-offsets-*")
	if err != nil {
		return err
	}

	defer os.Remove(temporary.Name())

	if _, err := temporary.Write(data.Bytes()); err != nil {
		_ = temporary.Close()
		return err
	}

	if err := temporary.Chmod(0o644); err != nil {
		_ = temporary.Close()
		return err
	}

	if err := temporary.Close(); err != nil {
		return err
	}

	return os.Rename(temporary.Name(), path)
}
