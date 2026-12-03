// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"go.opentelemetry.io/obi/internal/rustabi"
)

func (b *cargoBuilder) update(ctx context.Context, versions releaseConfig, opts options) error {
	compilers := opts.toolchains
	if len(compilers) == 0 {
		compilers = versions.Toolchains
		if !b.offline {
			tags, err := b.command(ctx, nil, "git", "ls-remote", "--tags", "https://github.com/rust-lang/rust.git")
			if err != nil {
				return err
			}
			compilers, err = latestToolchains(string(tags), compilers)
			if err != nil {
				return err
			}
		}
	}
	if !b.offline {
		for _, name := range slices.Sorted(maps.Keys(versions.Libraries)) {
			releases, err := discoverLibrary(ctx, name)
			if err != nil {
				return err
			}
			versions.Libraries[name] = releases
		}
	}
	targets := opts.targets
	if len(targets) == 0 {
		targets = versions.Targets
	}
	cases, err := selectCases(libraryCases(versions.Libraries), opts.cases)
	if err != nil {
		return err
	}
	if len(compilers) == 0 || len(targets) == 0 || len(cases) == 0 {
		return errors.New("compiler, target, and fixture selections must not be empty")
	}
	active := map[string]bool{}
	for _, compiler := range compilers {
		if err := b.installCompiler(ctx, compiler, targets); err != nil {
			return err
		}
		for _, c := range cases {
			manifest, err := b.prepare(ctx, c, compiler, "", true, opts.refreshLocks)
			if err != nil {
				return err
			}
			digest, err := fixtureDigest(b.root, c, filepath.Join(filepath.Dir(manifest), "Cargo.lock"))
			if err != nil {
				return err
			}
			for _, target := range targets {
				key := compiler + "/" + target + "/" + c.Name
				active[key] = true
				if err := b.measure(ctx, c, compiler, target, manifest, opts, key, digest); err != nil {
					return err
				}
			}
		}
	}
	if len(opts.toolchains) == 0 && len(opts.targets) == 0 && len(opts.cases) == 0 {
		versions.Toolchains = compilers
		if err := writeJSON(filepath.Join(b.root, versionsPath), versions); err != nil {
			return err
		}
		return b.prune(opts.output, active, cases)
	}
	return nil
}

func (b *cargoBuilder) installCompiler(ctx context.Context, compiler string, targets []string) error {
	if b.offline {
		return nil
	}
	_, err := b.command(ctx, nil, "rustup", "toolchain", "install", compiler, "--profile", "minimal", "--target", strings.Join(targets, ","))
	return err
}

func (b *cargoBuilder) measure(ctx context.Context, c fixtureCase, compiler, target, manifest string, opts options, key, digest string) error {
	database, err := rustabi.Load(opts.output)
	if err != nil {
		return err
	}
	if !opts.force && !opts.refreshLocks && database.Measurements[key] == digest {
		return nil
	}
	fmt.Fprintln(b.log, "Generating "+key)
	binary, err := b.build(ctx, c, compiler, target, manifest, true)
	if err != nil {
		return err
	}
	measured, err := rustabi.Inspect(binary)
	if err != nil {
		return err
	}
	return saveMeasurement(opts.output, measured, key, digest)
}

func fixtureDigest(root string, c fixtureCase, lock string) (string, error) {
	hash := sha256.New()
	encoded, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	hash.Write(encoded)
	files := []string{filepath.Join(root, fixturePath, "Cargo.toml"), filepath.Join(root, fixturePath, "library.rs"), lock}
	for _, dir := range []string{"scripts/rust-offsets", "internal/rustabi", "internal/dwarfutil"} {
		paths, err := filepath.Glob(filepath.Join(root, dir, "*.go"))
		if err != nil {
			return "", err
		}
		for _, path := range paths {
			if !strings.HasSuffix(path, "_test.go") {
				files = append(files, path)
			}
		}
	}
	for _, path := range files {
		data, err := os.ReadFile(path)
		if err != nil {
			return "", err
		}
		hash.Write(data)
		hash.Write([]byte{0})
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func (b *cargoBuilder) prune(output string, active map[string]bool, cases []fixtureCase) error {
	err := withDirectoryLock(filepath.Dir(output), func() error {
		database, err := rustabi.Load(output)
		if err != nil {
			return err
		}
		maps.DeleteFunc(database.Measurements, func(key, _ string) bool { return !active[key] })
		return database.Write(output)
	})
	if err != nil {
		return err
	}
	return withDirectoryLock(filepath.Join(b.root, "configs/offsets"), func() error {
		path := filepath.Join(b.root, dependenciesPath)
		var snapshots map[string]dependencySnapshot
		if err := readJSON(path, &snapshots); err != nil {
			return err
		}
		maps.DeleteFunc(snapshots, func(name string, _ dependencySnapshot) bool {
			return !slices.ContainsFunc(cases, func(c fixtureCase) bool { return c.Name == name })
		})
		return writeJSON(path, snapshots)
	})
}
