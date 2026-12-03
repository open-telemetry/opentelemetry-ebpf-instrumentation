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
			compilers, err = latestToolchains(string(tags))
			if err != nil {
				return err
			}
		}
	}
	if !b.offline {
		releases, err := discoverLibrary(ctx, "rustls")
		if err != nil {
			return err
		}
		versions.Rustls = releases
	}
	targets := opts.targets
	if len(targets) == 0 {
		targets = versions.Targets
	}
	cases, err := selectCases(rustlsCases(versions.Rustls), opts.cases)
	if err != nil {
		return err
	}
	if len(compilers) == 0 || len(targets) == 0 || len(cases) == 0 {
		return errors.New("compiler, target, and fixture selections must not be empty")
	}
	active := map[string]bool{}
	var failures []error
	for _, compiler := range compilers {
		if err := b.installCompiler(ctx, compiler, targets); err != nil {
			failures = append(failures, err)
			continue
		}
		for _, c := range cases {
			manifest, err := b.prepare(ctx, c, compiler, prepareOptions{updateSnapshot: true, refreshLocks: opts.refreshLocks})
			if err != nil {
				failures = append(failures, fmt.Errorf("%s %s: %w", compiler, c.Name, err))
				continue
			}
			digest, err := fixtureDigest(b.root, c, filepath.Join(filepath.Dir(manifest), "Cargo.lock"))
			if err != nil {
				return err
			}
			for _, target := range targets {
				key := compiler + "/" + target + "/" + c.Name
				active[key] = true
				if err := b.measure(ctx, fixtureBuild{c, compiler, target, manifest}, opts, key, digest); err != nil {
					failures = append(failures, fmt.Errorf("%s: %w", key, err))
				}
			}
		}
	}
	// Other fixtures stay recorded, so a failing fixture does not hide a compiler's remaining profiles.
	if err := errors.Join(failures...); err != nil {
		return err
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

func (b *cargoBuilder) measure(ctx context.Context, f fixtureBuild, opts options, key, digest string) error {
	database, err := rustabi.Load(opts.output)
	if err != nil {
		return err
	}
	if !opts.force && !opts.refreshLocks && database.Measurements[key] == digest {
		return nil
	}
	fmt.Fprintln(b.log, "Generating "+key)
	binary, err := b.build(ctx, f)
	if err != nil {
		return err
	}
	measured, err := rustabi.Inspect(binary)
	if err != nil {
		return err
	}
	return saveMeasurement(opts.output, measured, &measurementCacheEntry{key: key, digest: digest})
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
		database.Types = slices.DeleteFunc(database.Types, func(record rustabi.TypeOffsets) bool {
			var target string
			switch record.Arch {
			case "amd64":
				target = amd64Target
			case "arm64":
				target = arm64Target
			default:
				return true
			}
			key := record.Rustc + "/" + target + "/" + record.Library + "-" + record.Version
			return !active[key]
		})
		return database.Write(output)
	})
	if err != nil {
		return err
	}
	return withDirectoryLock(filepath.Join(b.root, offsetsDir), func() error {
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
