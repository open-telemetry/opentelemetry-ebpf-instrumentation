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
	"go/scanner"
	"go/token"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"go.opentelemetry.io/obi/internal/rustabi"
)

func (b *cargoBuilder) update(ctx context.Context, versions releaseConfig, opts options) error {
	compilers, err := b.selectCompilers(ctx, versions.Toolchains, opts)
	if err != nil {
		return err
	}

	if !b.offline {
		versions.Rustls, err = discoverLibrary(ctx, "rustls")
		if err != nil {
			return err
		}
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

	active, err := b.measureAll(ctx, compilers, targets, cases, opts)
	if err != nil {
		return err
	}

	// A partial selection must not rewrite the configured releases or prune the others.
	if len(opts.toolchains) != 0 || len(opts.targets) != 0 || len(opts.cases) != 0 {
		return nil
	}

	versions.Toolchains = compilers
	if err := rustabi.WriteJSON(filepath.Join(b.root, versionsPath), versions); err != nil {
		return err
	}

	return b.prune(opts.output, opts.cache, active, cases)
}

func (b *cargoBuilder) selectCompilers(ctx context.Context, configured []string, opts options) ([]string, error) {
	if len(opts.toolchains) != 0 {
		return opts.toolchains, nil
	}

	if b.offline {
		compilers := latestMinorReleases(configured)
		if len(compilers) == 0 {
			return nil, errors.New("no configured stable compiler releases")
		}
		return compilers[len(compilers)-1:], nil
	}

	tags, err := b.command(ctx, nil, "git", "ls-remote", "--tags", "https://github.com/rust-lang/rust.git")
	if err != nil {
		return nil, err
	}

	return latestToolchains(string(tags))
}

// measureAll keeps going after a failure, so one failing fixture does not hide a
// compiler's remaining profiles. It returns the measurement keys it covered.
func (b *cargoBuilder) measureAll(ctx context.Context, compilers, targets []string, cases []fixtureCase, opts options) (map[string]bool, error) {
	cache, err := loadMeasurementCache(opts.output, opts.cache)
	if err != nil {
		return nil, err
	}

	active := map[string]bool{}
	var failures []error
	for _, compiler := range compilers {
		if err := ctx.Err(); err != nil {
			return active, err
		}
		if b.cleanBuilds {
			if err := os.RemoveAll(filepath.Join(b.work, "target")); err != nil {
				return active, err
			}
		}
		if err := b.installCompiler(ctx, compiler, targets); err != nil {
			failures = append(failures, err)
			continue
		}

		for _, c := range cases {
			if err := ctx.Err(); err != nil {
				return active, err
			}
			err := b.measureCase(ctx, c, compiler, targets, opts, cache, active)
			if b.cleanBuilds {
				err = errors.Join(err, os.RemoveAll(filepath.Join(b.work, compiler, c.Name)))
			}
			if err != nil {
				failures = append(failures, err)
			}
		}
	}

	return active, errors.Join(failures...)
}

func (b *cargoBuilder) measureCase(ctx context.Context, c fixtureCase, compiler string, targets []string, opts options, cache measurementCache, active map[string]bool) error {
	manifest, err := b.prepare(ctx, c, compiler, prepareOptions{updateSnapshot: true, refreshLocks: opts.refreshLocks})
	if err != nil {
		return fmt.Errorf("%s %s: %w", compiler, c.Name, err)
	}

	digest, err := fixtureDigest(b.root, c, filepath.Join(filepath.Dir(manifest), "Cargo.lock"))
	if err != nil {
		return fmt.Errorf("%s %s: %w", compiler, c.Name, err)
	}

	var failures []error
	for _, target := range targets {
		key := measurementKey(target, c.Name)
		active[key] = true
		if err := b.measure(ctx, fixtureBuild{c, compiler, target, manifest}, opts, cache, key, digest); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", key, err))
		}
	}

	return errors.Join(failures...)
}

func (b *cargoBuilder) installCompiler(ctx context.Context, compiler string, targets []string) error {
	if b.offline {
		return nil
	}
	_, err := b.command(ctx, nil, "rustup", "toolchain", "install", compiler, "--profile", "minimal", "--target", strings.Join(targets, ","))
	return err
}

func (b *cargoBuilder) measure(ctx context.Context, f fixtureBuild, opts options, cache measurementCache, key, digest string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !opts.force && !opts.refreshLocks && cache.Measurements[key] == digest {
		return nil
	}
	started := time.Now()
	fmt.Fprintln(b.log, "Generating "+key)
	binary, err := b.build(ctx, f)
	if err != nil {
		return err
	}
	measured, err := rustabi.Inspect(binary)
	if err != nil {
		return err
	}
	measured.Variant = f.Variant
	if err := saveMeasurement(opts.output, measured, &measurementCacheEntry{path: opts.cache, key: key, digest: digest}); err != nil {
		return err
	}
	cache.Measurements[key] = digest
	fmt.Fprintf(b.log, "Measured %s in %s\n", key, time.Since(started).Round(time.Millisecond))
	return nil
}

func fixtureDigest(root string, c fixtureCase, lock string) (string, error) {
	hash := sha256.New()
	encoded, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	hash.Write(encoded)
	files := []string{filepath.Join(root, fixturePath, "Cargo.toml"), filepath.Join(root, fixturePath, "library.rs"), lock, filepath.Join(root, "scripts/rust-offsets/cargo.go")}
	for _, dir := range []string{"internal/rustabi", "internal/dwarfutil"} {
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
		if strings.HasSuffix(path, ".go") {
			// Hash code tokens: comments and formatting cannot change measurements.
			var lexer scanner.Scanner
			file := token.NewFileSet().AddFile(path, -1, len(data))
			lexer.Init(file, data, nil, 0)
			for {
				_, kind, literal := lexer.Scan()
				if kind == token.EOF {
					break
				}
				fmt.Fprintf(hash, "%d:%s\x00", kind, literal)
			}
			if lexer.ErrorCount > 0 {
				return "", fmt.Errorf("invalid Go source %s", path)
			}
		} else {
			hash.Write(data)
		}
		hash.Write([]byte{0})
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func measurementKey(target, fixtureName string) string {
	return target + "/" + fixtureName
}

func (b *cargoBuilder) prune(output, cachePath string, active map[string]bool, cases []fixtureCase) error {
	err := withDirectoryLock(filepath.Dir(output), func() error {
		database, err := rustabi.Load(output)
		if err != nil {
			return err
		}
		cache, err := loadMeasurementCache(output, cachePath)
		if err != nil {
			return err
		}
		maps.DeleteFunc(cache.Measurements, func(key, _ string) bool { return !active[key] })
		var retained []rustabi.LibraryOffsets
		for _, entry := range database.Libraries {
			for _, version := range entry.Versions {
				var builds []int
				for _, index := range entry.Builds {
					profile := database.Profiles[index]
					name := entry.Library + "-" + version + "-" + entry.Variant
					if active[measurementKey(targetForArch(profile.Arch), name)] {
						builds = append(builds, index)
					}
				}
				if len(builds) > 0 {
					kept := entry
					kept.Versions, kept.Builds = []string{version}, builds
					retained = append(retained, kept)
				}
			}
		}
		database.Libraries = retained
		if err := database.Write(output); err != nil {
			return err
		}
		return writeMeasurementCache(output, cachePath, cache)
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
		return rustabi.WriteJSON(path, snapshots)
	})
}
