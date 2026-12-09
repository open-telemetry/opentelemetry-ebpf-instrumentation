// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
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
		for _, library := range []struct {
			name     string
			versions *[]string
		}{{"rustls", &versions.Rustls}, {"hyper", &versions.Hyper}, {"tokio", &versions.Tokio}} {
			*library.versions, err = discoverLibrary(ctx, library.name)
			if err != nil {
				return err
			}
		}
	}

	targets := opts.targets
	if len(targets) == 0 {
		targets = versions.Targets
	}

	cases, err := selectCases(versions.cases(), opts.cases)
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

	return b.prune(ctx, opts.output, active, cases)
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
	database, err := rustabi.Load(opts.output)
	if err != nil {
		return nil, err
	}

	b.snapshots, err = readSnapshots(b.root)
	if err != nil {
		return nil, err
	}

	active, measured := map[string]bool{}, map[string]bool{}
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
		if err := b.recordCompiler(ctx, compiler, targets, opts.output, &database); err != nil {
			failures = append(failures, err)
			continue
		}

		for _, c := range cases {
			if err := ctx.Err(); err != nil {
				return active, err
			}
			err := b.measureCase(ctx, c, compiler, targets, opts, &database, active, measured)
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

func hasMeasurement(database rustabi.Database, target string, c fixtureCase) bool {
	for _, profile := range database.Profiles {
		if targetForArch(profile.Arch) == target {
			return database.HasLibraryOffsets(profile.Arch, c.Library, c.Version, c.Variant)
		}
	}
	return false
}

func (b *cargoBuilder) measureCase(ctx context.Context, c fixtureCase, compiler string, targets []string, opts options, database *rustabi.Database, active, measured map[string]bool) error {
	var pending []string
	for _, target := range targets {
		key := measurementKey(target, c.Name)
		active[key] = true
		if opts.force || opts.refreshLocks || !hasMeasurement(*database, target, c) {
			pending = append(pending, target)
		}
	}
	if len(pending) == 0 {
		return nil
	}
	manifest, err := b.prepare(ctx, c, compiler, prepareOptions{updateSnapshot: true, refreshLocks: opts.refreshLocks})
	if err != nil {
		return err
	}
	started := time.Now()
	for _, target := range pending {
		fmt.Fprintln(b.log, "Generating "+measurementKey(target, c.Name))
	}
	binaries, buildErr := b.build(ctx, fixtureBuild{compiler: compiler, manifest: manifest, library: c.Library, targets: pending})
	failures := []error{buildErr}
	for _, target := range pending {
		binary := binaries[target]
		if binary == "" {
			continue
		}
		key := measurementKey(target, c.Name)
		// Only the run's first measurement replaces, so later compilers are checked against it.
		replace := opts.force && !measured[key]
		if err := b.measure(ctx, binary, c, opts.output, database, key, replace); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", key, err))
			continue
		}
		measured[key] = true
	}
	fmt.Fprintf(b.log, "Finished %s (%s) in %s\n", c.Name, strings.Join(pending, ", "), time.Since(started).Round(time.Millisecond))
	return errors.Join(failures...)
}

func (b *cargoBuilder) installCompiler(ctx context.Context, compiler string, targets []string) error {
	if b.offline {
		return nil
	}
	_, err := b.command(ctx, nil, "rustup", "toolchain", "install", compiler, "--profile", "minimal", "--target", strings.Join(targets, ","))
	return err
}

func (b *cargoBuilder) recordCompiler(ctx context.Context, compiler string, targets []string, output string, database *rustabi.Database) error {
	metadata, err := b.command(ctx, nil, "rustc", "+"+compiler, "-vV")
	if err != nil {
		return err
	}

	var profile rustabi.Profile
	for line := range strings.SplitSeq(string(metadata), "\n") {
		key, value, _ := strings.Cut(line, ": ")
		switch key {
		case "release":
			profile.Rustc = strings.TrimSpace(value)
		case "commit-hash":
			profile.CompilerCommit = strings.TrimSpace(value)
		}
	}

	if profile.Rustc == "" || profile.CompilerCommit == "" || profile.CompilerCommit == "unknown" {
		return fmt.Errorf("rustc %s did not report its release and commit hash", compiler)
	}

	for _, target := range targets {
		switch target {
		case amd64Target:
			profile.Arch = "amd64"
		case arm64Target:
			profile.Arch = "arm64"
		default:
			return fmt.Errorf("unsupported Rust target %q", target)
		}

		saved, err := saveMeasurement(ctx, output, rustabi.Measurement{Compiler: profile}, false)
		if err != nil {
			return err
		}
		*database = saved
	}

	return nil
}

func (b *cargoBuilder) measure(ctx context.Context, binary string, c fixtureCase, output string, database *rustabi.Database, key string, replace bool) error {
	measured, err := rustabi.Inspect(binary)
	if err != nil {
		return err
	}
	measured.Variant = c.Variant
	measured.Types = slices.DeleteFunc(measured.Types, func(t rustabi.TypeOffsets) bool { return t.Library != c.Library })
	if len(measured.Types) == 0 {
		return fmt.Errorf("fixture has no %s measurements", c.Library)
	}
	saved, err := saveMeasurement(ctx, output, measured, replace)
	if err != nil {
		return err
	}
	*database = saved
	fmt.Fprintln(b.log, "Measured "+key)
	return nil
}

func measurementKey(target, fixtureName string) string {
	return target + "/" + fixtureName
}

func (b *cargoBuilder) prune(ctx context.Context, output string, active map[string]bool, cases []fixtureCase) error {
	updated := func(library string) bool {
		return slices.ContainsFunc(cases, func(c fixtureCase) bool { return c.Library == library })
	}

	err := withDirectoryLock(ctx, filepath.Dir(output), func() error {
		database, err := rustabi.Load(output)
		if err != nil {
			return err
		}
		var retained []rustabi.LibraryOffsets
		for _, entry := range database.Libraries {
			if !updated(entry.Library) {
				retained = append(retained, entry)
				continue
			}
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
		return database.Write(output)
	})
	if err != nil {
		return err
	}
	return withDirectoryLock(ctx, filepath.Join(b.root, offsetsDir), func() error {
		path := filepath.Join(b.root, dependenciesPath)
		var snapshots map[string]dependencySnapshot
		if err := readJSON(path, &snapshots); err != nil {
			return err
		}
		maps.DeleteFunc(snapshots, func(name string, _ dependencySnapshot) bool {
			// Snapshots are keyed by case name, which starts with its hyphen-free library name.
			library, _, _ := strings.Cut(name, "-")
			return updated(library) && !slices.ContainsFunc(cases, func(c fixtureCase) bool { return c.Name == name })
		})
		return rustabi.WriteJSON(path, snapshots)
	})
}
