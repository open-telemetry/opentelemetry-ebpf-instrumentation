// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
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
			*library.versions, err = discoverLibrary(ctx, library.name, *library.versions)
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

	if err := b.measureAll(ctx, compilers, targets, cases, opts); err != nil {
		return err
	}

	// A partial selection must not rewrite the configured releases.
	if len(opts.toolchains) != 0 || len(opts.targets) != 0 || len(opts.cases) != 0 {
		return nil
	}

	versions.Toolchains = compilers
	return rustabi.WriteJSON(filepath.Join(b.root, versionsPath), versions)
}

func (b *cargoBuilder) selectCompilers(ctx context.Context, configured []string, opts options) ([]string, error) {
	if len(opts.toolchains) != 0 {
		return opts.toolchains, nil
	}

	if b.offline {
		compilers := stableReleases(configured)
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
// compiler's remaining profiles.
func (b *cargoBuilder) measureAll(ctx context.Context, compilers, targets []string, cases []fixtureCase, opts options) error {
	database, err := rustabi.Load(opts.output)
	if err != nil {
		return err
	}

	b.snapshots, err = readSnapshots(b.root)
	if err != nil {
		return err
	}

	measured := map[string]bool{}
	var failures []error
	for _, compiler := range compilers {
		if err := ctx.Err(); err != nil {
			return err
		}
		if b.cleanBuilds {
			if err := os.RemoveAll(filepath.Join(b.work, "target")); err != nil {
				return err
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
				return err
			}
			err := b.measureCase(ctx, c, compiler, targets, opts, &database, measured)
			if b.cleanBuilds {
				err = errors.Join(err, os.RemoveAll(filepath.Join(b.work, compiler, c.Name)))
			}
			if err != nil {
				failures = append(failures, err)
			}
		}
	}

	return errors.Join(failures...)
}

func hasMeasurement(database rustabi.Database, target string, c fixtureCase) bool {
	for _, profile := range database.Profiles {
		if targetForArch(profile.Arch) == target {
			return database.HasLibraryOffsets(profile.Arch, c.Library, c.Version, c.Variant)
		}
	}
	return false
}

func (b *cargoBuilder) measureCase(ctx context.Context, c fixtureCase, compiler string, targets []string, opts options, database *rustabi.Database, measured map[string]bool) error {
	var pending []string
	for _, target := range targets {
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
