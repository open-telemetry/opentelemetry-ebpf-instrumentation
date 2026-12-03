// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Command rust-offsets builds Rust fixtures and measures their library layouts.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"

	"go.opentelemetry.io/obi/internal/rustabi"
)

const (
	versionsPath     = "configs/offsets/rust_versions.json"
	dependenciesPath = "configs/offsets/rust_dependencies.json"
	offsetsPath      = "pkg/internal/ebpf/generictracer/rust_offsets.json"
	fixturePath      = "configs/offsets/rust"
)

type options struct {
	binary, output, work, fixture string
	toolchains, targets, cases    []string
	update, list, offline         bool
	force, refreshLocks           bool
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	err := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	cancel()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func parseOptions(args []string, stderr io.Writer) (options, error) {
	var opts options
	flags := flag.NewFlagSet("rust-offsets", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.BoolVar(&opts.update, "update", false, "discover releases, build fixtures, and update offsets")
	flags.BoolVar(&opts.list, "list-cases", false, "print configured toolchains and fixture cases as JSON")
	flags.StringVar(&opts.binary, "binary", "", "inspect an existing Rust executable containing DWARF")
	flags.StringVar(&opts.fixture, "build-fixture", "", "build one release fixture from this directory")
	flags.StringVar(&opts.output, "output", offsetsPath, "offset database")
	flags.StringVar(&opts.work, "work-dir", "", "directory for Cargo builds")
	flags.Func("toolchains", "comma-separated compiler releases", func(s string) error {
		opts.toolchains = strings.Split(s, ",")
		return nil
	})
	flags.Func("targets", "comma-separated Rust targets", func(s string) error {
		opts.targets = strings.Split(s, ",")
		return nil
	})
	flags.Func("case", "select a fixture; may be repeated", func(s string) error {
		opts.cases = append(opts.cases, s)
		return nil
	})
	flags.BoolVar(&opts.offline, "offline", false, "use installed compilers and cached Cargo dependencies")
	flags.BoolVar(&opts.force, "force", false, "remeasure cached fixtures")
	flags.BoolVar(&opts.refreshLocks, "refresh-locks", false, "refresh dependency snapshots")
	if err := flags.Parse(args); err != nil {
		return opts, err
	}
	modes := 0
	for _, enabled := range []bool{opts.update, opts.list, opts.binary != "", opts.fixture != ""} {
		if enabled {
			modes++
		}
	}
	if modes != 1 || flags.NArg() != 0 {
		return opts, errors.New("choose one of -update, -binary <executable>, -list-cases, or -build-fixture <directory>")
	}
	if opts.fixture != "" && opts.work == "" {
		return opts, errors.New("-build-fixture requires -work-dir to retain its executable")
	}
	return opts, nil
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	opts, err := parseOptions(args, stderr)
	if errors.Is(err, flag.ErrHelp) {
		return nil
	}
	if err != nil {
		return err
	}
	if opts.binary != "" {
		return inspect(opts.binary, opts.output)
	}
	root, err := os.Getwd()
	if err != nil {
		return err
	}
	var versions releaseConfig
	if err := readJSON(filepath.Join(root, versionsPath), &versions); err != nil {
		return err
	}
	if err := versions.validate(); err != nil {
		return err
	}
	if opts.list {
		return json.NewEncoder(stdout).Encode(struct {
			releaseConfig
			Cases []fixtureCase `json:"cases"`
		}{versions, libraryCases(versions.Libraries)})
	}
	if opts.work == "" {
		opts.work, err = os.MkdirTemp("", "obi-rust-offsets-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(opts.work)
	}
	opts.work, err = filepath.Abs(opts.work)
	if err != nil {
		return err
	}
	builder := cargoBuilder{root: root, work: opts.work, offline: opts.offline, log: stderr}
	return withBuildLock(opts.work, func() error {
		if opts.update {
			return builder.update(ctx, versions, opts)
		}
		cases, err := selectCases(libraryCases(versions.Libraries), opts.cases)
		if err != nil {
			return err
		}
		if len(cases) != 1 || len(opts.toolchains) != 1 || len(opts.targets) > 1 {
			return errors.New("-build-fixture requires one -case, one -toolchains version, and at most one target")
		}
		target := nativeTarget()
		if len(opts.targets) == 1 {
			target = opts.targets[0]
		}
		manifest, err := builder.prepare(ctx, cases[0], opts.toolchains[0], opts.fixture, false, opts.refreshLocks)
		if err != nil {
			return err
		}
		binary, err := builder.build(ctx, cases[0], opts.toolchains[0], target, manifest, false)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(stdout, binary)
		return err
	})
}

func inspect(binary, output string) error {
	measured, err := rustabi.Inspect(binary)
	if err != nil {
		return err
	}
	return saveMeasurement(output, measured, "", "")
}

func saveMeasurement(output string, measured rustabi.Measurement, key, digest string) error {
	return withDirectoryLock(filepath.Dir(output), func() error {
		database, err := rustabi.Load(output)
		if err != nil {
			return err
		}
		if err := database.Add(measured); err != nil {
			return err
		}
		if key != "" {
			if database.Measurements == nil {
				database.Measurements = map[string]string{}
			}
			database.Measurements[key] = digest
		}
		return database.Write(output)
	})
}
