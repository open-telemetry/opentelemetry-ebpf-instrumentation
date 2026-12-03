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
	"time"

	"go.opentelemetry.io/obi/internal/rustabi"
)

const (
	offsetsDir       = "configs/offsets"
	versionsPath     = offsetsDir + "/rust_versions.json"
	dependenciesPath = offsetsDir + "/rust_dependencies.json"
	measurementsPath = offsetsDir + "/rust_measurements.json"
	offsetsPath      = "pkg/internal/ebpf/generictracer/rust_offsets.json"
	fixturePath      = offsetsDir + "/rust"
)

type options struct {
	maxDuration                          time.Duration
	cleanBuilds                          bool
	binary, output, work, cache, variant string
	toolchains, targets, cases           []string
	update, list, offline                bool
	force, refreshLocks                  bool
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
	flags.StringVar(&opts.output, "output", offsetsPath, "offset database")
	flags.StringVar(&opts.cache, "cache", measurementsPath, "generator measurement cache (not embedded)")
	flags.StringVar(&opts.variant, "variant", "", "known Rustls feature variant for -binary (otherwise unclassified)")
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
	flags.DurationVar(&opts.maxDuration, "max-duration", 0, "stop after this duration, preserving completed measurements (0 means unlimited)")
	flags.BoolVar(&opts.cleanBuilds, "clean-builds", false, "discard Rustls build artifacts and generated fixture directories to bound disk use")
	flags.BoolVar(&opts.force, "force", false, "remeasure cached fixtures")
	flags.BoolVar(&opts.refreshLocks, "refresh-locks", false, "refresh dependency snapshots")
	if err := flags.Parse(args); err != nil {
		return opts, err
	}
	if opts.maxDuration < 0 {
		return opts, errors.New("max-duration must not be negative")
	}
	modes := 0
	for _, enabled := range []bool{opts.update, opts.list, opts.binary != ""} {
		if enabled {
			modes++
		}
	}
	if modes != 1 || flags.NArg() != 0 {
		return opts, errors.New("choose one of -update, -binary <executable>, or -list-cases")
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
		return inspect(opts.binary, opts.output, opts.variant)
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
		}{versions, rustlsCases(versions.Rustls)})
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
	if opts.maxDuration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, opts.maxDuration)
		defer cancel()
	}
	builder := cargoBuilder{root: root, work: opts.work, offline: opts.offline, log: stderr, cleanBuilds: opts.cleanBuilds}
	return withBuildLock(opts.work, func() error {
		return builder.update(ctx, versions, opts)
	})
}

func inspect(binary, output, variant string) error {
	measured, err := rustabi.Inspect(binary)
	if err != nil {
		return err
	}
	measured.Variant = variant
	return saveMeasurement(output, measured, nil)
}

type measurementCacheEntry struct {
	path, key, digest string
}

func saveMeasurement(output string, measured rustabi.Measurement, cache *measurementCacheEntry) error {
	return withDirectoryLock(filepath.Dir(output), func() error {
		database, err := rustabi.Load(output)
		if err != nil {
			return err
		}
		if err := database.Add(measured); err != nil {
			return err
		}
		var cached measurementCache
		if cache != nil {
			cached, err = loadMeasurementCache(output, cache.path)
			if err != nil {
				return err
			}
		}
		if err := database.Write(output); err != nil {
			return err
		}
		if cache != nil {
			cached.Measurements[cache.key] = cache.digest
			return writeMeasurementCache(output, cache.path, cached)
		}
		return nil
	})
}
