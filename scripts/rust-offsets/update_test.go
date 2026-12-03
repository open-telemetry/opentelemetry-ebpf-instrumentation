// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/internal/rustabi"
)

func TestConcurrentMeasurementsPreserveCompilerSupport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "offsets.json")
	compilerOnly := rustabi.Profile{Arch: "arm64", Rustc: "1.97.1"}
	database := rustabi.Database{Profiles: []rustabi.Profile{compilerOnly}}
	require.NoError(t, database.Write(path))
	measured, err := rustabi.Inspect("../../internal/rustabi/testdata/rustls/rustls.elf")
	require.NoError(t, err)
	const writers = 12
	results := make(chan error, writers)
	for i := range writers {
		go func() {
			m := measured
			m.Compiler.CompilerCommit = fmt.Sprintf("compiler-%d", i)
			m.Types = slices.Clone(m.Types)
			_, err := saveMeasurement(t.Context(), path, m)
			results <- err
		}()
	}
	for range writers {
		require.NoError(t, <-results)
	}
	database, err = rustabi.Load(path)
	require.NoError(t, err)
	require.Contains(t, database.Profiles, compilerOnly)
	require.Len(t, database.Profiles, writers+1)
	require.Len(t, database.Types, len(measured.Types))
	encoded, err := os.ReadFile(path)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), "measurements")
}

func TestFailedMeasurementPreservesDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "offsets.json")
	measured, err := rustabi.Inspect("../../internal/rustabi/testdata/rustls/rustls.elf")
	require.NoError(t, err)
	_, err = saveMeasurement(t.Context(), path, measured)
	require.NoError(t, err)
	before, err := os.ReadFile(path)
	require.NoError(t, err)
	measured.Types[0].Fields["buffer"]++
	_, err = saveMeasurement(t.Context(), path, measured)
	require.ErrorContains(t, err, "conflicting offsets")
	after, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, before, after)
	require.Error(t, run(t.Context(), []string{"-binary", "missing.elf", "-output", path}, io.Discard, io.Discard))
	after, err = os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, before, after)
}

func TestBuildDirectoryCanContainDatabase(t *testing.T) {
	work := t.TempDir()
	measured, err := rustabi.Inspect("../../internal/rustabi/testdata/rustls/rustls.elf")
	require.NoError(t, err)
	result := make(chan error, 1)
	go func() {
		result <- withBuildLock(t.Context(), work, func() error {
			_, err := saveMeasurement(t.Context(), filepath.Join(work, "offsets.json"), measured)
			return err
		})
	}()
	select {
	case err := <-result:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("build and database locks must not deadlock when output is in the work directory")
	}
}

func TestBuildLockWaitObservesCancellation(t *testing.T) {
	work := t.TempDir()
	err := withBuildLock(t.Context(), work, func() error {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
		defer cancel()
		return withBuildLock(ctx, work, func() error {
			t.Error("a contended build lock must not run its action")
			return nil
		})
	})
	require.ErrorIs(t, err, context.DeadlineExceeded)
}

func TestPruneRemovesObsoleteTypeRecords(t *testing.T) {
	builder := cargoBuilder{root: t.TempDir()}
	path := filepath.Join(builder.root, "offsets.json")
	active := map[string]bool{
		amd64Target + "/rustls-0.23.47-minimal": true,
		arm64Target + "/rustls-0.23.47-minimal": true,
		amd64Target + "/rustls-0.20.0-minimal":  true,
	}
	database := rustabi.Database{Profiles: []rustabi.Profile{{Arch: "amd64", Rustc: "1.95.0", CompilerCommit: "compiler-only"}}}
	for _, tc := range []struct {
		arch, compiler, version string
		keep                    bool
	}{
		{"amd64", "1.100.0", "0.23.47", true},
		{"arm64", "1.100.0", "0.23.47", true},
		{"amd64", "1.97.0", "0.20.0", true},
		{"amd64", "1.96.0", "0.23.47", true},
		{"amd64", "1.100.0", "0.19.0", false},
		{"arm64", "1.97.0", "0.20.0", false},
		{"riscv64", "1.100.0", "0.23.47", false},
	} {
		offset := uint32(8)
		if !tc.keep {
			offset = 16
		}
		measured := rustabi.Measurement{
			Compiler: rustabi.Profile{Arch: tc.arch, Rustc: tc.compiler}, Variant: "minimal",
			Types: []rustabi.TypeOffsets{{Library: "rustls", Version: tc.version, Type: "reader", Fields: map[string]uint32{"buffer": offset}}},
		}
		require.NoError(t, database.Add(measured))
	}
	require.NoError(t, database.Write(path))
	profiles := slices.Clone(database.Profiles)
	snapshotPath := filepath.Join(builder.root, dependenciesPath)
	snapshots := map[string]dependencySnapshot{
		"rustls-0.23.47-minimal": {Manifest: "current", Lock: []string{"current dependencies"}},
		"rustls-0.20.0-minimal":  {Manifest: "oldest supported", Lock: []string{"supported dependencies"}},
		"rustls-0.19.0-minimal":  {Manifest: "obsolete", Lock: []string{"obsolete dependencies"}},
	}
	require.NoError(t, rustabi.WriteJSON(snapshotPath, snapshots))
	cases := []fixtureCase{
		{Name: "rustls-0.23.47-minimal", Library: "rustls", Version: "0.23.47", Variant: "minimal"},
		{Name: "rustls-0.20.0-minimal", Library: "rustls", Version: "0.20.0", Variant: "minimal"},
	}
	require.NoError(t, builder.prune(t.Context(), path, active, cases))
	database, err := rustabi.Load(path)
	require.NoError(t, err)
	require.ElementsMatch(t, profiles, database.Profiles)
	require.Equal(t, []rustabi.TypeLayout{{Type: "reader", Fields: map[string]uint32{"buffer": 8}}}, database.Types)
	remaining := map[string]bool{}
	for _, entry := range database.Libraries {
		for _, version := range entry.Versions {
			for _, index := range entry.Builds {
				profile := database.Profiles[index]
				remaining[measurementKey(targetForArch(profile.Arch), entry.Library+"-"+version+"-"+entry.Variant)] = true
			}
		}
	}
	require.Equal(t, active, remaining)
	var remainingSnapshots map[string]dependencySnapshot
	require.NoError(t, readJSON(snapshotPath, &remainingSnapshots))
	delete(snapshots, "rustls-0.19.0-minimal")
	require.Equal(t, snapshots, remainingSnapshots)
}

type cancelOnMeasurement struct{ cancel context.CancelFunc }

func (w cancelOnMeasurement) Write(p []byte) (int, error) {
	if strings.HasPrefix(string(p), "Measured ") {
		w.cancel()
	}
	return len(p), nil
}

func TestInterruptedUpdateResumesCompletedMeasurements(t *testing.T) {
	builder := testBuilder(t)
	fakeRustc(t, "1.100.0", "0ef1bc386059596dada8fb65b50425aab2ea637a")
	builder.cleanBuilds = true
	fixtures := fixtureBinaries(t)
	calls := filepath.Join(t.TempDir(), "cargo-calls")
	t.Setenv("RUST_TEST_FIXTURES", fixtures)
	t.Setenv("RUST_TEST_CALLS", calls)
	fakeCargo(t, `
if [ "$2" = clean ]; then
    case "$*" in *--target=*) ;; *) exit 9 ;; esac
    printf "clean\n" >> "$RUST_TEST_CALLS"
    exit 0
fi
test "$2" = build
targets=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        --manifest-path) shift; manifest="$1" ;;
        --target-dir) shift; target_dir="$1" ;;
        --target=*) targets="$targets ${1#--target=}" ;;
    esac
    shift
done
test -f "$manifest"
test -f "${manifest%/*}/Cargo.lock"
test -f "${manifest%/*}/src/main.rs"
printf 'build\n' >> "$RUST_TEST_CALLS"
for target in $targets; do
    mkdir -p "$target_dir/$target/debug"
    binary="$target_dir/$target/debug/rustls-offsets"
    cp "$RUST_TEST_FIXTURES/$target" "$binary"
    printf '{"reason":"compiler-artifact","executable":"%s"}\n' "$binary"
done
`)
	versions := releaseConfig{Toolchains: []string{"1.100.0"}, Targets: []string{amd64Target, arm64Target}, Rustls: []string{"0.23.47"}}
	opts := options{output: filepath.Join(builder.root, offsetsPath)}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	builder.log = cancelOnMeasurement{cancel}
	require.ErrorIs(t, builder.update(ctx, versions, opts), context.Canceled)
	database, err := rustabi.Load(opts.output)
	require.NoError(t, err)
	require.True(t, database.HasRustlsOffsets("amd64", "0.23.47", "minimal"))
	require.True(t, database.HasRustlsOffsets("arm64", "0.23.47", "minimal"))
	require.False(t, database.HasRustlsOffsets("amd64", "0.23.47", "tls12"))
	require.NoDirExists(t, filepath.Join(builder.work, "1.100.0", "rustls-0.23.47-minimal"))
	builder.log = io.Discard
	require.NoError(t, builder.update(t.Context(), versions, opts))
	database, err = rustabi.Load(opts.output)
	require.NoError(t, err)
	require.True(t, database.HasRustlsOffsets("amd64", "0.23.47", "tls12"))
	require.True(t, database.HasRustlsOffsets("arm64", "0.23.47", "tls12"))
	projects, err := filepath.Glob(filepath.Join(builder.work, "1.100.0", "rustls-*"))
	require.NoError(t, err)
	require.Empty(t, projects)
	for _, target := range versions.Targets {
		require.FileExists(t, filepath.Join(builder.work, "target", target, "debug", "rustls-offsets"))
	}
	versions.Toolchains = []string{"1.101.0"}
	const newCommit = "0123456789abcdef0123456789abcdef01234567"
	fakeRustc(t, versions.Toolchains[0], newCommit)
	require.NoError(t, builder.update(t.Context(), versions, opts))
	database, err = rustabi.Load(opts.output)
	require.NoError(t, err)
	for _, arch := range []string{"amd64", "arm64"} {
		require.Contains(t, database.Profiles, rustabi.Profile{Arch: arch, Rustc: "1.101.0", CompilerCommit: newCommit})
		build := rustabi.Build{Arch: arch, CompilerCommit: newCommit}
		require.Equal(t, "1.101.0", database.InferBuild(build).Rustc)
		require.NoError(t, database.CheckCompiler(build))
		require.True(t, database.HasRustlsOffsets(arch, "0.23.47", "tls12"))
	}
	built, err := os.ReadFile(calls)
	require.NoError(t, err)
	require.Equal(t, strings.Repeat("clean\nbuild\n", 2), string(built), "resume must skip the first successful measurement")
}

func fakeRustc(tb testing.TB, version, commit string) {
	tb.Helper()
	bin := tb.TempDir()
	body := fmt.Sprintf(`#!/bin/sh
set -eu
test "$1" = '+%s'
test "$2" = '-vV'
printf 'release: %s\ncommit-hash: %s\n'
`, version, version, commit)
	require.NoError(tb, os.WriteFile(filepath.Join(bin, "rustc"), []byte(body), 0o755))
	tb.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func TestCancellationStopsCargoChildren(t *testing.T) {
	builder := testBuilder(t)
	fakeCargo(t, "sleep 30 &\nprintf 'Measured child started\n' >&2\nwait\n")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	builder.log = cancelOnMeasurement{cancel}
	result := make(chan error, 1)
	go func() { _, err := builder.command(ctx, nil, "cargo"); result <- err }()
	select {
	case err := <-result:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(5 * time.Second):
		t.Fatal("Cargo's child process kept the cancelled command alive")
	}
}

func TestUpdateFixtureCleanup(t *testing.T) {
	for _, clean := range []bool{false, true} {
		t.Run(fmt.Sprintf("clean=%t", clean), func(t *testing.T) {
			builder := testBuilder(t)
			fakeRustc(t, "1.100.0", "0ef1bc386059596dada8fb65b50425aab2ea637a")
			builder.cleanBuilds = clean
			fakeCargo(t, "exit 11\n")
			c := latestFixture(t, builder)
			const compiler = "1.100.0"
			var versions releaseConfig
			require.NoError(t, readJSON(filepath.Join(builder.root, versionsPath), &versions))
			opts := options{
				output:     filepath.Join(builder.root, offsetsPath),
				toolchains: []string{compiler}, targets: []string{amd64Target, arm64Target}, cases: []string{c.Name},
			}
			manifest, err := builder.prepare(t.Context(), c, compiler, prepareOptions{})
			require.NoError(t, err)
			require.NoError(t, copyFile(filepath.Join("../..", offsetsPath), opts.output))
			before, err := os.ReadFile(opts.output)
			require.NoError(t, err)
			for _, tc := range []struct {
				name                string
				force, refreshLocks bool
			}{
				{name: "already measured"},
				{name: "build failure", force: true},
				{name: "preparation failure", refreshLocks: true},
			} {
				t.Run(tc.name, func(t *testing.T) {
					opts.force, opts.refreshLocks = tc.force, tc.refreshLocks
					err := builder.update(t.Context(), versions, opts)
					if tc.force || tc.refreshLocks {
						require.ErrorContains(t, err, "cargo")
					} else {
						require.NoError(t, err)
					}
					project := filepath.Dir(manifest)
					if clean {
						require.NoDirExists(t, project)
					} else {
						require.DirExists(t, project)
					}
					saved, err := os.ReadFile(opts.output)
					require.NoError(t, err)
					require.Equal(t, before, saved)
				})
			}
		})
	}
}

func TestOfflineUpdateSelectsNewestCompiler(t *testing.T) {
	builder := cargoBuilder{offline: true}
	selected, err := builder.selectCompilers(t.Context(), []string{"1.100.0", "1.97.1", "1.99.0", "1.100.1"}, options{})
	require.NoError(t, err)
	require.Equal(t, []string{"1.100.1"}, selected)
}

func TestRecordedOffsetsSkipFixtureAndSourceChanges(t *testing.T) {
	builder := testBuilder(t)
	fakeRustc(t, "1.100.1", "20ddd01716a87c0fcf06ae4752d85a4abc15bcdf")
	fakeCargo(t, "exit 11\n")
	c := latestFixture(t, builder)
	const compiler = "1.100.1"
	var versions releaseConfig
	require.NoError(t, readJSON(filepath.Join(builder.root, versionsPath), &versions))
	opts := options{output: filepath.Join(builder.root, offsetsPath), toolchains: []string{compiler}, cases: []string{c.Name}}
	require.NoError(t, copyFile(filepath.Join("../..", offsetsPath), opts.output))
	// Completion comes from the database; fixture/source files are not needed to skip it.
	require.NoError(t, os.RemoveAll(filepath.Join(builder.root, fixturePath)))
	projectRoot := filepath.Join(builder.work, compiler)
	require.NoError(t, os.RemoveAll(projectRoot))
	require.NoError(t, os.WriteFile(projectRoot, []byte("no fixture directory can be created here"), 0o644))
	require.NoError(t, builder.update(t.Context(), versions, opts))
	require.FileExists(t, projectRoot)
}

func TestPartialBuildSavesOnlyReportedTargets(t *testing.T) {
	builder := testBuilder(t)
	fakeRustc(t, "1.100.1", "20ddd01716a87c0fcf06ae4752d85a4abc15bcdf")
	c := fixtureCase{Name: "rustls-0.23.47-minimal", Library: "rustls", Version: "0.23.47", Variant: "minimal"}
	var versions releaseConfig
	require.NoError(t, readJSON(filepath.Join(builder.root, versionsPath), &versions))
	opts := options{output: filepath.Join(builder.root, offsetsPath), cases: []string{c.Name}}
	fixtures := fixtureBinaries(t)
	for _, target := range versions.Targets {
		// A previous fixture's binary must not count as a successful build.
		require.NoError(t, copyFile(filepath.Join(fixtures, target), filepath.Join(builder.work, "target", target, "debug", "rustls-offsets")))
	}
	calls := filepath.Join(t.TempDir(), "targets")
	t.Setenv("RUST_TEST_CALLS", calls)
	t.Setenv("RUST_TEST_COMPLETED", amd64Target)
	t.Setenv("RUST_TEST_EXIT", "11")
	fakeCargo(t, `
test "$2" = build
while [ "$#" -gt 0 ]; do
    case "$1" in
        --target-dir) shift; target_dir="$1" ;;
        --target=*) printf '%s\n' "${1#--target=}" >> "$RUST_TEST_CALLS" ;;
    esac
    shift
done
printf '{"reason":"compiler-artifact","executable":"%s"}\n' "$target_dir/$RUST_TEST_COMPLETED/debug/rustls-offsets"
exit "$RUST_TEST_EXIT"
`)
	require.ErrorContains(t, builder.update(t.Context(), versions, opts), "exit status 11")
	database, err := rustabi.Load(opts.output)
	require.NoError(t, err)
	require.True(t, database.HasRustlsOffsets("amd64", c.Version, c.Variant))
	require.False(t, database.HasRustlsOffsets("arm64", c.Version, c.Variant))
	built, err := os.ReadFile(calls)
	require.NoError(t, err)
	require.Equal(t, strings.Join(versions.Targets, "\n")+"\n", string(built))

	require.NoError(t, os.Remove(calls))
	t.Setenv("RUST_TEST_COMPLETED", arm64Target)
	t.Setenv("RUST_TEST_EXIT", "0")
	require.NoError(t, builder.update(t.Context(), versions, opts))
	database, err = rustabi.Load(opts.output)
	require.NoError(t, err)
	require.True(t, database.HasRustlsOffsets("amd64", c.Version, c.Variant))
	require.True(t, database.HasRustlsOffsets("arm64", c.Version, c.Variant))
	built, err = os.ReadFile(calls)
	require.NoError(t, err)
	require.Equal(t, arm64Target+"\n", string(built), "resume must build only the missing target")
}

func BenchmarkCachedUpdate(b *testing.B) {
	builder := testBuilder(b)
	builder.cleanBuilds = true
	var versions releaseConfig
	require.NoError(b, readJSON(filepath.Join(builder.root, versionsPath), &versions))
	opts := options{output: filepath.Join(builder.root, offsetsPath)}
	require.NoError(b, copyFile(filepath.Join("../..", offsetsPath), opts.output))
	b.Setenv("PATH", b.TempDir())
	fakeRustc(b, "1.100.1", "20ddd01716a87c0fcf06ae4752d85a4abc15bcdf")
	b.ReportAllocs()
	for b.Loop() {
		require.NoError(b, builder.update(b.Context(), versions, opts))
	}
}

func fixtureBinaries(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("../../internal/rustabi/testdata/rustls/rustls.elf")
	require.NoError(t, err)
	dir := t.TempDir()
	// Only the architecture tag changes: these tests exercise updater bookkeeping.
	machineOffset := len(elf.Header64{}.Ident) + binary.Size(elf.Header64{}.Type)
	for target, machine := range map[string]elf.Machine{amd64Target: elf.EM_X86_64, arm64Target: elf.EM_AARCH64} {
		binary.LittleEndian.PutUint16(data[machineOffset:], uint16(machine))
		require.NoError(t, os.WriteFile(filepath.Join(dir, target), data, 0o644))
	}
	return dir
}
