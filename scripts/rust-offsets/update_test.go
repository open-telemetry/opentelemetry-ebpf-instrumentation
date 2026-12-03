// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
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
			results <- saveMeasurement(path, m, &measurementCacheEntry{path: path + ".cache.json", key: m.Compiler.CompilerCommit, digest: "measured"})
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
	cache, err := loadMeasurementCache(path, path+".cache.json")
	require.NoError(t, err)
	require.Len(t, cache.Measurements, writers)
	encoded, err := os.ReadFile(path)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), "measurements")
}

func TestFailedMeasurementPreservesDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "offsets.json")
	measured, err := rustabi.Inspect("../../internal/rustabi/testdata/rustls/rustls.elf")
	require.NoError(t, err)
	require.NoError(t, saveMeasurement(path, measured, &measurementCacheEntry{path: path + ".cache.json", key: "existing", digest: "digest"}))
	before, err := os.ReadFile(path)
	require.NoError(t, err)
	measured.Types[0].Fields["buffer"]++
	require.ErrorContains(t, saveMeasurement(path, measured, &measurementCacheEntry{path: path + ".cache.json", key: "new", digest: "digest"}), "conflicting offsets")
	after, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, before, after)
	require.Error(t, run(t.Context(), []string{"-binary", "missing.elf", "-output", path}, io.Discard, io.Discard))
	after, err = os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, before, after)
}

func TestCachedMeasurementSkipsCargoUnlessForced(t *testing.T) {
	builder := testBuilder(t)
	fakeCargo(t, "exit 11\n")
	path := filepath.Join(t.TempDir(), "offsets.json")
	database := rustabi.Database{}
	require.NoError(t, database.Write(path))
	require.NoError(t, writeMeasurementCache(path, path+".cache.json", measurementCache{Measurements: map[string]string{"existing": "digest"}}))
	c := fixtureCase{Name: "rustls-0.23.47-minimal", Library: "rustls", Version: "0.23.47", Variant: "minimal"}
	opts := options{output: path, cache: path + ".cache.json"}
	cache, err := loadMeasurementCache(opts.output, opts.cache)
	require.NoError(t, err)
	require.Equal(t, "digest", cache.Measurements["existing"])
	require.NoError(t, os.Remove(opts.cache), "cache hits must use the loaded digests")
	require.NoError(t, builder.measure(t.Context(), fixtureBuild{c, "1.100.0", amd64Target, "unused"}, opts, cache, "existing", "digest"))
	opts.force = true
	require.ErrorContains(t, builder.measure(t.Context(), fixtureBuild{c, "1.100.0", amd64Target, "unused"}, opts, cache, "existing", "digest"), "cargo")
}

func TestBuildDirectoryCanContainDatabase(t *testing.T) {
	work := t.TempDir()
	measured, err := rustabi.Inspect("../../internal/rustabi/testdata/rustls/rustls.elf")
	require.NoError(t, err)
	result := make(chan error, 1)
	go func() {
		result <- withBuildLock(work, func() error {
			return saveMeasurement(filepath.Join(work, "offsets.json"), measured, nil)
		})
	}()
	select {
	case err := <-result:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("build and database locks must not deadlock when output is in the work directory")
	}
}

func TestPruneRemovesObsoleteTypeRecords(t *testing.T) {
	builder := cargoBuilder{root: t.TempDir()}
	path := filepath.Join(builder.root, "offsets.json")
	cachePath := path + ".cache.json"
	active := map[string]bool{
		amd64Target + "/rustls-0.23.47-minimal": true,
		arm64Target + "/rustls-0.23.47-minimal": true,
		amd64Target + "/rustls-0.20.0-minimal":  true,
	}
	database := rustabi.Database{Profiles: []rustabi.Profile{{Arch: "amd64", Rustc: "1.95.0", CompilerCommit: "compiler-only"}}}
	cache := measurementCache{Measurements: map[string]string{}}
	expectedMeasurements := map[string]string{}
	for key := range active {
		cache.Measurements[key] = "current digest"
		expectedMeasurements[key] = "current digest"
	}
	cache.Measurements["1.96.0/"+amd64Target+"/rustls-0.23.47-minimal"] = "old compiler"
	cache.Measurements["1.100.0/"+amd64Target+"/rustls-0.19.0-minimal"] = "old library"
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
	require.NoError(t, writeMeasurementCache(path, cachePath, cache))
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
	require.NoError(t, builder.prune(path, cachePath, active, cases))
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
	cache, err = loadMeasurementCache(path, cachePath)
	require.NoError(t, err)
	require.Equal(t, expectedMeasurements, cache.Measurements)
	var remainingSnapshots map[string]dependencySnapshot
	require.NoError(t, readJSON(snapshotPath, &remainingSnapshots))
	delete(snapshots, "rustls-0.19.0-minimal")
	require.Equal(t, snapshots, remainingSnapshots)
}

func TestMeasurementCacheCannotOutliveItsDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "offsets.json")
	cachePath := path + ".cache.json"
	database := rustabi.Database{Profiles: []rustabi.Profile{{Arch: "amd64", Rustc: "1.100.0"}}}
	require.NoError(t, database.Write(path))
	require.NoError(t, writeMeasurementCache(path, cachePath, measurementCache{Measurements: map[string]string{"fixture": "digest"}}))
	cache, err := loadMeasurementCache(path, cachePath)
	require.NoError(t, err)
	require.Len(t, cache.Measurements, 1)
	database.Profiles = nil
	require.NoError(t, database.Write(path))
	cache, err = loadMeasurementCache(path, cachePath)
	require.NoError(t, err)
	require.Empty(t, cache.Measurements)
	require.NoError(t, os.Remove(path))
	cache, err = loadMeasurementCache(path, cachePath)
	require.NoError(t, err)
	require.Empty(t, cache.Measurements)
}

func TestFailedMeasurementDoesNotAdvanceCache(t *testing.T) {
	path := filepath.Join(t.TempDir(), "offsets.json")
	cachePath := path + ".cache.json"
	measured, err := rustabi.Inspect("../../internal/rustabi/testdata/rustls/rustls.elf")
	require.NoError(t, err)
	entry := &measurementCacheEntry{path: cachePath, key: "fixture", digest: "first"}
	require.NoError(t, saveMeasurement(path, measured, entry))
	before, err := os.ReadFile(cachePath)
	require.NoError(t, err)
	entry.digest = "changed"
	measured.Types[0].Fields["buffer"]++
	require.ErrorContains(t, saveMeasurement(path, measured, entry), "conflicting offsets")
	after, err := os.ReadFile(cachePath)
	require.NoError(t, err)
	require.Equal(t, before, after)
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
	builder.cleanBuilds = true
	fixture, err := filepath.Abs("../../internal/rustabi/testdata/rustls/rustls.elf")
	require.NoError(t, err)
	calls := filepath.Join(t.TempDir(), "cargo-calls")
	t.Setenv("RUST_TEST_ELF", fixture)
	t.Setenv("RUST_TEST_CALLS", calls)
	fakeCargo(t, `
if [ "$2" = clean ]; then
    case "$*" in *--target=*) ;; *) exit 9 ;; esac
    printf "clean\n" >> "$RUST_TEST_CALLS"
    exit 0
fi
test "$2" = build
while [ "$#" -gt 0 ]; do
    case "$1" in
        --manifest-path) shift; manifest="$1" ;;
        --target-dir) shift; target_dir="$1" ;;
        --target=*) target="${1#--target=}" ;;
    esac
    shift
done
test -f "$manifest"
test -f "${manifest%/*}/Cargo.lock"
test -f "${manifest%/*}/src/main.rs"
printf 'build\n' >> "$RUST_TEST_CALLS"
mkdir -p "$target_dir/$target/debug"
cp "$RUST_TEST_ELF" "$target_dir/$target/debug/rustls-offsets"
`)
	versions := releaseConfig{Toolchains: []string{"1.100.0"}, Targets: []string{amd64Target, arm64Target}, Rustls: []string{"0.23.47"}}
	opts := options{output: filepath.Join(builder.root, offsetsPath), cache: filepath.Join(builder.root, measurementsPath)}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	builder.log = cancelOnMeasurement{cancel}
	require.ErrorIs(t, builder.update(ctx, versions, opts), context.Canceled)
	cache, err := loadMeasurementCache(opts.output, opts.cache)
	require.NoError(t, err)
	require.Len(t, cache.Measurements, 1)
	require.NoDirExists(t, filepath.Join(builder.work, "1.100.0", "rustls-0.23.47-minimal"))
	builder.log = io.Discard
	require.NoError(t, builder.update(t.Context(), versions, opts))
	cache, err = loadMeasurementCache(opts.output, opts.cache)
	require.NoError(t, err)
	require.Len(t, cache.Measurements, 4)
	projects, err := filepath.Glob(filepath.Join(builder.work, "1.100.0", "rustls-*"))
	require.NoError(t, err)
	require.Empty(t, projects)
	for _, target := range versions.Targets {
		require.FileExists(t, filepath.Join(builder.work, "target", target, "debug", "rustls-offsets"))
	}
	versions.Toolchains = []string{"1.101.0"}
	require.NoError(t, builder.update(t.Context(), versions, opts))
	cache, err = loadMeasurementCache(opts.output, opts.cache)
	require.NoError(t, err)
	require.Len(t, cache.Measurements, 4, "compiler upgrades must reuse existing measurements")
	built, err := os.ReadFile(calls)
	require.NoError(t, err)
	require.Equal(t, strings.Repeat("clean\nbuild\n", 4), string(built), "resume must skip the first successful measurement")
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

func BenchmarkCachedMeasurement(b *testing.B) {
	path := filepath.Join(b.TempDir(), "offsets.json")
	opts := options{output: path, cache: path + ".cache.json"}
	database := rustabi.Database{}
	require.NoError(b, database.Write(path))
	cache := measurementCache{Measurements: map[string]string{}}
	const cachedMeasurements = 1168
	for i := range cachedMeasurements {
		cache.Measurements[fmt.Sprintf("fixture-%d", i)] = "digest"
	}
	require.NoError(b, writeMeasurementCache(opts.output, opts.cache, cache))
	builder := cargoBuilder{}
	b.ReportAllocs()
	for b.Loop() {
		if err := builder.measure(b.Context(), fixtureBuild{}, opts, cache, "fixture-0", "digest"); err != nil {
			b.Fatal(err)
		}
	}
}

func TestUpdateFixtureCleanup(t *testing.T) {
	for _, clean := range []bool{false, true} {
		t.Run(fmt.Sprintf("clean=%t", clean), func(t *testing.T) {
			builder := testBuilder(t)
			builder.cleanBuilds = clean
			fakeCargo(t, "exit 11\n")
			c := latestFixture(t, builder)
			const compiler = "1.100.0"
			var versions releaseConfig
			require.NoError(t, readJSON(filepath.Join(builder.root, versionsPath), &versions))
			opts := options{
				output: filepath.Join(builder.root, offsetsPath), cache: filepath.Join(builder.root, measurementsPath),
				toolchains: []string{compiler}, targets: []string{amd64Target, arm64Target}, cases: []string{c.Name},
			}
			manifest, err := builder.prepare(t.Context(), c, compiler, prepareOptions{})
			require.NoError(t, err)
			digest, err := fixtureDigest(builder.root, c, filepath.Join(filepath.Dir(manifest), "Cargo.lock"))
			require.NoError(t, err)
			database := rustabi.Database{}
			require.NoError(t, database.Write(opts.output))
			cache := measurementCache{Measurements: map[string]string{}}
			for _, target := range opts.targets {
				cache.Measurements[measurementKey(target, c.Name)] = digest
			}
			require.NoError(t, writeMeasurementCache(opts.output, opts.cache, cache))
			for _, tc := range []struct {
				name                string
				force, refreshLocks bool
			}{
				{name: "cache hit"},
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
					saved, err := loadMeasurementCache(opts.output, opts.cache)
					require.NoError(t, err)
					require.Equal(t, cache.Measurements, saved.Measurements)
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
