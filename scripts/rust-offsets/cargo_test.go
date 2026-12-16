// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pelletier/go-toml/v2"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"go.opentelemetry.io/obi/internal/rustabi"
)

func testBuilder(tb testing.TB) cargoBuilder {
	tb.Helper()
	root := tb.TempDir()
	for _, path := range []string{versionsPath, dependenciesPath, fixturePath + "/Cargo.toml", fixturePath + "/library.rs", offsetsDir + "/hyper/Cargo.toml", offsetsDir + "/hyper/library.rs", offsetsDir + "/tokio/Cargo.toml", offsetsDir + "/tokio/library.rs"} {
		require.NoError(tb, copyFile(filepath.Join("../..", path), filepath.Join(root, path)))
	}
	return cargoBuilder{root: root, work: tb.TempDir(), offline: true, log: io.Discard}
}

func latestFixture(t *testing.T, builder cargoBuilder) fixtureCase {
	t.Helper()
	var versions releaseConfig
	require.NoError(t, readJSON(filepath.Join(builder.root, versionsPath), &versions))
	releases := versions.Rustls
	require.NotEmpty(t, releases)
	selected, err := selectCases(rustlsCases(versions.Rustls), []string{"rustls-" + releases[len(releases)-1] + "-minimal"})
	require.NoError(t, err)
	return selected[0]
}

func TestManifestsPreserveRecordedDependencies(t *testing.T) {
	builder := testBuilder(t)
	var versions releaseConfig
	require.NoError(t, readJSON(filepath.Join(builder.root, versionsPath), &versions))
	var snapshots map[string]dependencySnapshot
	require.NoError(t, readJSON(filepath.Join(builder.root, dependenciesPath), &snapshots))
	template, err := os.ReadFile(filepath.Join(builder.root, fixturePath, "Cargo.toml"))
	require.NoError(t, err)
	for _, c := range rustlsCases(versions.Rustls) {
		t.Run(c.Name, func(t *testing.T) {
			manifest, err := fixtureManifest(string(template), c)
			require.NoError(t, err)
			require.Contains(t, manifest, "\"="+c.Version+"\"", "dependency must be pinned")
			require.Equal(t, snapshots[c.Name].Manifest, fmt.Sprintf("%x", sha256.Sum256([]byte(manifest))))
			for _, unused := range []string{"tokio", "reqwest", "hyper", "http", "bytes"} {
				require.NotContains(t, manifest, unused+" = ")
			}
		})
	}
}

func TestPrepareReusesSnapshotsAndRejectsStaleOnes(t *testing.T) {
	builder := testBuilder(t)
	t.Setenv("PATH", t.TempDir())
	c := latestFixture(t, builder)
	manifest, err := builder.prepare(t.Context(), c, "1.100.0", prepareOptions{})
	require.NoError(t, err)
	first, err := os.ReadFile(filepath.Join(filepath.Dir(manifest), "Cargo.lock"))
	require.NoError(t, err)
	builder.work = t.TempDir()
	manifest, err = builder.prepare(t.Context(), c, "1.100.0", prepareOptions{})
	require.NoError(t, err)
	second, err := os.ReadFile(filepath.Join(filepath.Dir(manifest), "Cargo.lock"))
	require.NoError(t, err)
	require.Equal(t, first, second)
	c.Version = "0.22.4"
	_, err = builder.prepare(t.Context(), c, "1.100.0", prepareOptions{})
	require.ErrorContains(t, err, "stale dependency snapshot")
	_, err = os.Stat(filepath.Join(filepath.Dir(manifest), "Cargo.lock"))
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestPrepareHonorsDeadlineWhileOffsetsDirectoryIsLocked(t *testing.T) {
	builder := testBuilder(t)
	c := latestFixture(t, builder)
	directory, err := os.Open(filepath.Join(builder.root, offsetsDir))
	require.NoError(t, err)
	defer directory.Close()
	require.NoError(t, unix.Flock(int(directory.Fd()), unix.LOCK_EX|unix.LOCK_NB))

	// Release the other updater's lock eventually so a regression fails promptly.
	release := time.AfterFunc(5*time.Second, func() { directory.Close() })
	defer release.Stop()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	_, err = builder.prepare(ctx, c, "1.100.0", prepareOptions{})
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.NoFileExists(t, filepath.Join(builder.work, "1.100.0", c.Name, "Cargo.lock"))
}

func fakeCargo(t *testing.T, body string) {
	t.Helper()
	bin := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(bin, "cargo"), []byte("#!/bin/sh\nset -eu\n"+body), 0o755))
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func TestPrepareRefreshesSnapshotOnlyAfterCargoSucceeds(t *testing.T) {
	builder := testBuilder(t)
	snapshotPath := filepath.Join(builder.root, dependenciesPath)
	before, err := os.ReadFile(snapshotPath)
	require.NoError(t, err)
	c := latestFixture(t, builder)
	fakeCargo(t, "exit 9\n")
	_, err = builder.prepare(t.Context(), c, "1.100.0", prepareOptions{updateSnapshot: true, refreshLocks: true})
	require.Error(t, err)
	after, err := os.ReadFile(snapshotPath)
	require.NoError(t, err)
	require.Equal(t, before, after)

	fakeCargo(t, `
test "$2" = "generate-lockfile"
while [ "$#" -gt 0 ]; do
    if [ "$1" = "--manifest-path" ]; then
        shift
        manifest="$1"
    fi
    shift
done
printf '# refreshed dependency graph\n' > "${manifest%/*}/Cargo.lock"
`)
	_, err = builder.prepare(t.Context(), c, "1.100.0", prepareOptions{updateSnapshot: true, refreshLocks: true})
	require.NoError(t, err)
	var snapshots map[string]dependencySnapshot
	require.NoError(t, readJSON(snapshotPath, &snapshots))
	require.Equal(t, []string{"# refreshed dependency graph"}, snapshots[c.Name].Lock)
	t.Setenv("PATH", t.TempDir())
	builder.work = t.TempDir()
	manifest, err := builder.prepare(t.Context(), c, "1.100.0", prepareOptions{})
	require.NoError(t, err)
	lock, err := os.ReadFile(filepath.Join(filepath.Dir(manifest), "Cargo.lock"))
	require.NoError(t, err)
	require.Equal(t, "# refreshed dependency graph\n", string(lock))
}

func TestPrepareCachesSnapshotsAndReloadsBeforeSaving(t *testing.T) {
	builder := testBuilder(t)
	c := latestFixture(t, builder)
	manifest, err := builder.prepare(t.Context(), c, "1.100.1", prepareOptions{})
	require.NoError(t, err)
	snapshotPath := filepath.Join(builder.root, dependenciesPath)
	var snapshots map[string]dependencySnapshot
	require.NoError(t, readJSON(snapshotPath, &snapshots))
	require.NoError(t, os.Remove(snapshotPath))
	_, err = builder.prepare(t.Context(), c, "1.100.1", prepareOptions{})
	require.NoError(t, err, "cached snapshots must not be reread for each fixture")

	concurrent := dependencySnapshot{Manifest: "another writer", Lock: []string{"preserve this snapshot"}}
	snapshots["concurrent"] = concurrent
	require.NoError(t, rustabi.WriteJSON(snapshotPath, snapshots))
	fakeCargo(t, `
test "$2" = generate-lockfile
while [ "$#" -gt 0 ]; do
    if [ "$1" = --manifest-path ]; then shift; manifest="$1"; fi
    shift
done
printf '# refreshed\n' > "${manifest%/*}/Cargo.lock"
`)
	_, err = builder.prepare(t.Context(), c, "1.100.1", prepareOptions{updateSnapshot: true, refreshLocks: true})
	require.NoError(t, err)
	var saved map[string]dependencySnapshot
	require.NoError(t, readJSON(snapshotPath, &saved))
	require.Equal(t, concurrent, saved["concurrent"])
	require.Equal(t, []string{"# refreshed"}, saved[c.Name].Lock)
	lock, err := os.ReadFile(filepath.Join(filepath.Dir(manifest), "Cargo.lock"))
	require.NoError(t, err)
	require.Equal(t, "# refreshed\n", string(lock))
}

func TestHandoffFixturesUseIndependentSnapshots(t *testing.T) {
	builder := testBuilder(t)
	t.Setenv("PATH", t.TempDir())
	var versions releaseConfig
	require.NoError(t, readJSON(filepath.Join(builder.root, versionsPath), &versions))
	libraries := map[string]bool{}
	for _, c := range versions.cases() {
		if c.Library == "rustls" {
			continue
		}
		libraries[c.Library] = true
		t.Run(c.Name, func(t *testing.T) {
			manifest, err := builder.prepare(t.Context(), c, "1.100.1", prepareOptions{})
			require.NoError(t, err)
			data, err := os.ReadFile(manifest)
			require.NoError(t, err)
			require.Contains(t, string(data), c.Library+" = { version = \"="+c.Version+"\"")
			require.Contains(t, string(data), "name = \""+c.Library+"-offsets\"")
			require.NotContains(t, string(data), "reqwest")
			require.NotContains(t, string(data), "rustls")
		})
	}
	require.Contains(t, libraries, "hyper", "Hyper snapshot cases must not be empty")
	require.Contains(t, libraries, "tokio", "Tokio snapshot cases must not be empty")
}

func TestIntegrationFixturesHaveHandoffOffsets(t *testing.T) {
	database, err := rustabi.Load(filepath.Join("../..", offsetsPath))
	require.NoError(t, err)
	for _, fixture := range []string{"rusttokiotest", "rust-hyper-handoff"} {
		t.Run(fixture, func(t *testing.T) {
			path := filepath.Join("../../internal/test/integration/components", fixture, "Cargo.lock")
			data, err := os.ReadFile(path)
			require.NoError(t, err)
			var lock struct {
				Packages []struct{ Name, Version string } `toml:"package"`
			}
			require.NoError(t, toml.Unmarshal(data, &lock))
			crates := map[string][]string{}
			for _, pkg := range lock.Packages {
				if pkg.Name == "hyper" || pkg.Name == "tokio" {
					crates[pkg.Name] = append(crates[pkg.Name], pkg.Version)
				}
			}
			for _, arch := range []string{"amd64", "arm64"} {
				t.Run(arch, func(t *testing.T) {
					layout, err := rustabi.SelectHyperLayouts(rustabi.Build{Arch: arch, Rustc: "1.99.0", Crates: crates}, database)
					require.NoError(t, err, "fixture dependency updates require recorded Hyper and Tokio offsets")
					require.NotNil(t, layout)
				})
			}
		})
	}
}
