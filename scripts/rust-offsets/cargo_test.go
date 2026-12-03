// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func testBuilder(t *testing.T) cargoBuilder {
	t.Helper()
	root := t.TempDir()
	for _, path := range []string{versionsPath, dependenciesPath, fixturePath + "/Cargo.toml", fixturePath + "/library.rs"} {
		require.NoError(t, copyFile(filepath.Join("../..", path), filepath.Join(root, path)))
	}
	return cargoBuilder{root: root, work: t.TempDir(), offline: true, log: io.Discard}
}

func latestFixture(t *testing.T, builder cargoBuilder) fixtureCase {
	t.Helper()
	var versions releaseConfig
	require.NoError(t, readJSON(filepath.Join(builder.root, versionsPath), &versions))
	releases := versions.Libraries["rustls"]
	require.NotEmpty(t, releases)
	selected, err := selectCases(libraryCases(versions.Libraries), []string{"rustls-" + releases[len(releases)-1]})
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
	for _, c := range libraryCases(versions.Libraries) {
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
	manifest, err := builder.prepare(t.Context(), c, "1.100.0", "", false, false)
	require.NoError(t, err)
	first, err := os.ReadFile(filepath.Join(filepath.Dir(manifest), "Cargo.lock"))
	require.NoError(t, err)
	builder.work = t.TempDir()
	manifest, err = builder.prepare(t.Context(), c, "1.100.0", "", false, false)
	require.NoError(t, err)
	second, err := os.ReadFile(filepath.Join(filepath.Dir(manifest), "Cargo.lock"))
	require.NoError(t, err)
	require.Equal(t, first, second)
	c.Version = "0.0.0"
	_, err = builder.prepare(t.Context(), c, "1.100.0", "", false, false)
	require.ErrorContains(t, err, "stale dependency snapshot")
	_, err = os.Stat(filepath.Join(filepath.Dir(manifest), "Cargo.lock"))
	require.ErrorIs(t, err, os.ErrNotExist)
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
	_, err = builder.prepare(t.Context(), c, "1.100.0", "", true, true)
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
	_, err = builder.prepare(t.Context(), c, "1.100.0", "", true, true)
	require.NoError(t, err)
	var snapshots map[string]dependencySnapshot
	require.NoError(t, readJSON(snapshotPath, &snapshots))
	require.Equal(t, []string{"# refreshed dependency graph"}, snapshots[c.Name].Lock)
	t.Setenv("PATH", t.TempDir())
	builder.work = t.TempDir()
	manifest, err := builder.prepare(t.Context(), c, "1.100.0", "", false, false)
	require.NoError(t, err)
	lock, err := os.ReadFile(filepath.Join(filepath.Dir(manifest), "Cargo.lock"))
	require.NoError(t, err)
	require.Equal(t, "# refreshed dependency graph\n", string(lock))
}

func TestFixtureDigestTracksDependenciesAndParser(t *testing.T) {
	builder := testBuilder(t)
	lock := filepath.Join(builder.work, "Cargo.lock")
	require.NoError(t, os.WriteFile(lock, []byte("first graph"), 0o644))
	c := fixtureCase{Name: "http-1.5.0", Library: "http", Version: "1.5.0"}
	first, err := fixtureDigest(builder.root, c, lock)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(lock, []byte("second graph"), 0o644))
	second, err := fixtureDigest(builder.root, c, lock)
	require.NoError(t, err)
	require.NotEqual(t, first, second)
	require.NoError(t, writeFile(filepath.Join(builder.root, "internal/rustabi/dwarf.go"), []byte("changed parser"), 0o644))
	third, err := fixtureDigest(builder.root, c, lock)
	require.NoError(t, err)
	require.NotEqual(t, second, third)
}

func TestReleaseFixtureUsesItsOwnSource(t *testing.T) {
	builder := testBuilder(t)
	fixture := t.TempDir()
	require.NoError(t, copyFile(filepath.Join(builder.root, fixturePath, "Cargo.toml"), filepath.Join(fixture, "Cargo.toml")))
	const server = "fn main() { println!(\"integration fixture\"); }"
	require.NoError(t, writeFile(filepath.Join(fixture, "src/main.rs"), []byte(server), 0o644))
	t.Setenv("PATH", t.TempDir())
	c := latestFixture(t, builder)
	manifest, err := builder.prepare(t.Context(), c, "1.100.0", fixture, false, false)
	require.NoError(t, err)
	source, err := os.ReadFile(filepath.Join(filepath.Dir(manifest), "src/main.rs"))
	require.NoError(t, err)
	require.Equal(t, server, strings.TrimSpace(string(source)))
}
