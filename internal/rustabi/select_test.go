// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package rustabi

import (
	"maps"
	"testing"

	"github.com/stretchr/testify/require"
)

func measuredDatabase(t *testing.T) (Database, Build) {
	t.Helper()
	measured, err := Inspect("testdata/http1/http1.elf")
	require.NoError(t, err)
	var database Database
	require.NoError(t, database.Add(measured))
	return database, Build{Arch: measured.Compiler.Arch, Rustc: measured.Compiler.Rustc, Crates: map[string][]string{"http": {"1.5.0"}, "bytes": {"1.12.1"}}}
}

func TestSelectCompatibleLibraryVersions(t *testing.T) {
	database, build := measuredDatabase(t)
	// Different versions can be combined when the embedded Bytes size remains compatible.
	for i := range database.Types {
		record := &database.Types[i]
		if record.Library == "http" {
			record.Version = "1.6.0"
		}
		if record.Library == "bytes" {
			record.Version = "1.13.0"
		}
	}
	build.Crates = map[string][]string{"http": {"1.6.0"}, "bytes": {"1.13.0"}, "tokio": {"1.55.0"}, "hyper": {"1.13.0"}, "reqwest": {"0.14.0"}}
	config, err := SelectLayouts(build, database)
	require.NoError(t, err)
	require.Equal(t, &Layouts{VecPtr: 8, VecLen: 16, VecCap: 0, HeaderEntries: 32, HeaderCount: 40, BucketSize: 104, NamePtr: 72, NameLen: 80, ValuePtr: 32, ValueLen: 40, HTTP1: 1}, config)
}

func TestSelectMultipleLinkedVersions(t *testing.T) {
	database, build := measuredDatabase(t)
	for _, original := range database.Types {
		if original.Library != "bytes" {
			continue
		}
		alternate := original
		alternate.Version = "1.13.0"
		alternate.Fields = maps.Clone(original.Fields)
		database.Types = append(database.Types, alternate)
	}
	build.Crates["bytes"] = []string{"1.12.1", "1.13.0"}
	config, err := SelectLayouts(build, database)
	require.NoError(t, err)
	require.EqualValues(t, 1, config.HTTP1)
	database.Types[len(database.Types)-1].Fields["ptr"] = 0
	config, err = SelectLayouts(build, database)
	require.ErrorContains(t, err, "conflicting recorded offsets")
	require.Zero(t, config.HTTP1)
	require.EqualValues(t, 8, config.VecPtr)
}

func TestMissingOffsetsPreserveCompilerSupport(t *testing.T) {
	database, build := measuredDatabase(t)
	for _, change := range []func(*Database, *Build){
		func(d *Database, _ *Build) { d.Types = nil },
		func(_ *Database, b *Build) { b.Crates["bytes"] = []string{"9.0.0"} },
		func(_ *Database, b *Build) { b.Rustc = "1.100.1" },
		func(_ *Database, b *Build) { b.CompilerCommit = "another compiler" },
	} {
		d, b := database, build
		b.Crates = maps.Clone(build.Crates)
		change(&d, &b)
		config, err := SelectLayouts(b, d)
		require.Error(t, err)
		require.NotNil(t, config)
		require.Zero(t, config.HTTP1)
		require.NoError(t, d.CheckCompiler(b))
	}
	build.Rustc = "1.96.0"
	config, err := SelectLayouts(build, database)
	require.ErrorIs(t, err, ErrUnsupportedCompiler)
	require.Nil(t, config)
}

func TestSelectRejectsIncompleteRecords(t *testing.T) {
	database, build := measuredDatabase(t)
	for _, record := range database.Types {
		if record.Library == "bytes" {
			delete(record.Fields, "ptr")
		}
	}
	config, err := SelectLayouts(build, database)
	require.ErrorContains(t, err, "missing or invalid recorded")
	require.Zero(t, config.HTTP1)
}

func TestCompilerOnlyTrackingNeedsNoLibraryOffsets(t *testing.T) {
	database := Database{Profiles: []Profile{{Arch: "amd64", Rustc: "1.99.1"}}}
	config, err := SelectLayouts(Build{Arch: "amd64", Rustc: "1.99.0"}, database)
	require.NoError(t, err)
	require.Equal(t, &Layouts{}, config)
}

func TestSelectRejectsIncompatibleBytesSize(t *testing.T) {
	for _, size := range []uint32{40, 24} {
		database, build := measuredDatabase(t)
		for i := range database.Types {
			record := &database.Types[i]
			if record.Type == bytesType {
				record.Version = "1.13.0"
				record.Size = size
				record.Fields["ptr"] = 16
				if size == 40 {
					record.Fields["len"] = 24
				} else {
					record.Fields["len"] = 8
				}
			}
		}
		build.Crates["bytes"] = []string{"1.13.0"}
		config, err := SelectLayouts(build, database)
		require.Error(t, err, "must reject Bytes size %d; selected %+v", size, config)
		require.NotNil(t, config)
		require.Zero(t, config.HTTP1)
		require.NoError(t, database.CheckCompiler(build))
	}
}

func TestSelectRejectsUnknownBucketBytesSize(t *testing.T) {
	database, build := measuredDatabase(t)
	for i := range database.Types {
		if database.Types[i].Type == bucketType {
			database.Types[i].BytesSize = 0
		}
	}
	config, err := SelectLayouts(build, database)
	require.ErrorContains(t, err, "header bucket requires Bytes size")
	require.NotNil(t, config)
	require.Zero(t, config.HTTP1)
	require.NoError(t, database.CheckCompiler(build))
}

func TestSelectRejectsConflictingBucketBytesSizes(t *testing.T) {
	database, build := measuredDatabase(t)
	for _, record := range database.Types {
		if record.Type == bucketType {
			record.BytesSize++
			database.Types = append(database.Types, record)
			break
		}
	}
	config, err := SelectLayouts(build, database)
	require.ErrorContains(t, err, "conflicting recorded offsets")
	require.Zero(t, config.HTTP1)
}
