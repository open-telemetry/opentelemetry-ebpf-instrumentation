// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfconvenience

import (
	"testing"

	"github.com/cilium/ebpf"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// Same shape as the structs bpf2go generates: tagged fields grouped in embedded structs.
type testPrograms struct {
	First  *ebpf.Program `ebpf:"first"`
	Second *ebpf.Program `ebpf:"second"`
}

type testMaps struct {
	Events *ebpf.Map `ebpf:"events"`
}

type testObjects struct {
	testPrograms
	testMaps
}

func TestAssignedObjectsReadsTaggedFields(t *testing.T) {
	first, nested := new(ebpf.Program), new(ebpf.Program)
	events := new(ebpf.Map)
	objects := struct {
		testObjects
		Nested struct {
			Program *ebpf.Program `ebpf:"nested"`
		}
		Untagged *ebpf.Program
	}{
		testObjects: testObjects{
			testPrograms: testPrograms{First: first},
			testMaps:     testMaps{Events: events},
		},
		Untagged: new(ebpf.Program),
	}
	objects.Nested.Program = nested

	programs := assignedObjects[*ebpf.Program](&objects)

	require.Len(t, programs, 2)
	require.Same(t, first, programs["first"])
	require.Same(t, nested, programs["nested"])

	maps := assignedObjects[*ebpf.Map](&objects)

	require.Len(t, maps, 1)
	require.Same(t, events, maps["events"])
}

func TestAssignedObjectsIgnoresNonStructs(t *testing.T) {
	var nilObjects *testObjects
	for _, objects := range []any{nil, nilObjects, 42} {
		require.Empty(t, assignedObjects[*ebpf.Program](objects))
	}
}

func TestForgetLoadedProgram(t *testing.T) {
	clearLoadedObjects(t)
	recordTestIDs(loadedPrograms, 30, 10, 20)
	require.Equal(t, []ebpf.ProgramID{10, 20, 30}, LoadedProgramIDs())

	ForgetLoadedProgram(20)
	ForgetLoadedProgram(40)

	require.Equal(t, []ebpf.ProgramID{10, 30}, LoadedProgramIDs())
}

func TestForgetLoadedMap(t *testing.T) {
	clearLoadedObjects(t)
	recordTestIDs(loadedMaps, 30, 10, 20)
	require.Equal(t, []ebpf.MapID{10, 20, 30}, LoadedMapIDs())

	ForgetLoadedMap(20)
	ForgetLoadedMap(40)

	require.Equal(t, []ebpf.MapID{10, 30}, LoadedMapIDs())
}

func TestRecordLoadedObjectsStopsWhenTheKernelRefusesToListProgramIDs(t *testing.T) {
	clearLoadedObjects(t)
	stubGetNextID(t, loadedPrograms, func(ebpf.ProgramID) (ebpf.ProgramID, error) {
		return 0, unix.EPERM
	})
	stubGetNextID(t, loadedMaps, func(id ebpf.MapID) (ebpf.MapID, error) {
		return id + 1, nil
	})
	recordTestIDs(loadedPrograms, 10, 20)
	recordTestIDs(loadedMaps, 30)

	recordLoadedObjects(&struct{}{})

	require.Empty(t, LoadedProgramIDs())
	require.True(t, loadedPrograms.disabled)
	require.Equal(t, []ebpf.MapID{30}, LoadedMapIDs())
	require.False(t, loadedMaps.disabled)
}

func TestRecordLoadedObjectsStopsWhenTheKernelRefusesToListMapIDs(t *testing.T) {
	clearLoadedObjects(t)
	stubGetNextID(t, loadedPrograms, func(id ebpf.ProgramID) (ebpf.ProgramID, error) {
		return id + 1, nil
	})
	stubGetNextID(t, loadedMaps, func(ebpf.MapID) (ebpf.MapID, error) {
		return 0, unix.EPERM
	})
	recordTestIDs(loadedPrograms, 10)
	recordTestIDs(loadedMaps, 30)

	recordLoadedObjects(&struct{}{})

	require.Equal(t, []ebpf.ProgramID{10}, LoadedProgramIDs())
	require.False(t, loadedPrograms.disabled)
	require.Empty(t, LoadedMapIDs())
	require.True(t, loadedMaps.disabled)
}

func TestRecordLoadedObjectsKeepsIDsOnOtherErrors(t *testing.T) {
	clearLoadedObjects(t)
	stubGetNextID(t, loadedPrograms, func(ebpf.ProgramID) (ebpf.ProgramID, error) {
		return 0, unix.EACCES
	})
	stubGetNextID(t, loadedMaps, func(ebpf.MapID) (ebpf.MapID, error) {
		return 0, unix.EACCES
	})
	recordTestIDs(loadedPrograms, 10, 20)
	recordTestIDs(loadedMaps, 30)

	recordLoadedObjects(&struct{}{})

	require.Equal(t, []ebpf.ProgramID{10, 20}, LoadedProgramIDs())
	require.Equal(t, []ebpf.MapID{30}, LoadedMapIDs())
	require.False(t, loadedPrograms.disabled)
	require.False(t, loadedMaps.disabled)
}

func TestRecordLoadedObjectsDoesNothingOnceDisabled(t *testing.T) {
	clearLoadedObjects(t)
	calls := 0
	stubGetNextID(t, loadedPrograms, func(ebpf.ProgramID) (ebpf.ProgramID, error) {
		calls++
		return 0, unix.EPERM
	})
	recordTestIDs(loadedPrograms, 10)
	recordLoadedObjects(&struct{}{})
	require.Equal(t, 1, calls)

	recordTestIDs(loadedPrograms, 20)
	recordLoadedObjects(&struct{}{})

	require.Equal(t, 1, calls)
	require.Equal(t, []ebpf.ProgramID{20}, LoadedProgramIDs())
}

// clearLoadedObjects empties the shared sets before and after a test that compares them whole.
func clearLoadedObjects(t *testing.T) {
	t.Helper()

	clearSets := func() {
		loadedMu.Lock()
		defer loadedMu.Unlock()

		clear(loadedPrograms.ids)
		clear(loadedMaps.ids)
		loadedPrograms.disabled = false
		loadedMaps.disabled = false
	}
	clearSets()
	t.Cleanup(clearSets)
}

func recordTestIDs[ID objectID](set *idSet[ID], ids ...ID) {
	loadedMu.Lock()
	defer loadedMu.Unlock()

	set.add(ids)
}

func stubGetNextID[ID objectID](t *testing.T, set *idSet[ID], stub func(ID) (ID, error)) {
	t.Helper()

	original := set.getNextID
	t.Cleanup(func() {
		set.getNextID = original
	})
	set.getNextID = stub
}
