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

func TestAssignedProgramsReadsTaggedProgramFields(t *testing.T) {
	first, nested := new(ebpf.Program), new(ebpf.Program)
	objects := struct {
		testObjects
		Nested struct {
			Program *ebpf.Program `ebpf:"nested"`
		}
		Untagged *ebpf.Program
	}{
		testObjects: testObjects{
			testPrograms: testPrograms{First: first},
			testMaps:     testMaps{Events: new(ebpf.Map)},
		},
		Untagged: new(ebpf.Program),
	}
	objects.Nested.Program = nested

	programs := assignedPrograms(&objects)

	require.Len(t, programs, 2)
	require.Same(t, first, programs["first"])
	require.Same(t, nested, programs["nested"])
}

func TestAssignedProgramsIgnoresNonStructs(t *testing.T) {
	var nilObjects *testObjects
	for _, objects := range []any{nil, nilObjects, 42} {
		require.Empty(t, assignedPrograms(objects))
	}
}

func TestForgetLoadedProgram(t *testing.T) {
	clearLoadedPrograms(t)
	recordTestIDs(30, 10, 20)
	require.Equal(t, []ebpf.ProgramID{10, 20, 30}, LoadedProgramIDs())

	ForgetLoadedProgram(20)
	ForgetLoadedProgram(40)

	require.Equal(t, []ebpf.ProgramID{10, 30}, LoadedProgramIDs())
}

func TestRecordLoadedProgramsStopsWhenTheKernelRefusesToListIDs(t *testing.T) {
	clearLoadedPrograms(t)
	stubProgramGetNextID(t, func(ebpf.ProgramID) (ebpf.ProgramID, error) {
		return 0, unix.EPERM
	})
	recordTestIDs(10, 20)

	recordLoadedPrograms(&struct{}{})

	require.Empty(t, LoadedProgramIDs())
	require.True(t, recordingDisabled)
}

func TestRecordLoadedProgramsKeepsIDsOnOtherErrors(t *testing.T) {
	clearLoadedPrograms(t)
	stubProgramGetNextID(t, func(ebpf.ProgramID) (ebpf.ProgramID, error) {
		return 0, unix.EACCES
	})
	recordTestIDs(10, 20)

	recordLoadedPrograms(&struct{}{})

	require.Equal(t, []ebpf.ProgramID{10, 20}, LoadedProgramIDs())
	require.False(t, recordingDisabled)
}

func TestRecordLoadedProgramsDoesNothingOnceDisabled(t *testing.T) {
	clearLoadedPrograms(t)
	calls := 0
	stubProgramGetNextID(t, func(ebpf.ProgramID) (ebpf.ProgramID, error) {
		calls++
		return 0, unix.EPERM
	})
	recordTestIDs(10)
	recordLoadedPrograms(&struct{}{})
	require.Equal(t, 1, calls)

	recordTestIDs(20)
	recordLoadedPrograms(&struct{}{})

	require.Equal(t, 1, calls)
	require.Equal(t, []ebpf.ProgramID{20}, LoadedProgramIDs())
}

// clearLoadedPrograms empties the shared set before and after a test that compares it whole.
func clearLoadedPrograms(t *testing.T) {
	t.Helper()

	clearSet := func() {
		loadedMu.Lock()
		defer loadedMu.Unlock()

		clear(loadedPrograms)
		recordingDisabled = false
	}
	clearSet()
	t.Cleanup(clearSet)
}

func recordTestIDs(ids ...ebpf.ProgramID) {
	loadedMu.Lock()
	defer loadedMu.Unlock()

	for _, id := range ids {
		loadedPrograms[id] = struct{}{}
	}
}

func stubProgramGetNextID(t *testing.T, stub func(ebpf.ProgramID) (ebpf.ProgramID, error)) {
	t.Helper()

	original := programGetNextID
	t.Cleanup(func() {
		programGetNextID = original
	})
	programGetNextID = stub
}
