// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && privileged_tests

package ebpfconvenience // import "go.opentelemetry.io/obi/pkg/internal/ebpf/convenience"

import (
	"slices"
	"sync"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/rlimit"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestLoadSpecRecordsLoadedPrograms(t *testing.T) {
	clearLoadedPrograms(t)

	objects := loadTestObjects(t)

	expected := []ebpf.ProgramID{testProgramID(t, objects.First), testProgramID(t, objects.Second)}
	slices.Sort(expected)
	require.Equal(t, expected, LoadedProgramIDs())
}

// Two OBI instances in one process, such as two Collector receivers, load into the same set.
func TestLoadSpecKeepsProgramsOfEarlierLoads(t *testing.T) {
	clearLoadedPrograms(t)

	first := loadTestObjects(t)
	second := loadTestObjects(t)

	require.Subset(t, LoadedProgramIDs(), []ebpf.ProgramID{
		testProgramID(t, first.First), testProgramID(t, first.Second),
		testProgramID(t, second.First), testProgramID(t, second.Second),
	})
}

func TestLoadSpecForgetsClosedPrograms(t *testing.T) {
	clearLoadedPrograms(t)

	closed := loadTestObjects(t)
	require.NoError(t, closed.First.Close())
	require.NoError(t, closed.Second.Close())

	open := loadTestObjects(t)

	expected := []ebpf.ProgramID{testProgramID(t, open.First), testProgramID(t, open.Second)}
	slices.Sort(expected)
	require.Equal(t, expected, LoadedProgramIDs())
}

// The programs of the load that finds listing disabled are not recorded either.
func TestLoadSpecRecordsNothingWhenListingFailsWithEPERM(t *testing.T) {
	clearLoadedPrograms(t)
	stubProgramGetNextID(t, func(ebpf.ProgramID) (ebpf.ProgramID, error) {
		return 0, unix.EPERM
	})
	recordTestIDs(1)

	loadTestObjects(t)

	require.Empty(t, LoadedProgramIDs())
	require.True(t, recordingDisabled)
}

func loadTestObjects(t *testing.T) *testObjects {
	t.Helper()

	require.NoError(t, rlimit.RemoveMemlock())

	program := func(name string) *ebpf.ProgramSpec {
		return &ebpf.ProgramSpec{
			Name:         name,
			Type:         ebpf.SocketFilter,
			License:      "Dual MIT/GPL",
			Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()},
		}
	}
	spec := &ebpf.CollectionSpec{
		Maps: map[string]*ebpf.MapSpec{
			"events": {Name: "events", Type: ebpf.Hash, KeySize: 4, ValueSize: 4, MaxEntries: 1},
		},
		Programs: map[string]*ebpf.ProgramSpec{
			"first":  program("first"),
			"second": program("second"),
		},
	}

	var objects testObjects
	var mu sync.Mutex
	require.NoError(t, LoadSpec(spec, &objects, nil, map[string]*ebpf.Map{}, &mu, "", nil))
	t.Cleanup(func() {
		_ = objects.First.Close()
		_ = objects.Second.Close()
		_ = objects.Events.Close()
	})

	return &objects
}

func testProgramID(t *testing.T, program *ebpf.Program) ebpf.ProgramID {
	t.Helper()

	info, err := program.Info()
	require.NoError(t, err)
	id, ok := info.ID()
	require.True(t, ok)

	return id
}
