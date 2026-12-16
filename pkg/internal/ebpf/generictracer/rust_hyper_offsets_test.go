// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package generictracer // import "go.opentelemetry.io/obi/pkg/internal/ebpf/generictracer"

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

type rustTestOffsetsMap struct {
	entries map[BpfExecutableKeyT]BpfRustHyperOffsetsT
	writes  int
	putErr  error
}

func (m *rustTestOffsetsMap) Put(key, value any) error {
	if m.putErr != nil {
		return m.putErr
	}
	m.writes++
	m.entries[key.(BpfExecutableKeyT)] = value.(BpfRustHyperOffsetsT)
	return nil
}

func (m *rustTestOffsetsMap) Delete(key any) error {
	delete(m.entries, key.(BpfExecutableKeyT))
	return nil
}

func TestRustOffsetsSharedUntilLastProcess(t *testing.T) {
	controller := &rustController{}
	offsets := &rustTestOffsetsMap{entries: map[BpfExecutableKeyT]BpfRustHyperOffsetsT{}}
	attachment := rustAttachment{
		executable: BpfExecutableKeyT{Dev: 3, Ino: 42},
		hyper:      &BpfRustHyperOffsetsT{SenderPointer: 8},
	}
	first, second := &rustTarget{}, &rustTarget{}
	require.NoError(t, controller.retainHyperOffsets(first, attachment, offsets))
	require.NoError(t, controller.retainHyperOffsets(second, attachment, offsets))
	require.Len(t, offsets.entries, 1)
	require.Equal(t, 1, offsets.writes, "replicas reuse the existing table")

	controller.releaseHyperOffsets(first, offsets)
	require.Equal(t, *attachment.hyper, offsets.entries[attachment.executable])
	controller.releaseHyperOffsets(first, offsets)
	require.Len(t, offsets.entries, 1, "repeated cleanup must not release another PID's reference")
	controller.releaseHyperOffsets(second, offsets)
	require.Empty(t, offsets.entries)
	require.Empty(t, controller.hyperUsers)

	// A subsequent executable using the same identity must publish fresh offsets.
	attachment.hyper = &BpfRustHyperOffsetsT{SenderPointer: 16}
	require.NoError(t, controller.retainHyperOffsets(&rustTarget{}, attachment, offsets))
	require.Equal(t, *attachment.hyper, offsets.entries[attachment.executable])
	require.Equal(t, 2, offsets.writes)
}

func TestRustOffsetsDistinguishDevicesAndReplacements(t *testing.T) {
	controller := &rustController{}
	offsets := &rustTestOffsetsMap{entries: map[BpfExecutableKeyT]BpfRustHyperOffsetsT{}}
	keys := []BpfExecutableKeyT{{Dev: 1, Ino: 42}, {Dev: 2, Ino: 42}, {Dev: 1, Ino: 43}}
	for _, key := range keys {
		require.NoError(t, controller.retainHyperOffsets(&rustTarget{}, rustAttachment{
			executable: key, hyper: &BpfRustHyperOffsetsT{},
		}, offsets))
	}
	require.Len(t, offsets.entries, len(keys))
}

func TestRustOffsetsFailedPublicationAndRollback(t *testing.T) {
	controller := &rustController{}
	offsets := &rustTestOffsetsMap{
		entries: map[BpfExecutableKeyT]BpfRustHyperOffsetsT{},
		putErr:  errors.New("map full"),
	}
	attachment := rustAttachment{executable: BpfExecutableKeyT{Dev: 1, Ino: 42}, hyper: &BpfRustHyperOffsetsT{}}
	failed := &rustTarget{}
	require.ErrorContains(t, controller.retainHyperOffsets(failed, attachment, offsets), "map full")
	require.Zero(t, failed.hyperExecutable)
	require.Empty(t, controller.hyperUsers)

	offsets.putErr = nil
	running, rollback := &rustTarget{}, &rustTarget{}
	require.NoError(t, controller.retainHyperOffsets(running, attachment, offsets))
	require.NoError(t, controller.retainHyperOffsets(rollback, attachment, offsets))
	// A later capability-publication failure releases only this attachment's reference.
	controller.releaseHyperOffsets(rollback, offsets)
	require.Contains(t, offsets.entries, attachment.executable)
	require.EqualValues(t, 1, controller.hyperUsers[attachment.executable])
}
