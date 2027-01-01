// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package generictracer

import (
	"log/slog"
	"os"
	"testing"

	"github.com/hashicorp/golang-lru/v2/expirable"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app"
)

type fakeNetnsProcs struct {
	starts map[app.PID]uint64
	inodes map[app.PID]uint64
}

func newFakeNetnsProcs(t *testing.T) *fakeNetnsProcs {
	t.Helper()

	f := &fakeNetnsProcs{
		starts: map[app.PID]uint64{},
		inodes: map[app.PID]uint64{},
	}
	oldStart, oldInode := processStartTime, netnsInode
	processStartTime = func(pid app.PID) (uint64, error) {
		start, ok := f.starts[pid]
		if !ok {
			return 0, os.ErrNotExist
		}
		return start, nil
	}
	netnsInode = func(pid app.PID) (uint64, error) {
		inode, ok := f.inodes[pid]
		if !ok {
			return 0, os.ErrNotExist
		}
		return inode, nil
	}
	t.Cleanup(func() {
		processStartTime, netnsInode = oldStart, oldInode
	})

	return f
}

func newNetnsCacheTestTracer() *Tracer {
	return &Tracer{
		log:       slog.New(slog.DiscardHandler),
		seenNetns: expirable.NewLRU[uint64, netnsBackfillWitness](seenNetnsCacheLen, nil, seenNetnsTTL),
	}
}

func rememberNetnsWitness(t *testing.T, tracer *Tracer, inode uint64, pid app.PID) {
	t.Helper()

	witness, err := newNetnsBackfillWitness(pid)
	require.NoError(t, err)
	tracer.rememberNetnsBackfill(inode, witness)
}

func TestSeenNetnsCacheTracksLiveWitness(t *testing.T) {
	fake := newFakeNetnsProcs(t)
	fake.starts[100] = 10
	fake.inodes[100] = 42

	tracer := newNetnsCacheTestTracer()
	rememberNetnsWitness(t, tracer, 42, 100)

	require.True(t, tracer.netnsAlreadyBackfilled(42))
	require.True(t, tracer.seenNetns.Contains(42))
}

func TestSeenNetnsCacheInvalidatesWhenInodeIsReused(t *testing.T) {
	fake := newFakeNetnsProcs(t)
	fake.starts[100] = 10
	fake.inodes[100] = 42

	tracer := newNetnsCacheTestTracer()
	rememberNetnsWitness(t, tracer, 42, 100)

	delete(fake.starts, 100)
	delete(fake.inodes, 100)
	fake.starts[200] = 20
	fake.inodes[200] = 42

	require.False(t, tracer.netnsAlreadyBackfilled(42))
	require.False(t, tracer.seenNetns.Contains(42))

	rememberNetnsWitness(t, tracer, 42, 200)
	require.True(t, tracer.netnsAlreadyBackfilled(42))
}

func TestSeenNetnsCacheInvalidatesWhenWitnessPIDIsReused(t *testing.T) {
	fake := newFakeNetnsProcs(t)
	fake.starts[100] = 10
	fake.inodes[100] = 42

	tracer := newNetnsCacheTestTracer()
	rememberNetnsWitness(t, tracer, 42, 100)

	fake.starts[100] = 11
	require.False(t, tracer.netnsAlreadyBackfilled(42))
}

func TestSeenNetnsCacheInvalidatesWhenWitnessChangesNetns(t *testing.T) {
	fake := newFakeNetnsProcs(t)
	fake.starts[100] = 10
	fake.inodes[100] = 42

	tracer := newNetnsCacheTestTracer()
	rememberNetnsWitness(t, tracer, 42, 100)

	fake.inodes[100] = 43
	require.False(t, tracer.netnsAlreadyBackfilled(42))
}

func TestRememberNetnsBackfillRejectsWitnessReplacedDuringIteration(t *testing.T) {
	fake := newFakeNetnsProcs(t)
	fake.starts[100] = 10
	fake.inodes[100] = 42

	tracer := newNetnsCacheTestTracer()
	witness, err := newNetnsBackfillWitness(100)
	require.NoError(t, err)

	// the original process exits while the iterator runs and a new process
	// reuses both its PID and the namespace inode before the witness is stored
	fake.starts[100] = 11

	tracer.rememberNetnsBackfill(42, witness)

	require.False(t, tracer.seenNetns.Contains(42))
	require.False(t, tracer.netnsAlreadyBackfilled(42))
}

func TestRememberNetnsBackfillSkipsMissingWitness(t *testing.T) {
	newFakeNetnsProcs(t)

	tracer := newNetnsCacheTestTracer()
	_, err := newNetnsBackfillWitness(300)
	require.Error(t, err)

	require.False(t, tracer.seenNetns.Contains(42))
}
