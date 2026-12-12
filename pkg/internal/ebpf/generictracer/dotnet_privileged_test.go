// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && privileged_tests

package generictracer

import (
	"strconv"
	"testing"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/stretchr/testify/require"
)

func TestDotnetContextProgramsLoad(t *testing.T) {
	for _, share := range []bool{false, true} {
		t.Run("shared="+strconv.FormatBool(share), func(t *testing.T) {
			loadDotnetContextPrograms(t, share)
		})
	}
}

func loadDotnetContextPrograms(t *testing.T, share bool) {
	t.Helper()
	require.NoError(t, rlimit.RemoveMemlock())
	spec, err := LoadBpf()
	require.NoError(t, err)
	require.NoError(t, spec.Variables["filter_pids"].Set(int32(0)))
	require.NoError(t, spec.Variables["g_traces_ctx_v1_enabled"].Set(share))
	used := map[string]bool{}
	for name, program := range spec.Programs {
		if name != "obi_uprobe_dotnet_activity_control" && name != "obi_uprobe_dotnet_write_event" {
			delete(spec.Programs, name)
			continue
		}
		for _, instruction := range program.Instructions {
			if instruction.IsLoadFromMap() {
				used[instruction.Reference()] = true
			}
		}
	}
	for name, mapping := range spec.Maps {
		if !used[name] {
			delete(spec.Maps, name)
			continue
		}
		mapping.Pinning = ebpf.PinNone
	}
	collection, err := ebpf.NewCollection(spec)
	require.NoError(t, err)
	t.Cleanup(collection.Close)
	require.Len(t, collection.Programs, 2)
}

func TestClearDotnetTraceContext(t *testing.T) {
	require.NoError(t, rlimit.RemoveMemlock())
	contexts, err := ebpf.NewMap(&ebpf.MapSpec{
		Type: ebpf.LRUHash, KeySize: uint32(unsafe.Sizeof(uint64(0))),
		ValueSize: uint32(unsafe.Sizeof(BpfObiCtxInfoT{})), MaxEntries: 4,
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, contexts.Close()) })
	for _, id := range []uint64{42<<32 | 43, 42<<32 | 44, 45<<32 | 46} {
		require.NoError(t, contexts.Put(id, BpfObiCtxInfoT{}))
	}
	threads, err := ebpf.NewMap(&ebpf.MapSpec{
		Type: ebpf.LRUHash, KeySize: uint32(unsafe.Sizeof(uint64(0))),
		ValueSize: uint32(unsafe.Sizeof(BpfDotnetThreadActivityT{})), MaxEntries: 2,
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, threads.Close()) })
	require.NoError(t, threads.Put(uint64(42<<32|43), BpfDotnetThreadActivityT{Generation: 7}))
	require.NoError(t, threads.Put(uint64(45<<32|46), BpfDotnetThreadActivityT{Generation: 8}))
	require.NoError(t, clearDotnetTraceContext(threads, contexts, 7))
	var value BpfObiCtxInfoT
	for _, id := range []uint64{42<<32 | 43, 42<<32 | 44} {
		require.ErrorIs(t, contexts.Lookup(id, &value), ebpf.ErrKeyNotExist)
	}
	require.NoError(t, contexts.Lookup(uint64(45<<32|46), &value), "other processes must keep their context")
}
