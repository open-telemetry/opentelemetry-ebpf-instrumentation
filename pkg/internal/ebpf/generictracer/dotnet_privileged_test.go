// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && privileged_tests

package generictracer

import (
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/stretchr/testify/require"
)

func TestDotnetContextProgramsLoad(t *testing.T) {
	require.NoError(t, rlimit.RemoveMemlock())
	spec, err := LoadBpf()
	require.NoError(t, err)
	require.NoError(t, spec.Variables["filter_pids"].Set(int32(0)))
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
