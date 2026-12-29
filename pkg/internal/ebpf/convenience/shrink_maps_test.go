// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfconvenience

import (
	"testing"

	"github.com/cilium/ebpf"
)

func TestShrinkMaps(t *testing.T) {
	spec := makeSpec(map[string]*ebpf.MapSpec{
		"shrunk": {Type: ebpf.LRUHash, MaxEntries: 1 << 14},
		"kept":   {Type: ebpf.LRUHash, MaxEntries: 1 << 14},
	})

	ShrinkMaps(spec, "shrunk", "missing")

	if got := spec.Maps["shrunk"].MaxEntries; got != 1 {
		t.Errorf("shrunk map: got %d entries, want 1", got)
	}
	if got := spec.Maps["kept"].MaxEntries; got != 1<<14 {
		t.Errorf("unlisted map changed: got %d entries, want %d", got, 1<<14)
	}
	if _, ok := spec.Maps["missing"]; ok {
		t.Error("a missing name must not add a map")
	}
}
