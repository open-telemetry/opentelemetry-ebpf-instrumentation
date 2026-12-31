// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfconvenience // import "go.opentelemetry.io/obi/pkg/internal/ebpf/convenience"

import "github.com/cilium/ebpf"

// ShrinkMaps sets the named maps to one entry. Names missing from the spec are skipped,
// since not every object has every map.
func ShrinkMaps(spec *ebpf.CollectionSpec, names ...string) {
	for _, name := range names {
		if m := spec.Maps[name]; m != nil {
			m.MaxEntries = 1
		}
	}
}
