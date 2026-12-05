// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfconvenience

import (
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/stretchr/testify/require"
)

// generated bpf2go objects live next to their Go bindings under pkg/
const generatedObjectsRoot = "../../.."

var generatedObject = regexp.MustCompile(`^(.+)_[a-z0-9]+_bpfel\.o$`)

// unusedMapsAllowed lists the maps that no program of their object references:
// either unused on purpose, or a known leak not fixed yet. Keys are object paths
// relative to pkg/, without the _<arch>_bpfel.o suffix.
// See devdocs/bpf-unused-maps.md.
var unusedMapsAllowed = map[string]map[string]string{
	"internal/ebpf/generictracer/bpf": {
		"jump_table_um": "the uprobe_multi loader retargets tail calls to it (pkg/internal/ebpf/uprobe/uprobe.go)",
	},
	"internal/ebpf/gotracer/bpf": {
		"jump_table_um": "the uprobe_multi loader retargets tail calls to it (pkg/internal/ebpf/uprobe/uprobe.go)",
	},
	"internal/rdns/ebpf/xdp/bpf": {
		"debug_events": "known leak: bpf_d_printk does not use it, but logger/bpf_dbg.h defines it; a private ring buffer",
	},
	"internal/statsolly/ebpf/stats": {
		"debug_events": "known leak: bpf_d_printk does not use it, but logger/bpf_dbg.h defines it; a private ring buffer",
	},
	"internal/ebpf/tpinjector/bpf": {
		"go_trace_map":       "known leak: find_parent_trace() runs with k_lw_thread_none, so its Go branch is dead; shared, no extra memory",
		"ongoing_goroutines": "known leak: find_parent_trace() runs with k_lw_thread_none, so its Go branch is dead; shared, no extra memory",
		"rust_h2_streams":    "known leak: the common/rust_task.h helpers that use it are never reached; shared, no extra memory",
		"rust_live_spans":    "known leak: the common/rust_task.h helpers that use it are never reached; shared, no extra memory",
	},
	"internal/ebpf/tpinjector/bpfh2mutationprobe": {
		"sockets": "the test attaches its sk_msg program to it from Go (h2_mutation_check_test.go)",
	},
}

func TestGeneratedObjectsHaveNoUnusedMaps(t *testing.T) {
	objects := generatedObjects(t)
	require.NotEmpty(t, objects, "no generated BPF objects under pkg/: run make generate")

	seen := map[string]bool{}
	for _, object := range objects {
		key := objectKey(object)
		seen[key] = true

		spec, err := ebpf.LoadCollectionSpec(filepath.Join(generatedObjectsRoot, filepath.FromSlash(object)))
		require.NoError(t, err)

		// objects without programs only give Go a handle on shared maps and types
		if len(spec.Programs) == 0 {
			if len(unusedMapsAllowed[key]) > 0 {
				t.Errorf("unusedMapsAllowed[%q]: the object has no programs, so it is never checked: remove the entry", key)
			}
			continue
		}

		unused := unreferencedMaps(spec)
		allowed := unusedMapsAllowed[key]

		for _, name := range unused {
			if _, ok := allowed[name]; !ok {
				t.Errorf("%s: map %q has no program reference. Move it, with the code that uses it, "+
					"into a header that only its users include, or add it to unusedMapsAllowed[%q] with the reason. "+
					"If you already moved it, regenerate the objects for every architecture",
					"pkg/"+object, name, key)
			}
		}

		for name := range allowed {
			if !slices.Contains(unused, name) {
				t.Errorf("%s: map %q is in unusedMapsAllowed[%q], but it is now referenced or gone: remove the entry, "+
					"or regenerate the objects for every architecture",
					"pkg/"+object, name, key)
			}
		}
	}

	for key := range unusedMapsAllowed {
		if !seen[key] {
			t.Errorf("unusedMapsAllowed[%q] has no generated object: remove the entry, or regenerate the objects", key)
		}
	}
}

// generatedObjects returns the object paths relative to pkg/
func generatedObjects(t *testing.T) []string {
	var objects []string
	err := fs.WalkDir(os.DirFS(generatedObjectsRoot), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && generatedObject.MatchString(d.Name()) {
			objects = append(objects, p)
		}
		return nil
	})
	require.NoError(t, err)

	return objects
}

func objectKey(object string) string {
	return path.Join(path.Dir(object), generatedObject.FindStringSubmatch(path.Base(object))[1])
}

func unreferencedMaps(spec *ebpf.CollectionSpec) []string {
	referenced := map[string]bool{}
	for _, prog := range spec.Programs {
		for _, ins := range prog.Instructions {
			referenced[ins.Reference()] = true
		}
	}

	var unused []string
	for name := range spec.Maps {
		// sections such as .rodata and .bss
		if strings.HasPrefix(name, ".") {
			continue
		}
		if !referenced[name] {
			unused = append(unused, name)
		}
	}
	slices.Sort(unused)

	return unused
}
