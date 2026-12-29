// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// lint-bpf-maps fails when a generated BPF object contains a map that none of
// its programs reference. See devdocs/bpf-unused-maps.md.
package main

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/cilium/ebpf"
)

var generatedObject = regexp.MustCompile(`^(.+)_[a-z0-9]+_bpfel\.o$`)

// unusedMapsAllowed lists the maps that no program of their object references:
// either unused on purpose, or a known leak not fixed yet. Keys are object paths
// without the _<arch>_bpfel.o suffix.
var unusedMapsAllowed = map[string]map[string]string{
	"pkg/internal/ebpf/generictracer/bpf": {
		"jump_table_um": "the uprobe_multi loader retargets tail calls to it (pkg/internal/ebpf/uprobe/uprobe.go)",
	},
	"pkg/internal/ebpf/gotracer/bpf": {
		"jump_table_um": "the uprobe_multi loader retargets tail calls to it (pkg/internal/ebpf/uprobe/uprobe.go)",
	},
	"pkg/internal/rdns/ebpf/cgroupskb/bpf": {
		"debug_events": "known leak: bpf_d_printk does not use it, but logger/bpf_dbg.h defines it; a private ring buffer",
	},
	"pkg/internal/statsolly/ebpf/stats": {
		"debug_events": "known leak: bpf_d_printk does not use it, but logger/bpf_dbg.h defines it; a private ring buffer",
	},
	"pkg/internal/ebpf/tpinjector/bpf": {
		"go_trace_map":       "known leak: find_parent_trace() runs with k_lw_thread_none, so its Go branch is dead; shared, no extra memory",
		"ongoing_goroutines": "known leak: find_parent_trace() runs with k_lw_thread_none, so its Go branch is dead; shared, no extra memory",
		"rust_h2_streams":    "known leak: the common/rust_task.h helpers that use it are never reached; shared, no extra memory",
		"rust_live_spans":    "known leak: the common/rust_task.h helpers that use it are never reached; shared, no extra memory",
	},
	"pkg/internal/ebpf/tpinjector/bpfh2mutationprobe": {
		"sockets": "the test attaches its sk_msg program to it from Go (h2_mutation_check_test.go)",
	},
}

func main() {
	problems, err := lint(os.Args[1:], unusedMapsAllowed)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	for _, problem := range problems {
		fmt.Fprintln(os.Stderr, problem)
	}
	if len(problems) > 0 {
		os.Exit(1)
	}
}

func lint(objects []string, allowlist map[string]map[string]string) ([]string, error) {
	if len(objects) == 0 {
		return nil, errors.New("no generated BPF objects given: run make generate")
	}

	var problems []string
	seen := map[string]bool{}
	for _, object := range objects {
		key, err := objectKey(object)
		if err != nil {
			return nil, err
		}
		seen[key] = true

		spec, err := ebpf.LoadCollectionSpec(object)
		if err != nil {
			return nil, fmt.Errorf("loading %s: %w", object, err)
		}

		problems = append(problems, checkObject(object, key, spec, allowlist[key])...)
	}

	return append(problems, missingObjects(seen, allowlist)...), nil
}

func objectKey(object string) (string, error) {
	object = filepath.ToSlash(filepath.Clean(object))

	match := generatedObject.FindStringSubmatch(path.Base(object))
	if match == nil {
		return "", fmt.Errorf("%s: not a generated bpf2go object (<name>_<arch>_bpfel.o)", object)
	}

	return path.Join(path.Dir(object), match[1]), nil
}

func checkObject(object, key string, spec *ebpf.CollectionSpec, allowed map[string]string) []string {
	// objects without programs only give Go a handle on shared maps and types
	if len(spec.Programs) == 0 {
		if len(allowed) > 0 {
			return []string{fmt.Sprintf("unusedMapsAllowed[%q]: the object has no programs, so it is never checked: remove the entry", key)}
		}
		return nil
	}

	unused := unreferencedMaps(spec)

	var problems []string
	for _, name := range unused {
		if _, ok := allowed[name]; !ok {
			problems = append(problems, fmt.Sprintf("%s: map %q has no program reference. Move it, with the code that uses it, "+
				"into a header that only its users include, or add it to unusedMapsAllowed[%q] in tools/lint-bpf-maps/main.go "+
				"with the reason. If you already moved it, regenerate the objects", object, name, key))
		}
	}

	for _, name := range slices.Sorted(maps.Keys(allowed)) {
		if !slices.Contains(unused, name) {
			problems = append(problems, fmt.Sprintf("%s: map %q is in unusedMapsAllowed[%q], but it is now referenced or gone: "+
				"remove the entry, or regenerate the objects", object, name, key))
		}
	}

	return problems
}

func missingObjects(seen map[string]bool, allowlist map[string]map[string]string) []string {
	var problems []string
	for _, key := range slices.Sorted(maps.Keys(allowlist)) {
		if !seen[key] {
			problems = append(problems, fmt.Sprintf("unusedMapsAllowed[%q] has no generated object: remove the entry, or regenerate the objects", key))
		}
	}

	return problems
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
