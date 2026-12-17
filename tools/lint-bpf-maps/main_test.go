// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testObject = "pkg/tracer/bpf_x86_bpfel.o"

// collection returns a spec with the given maps and one program that references
// the maps in used
func collection(mapNames []string, used ...string) *ebpf.CollectionSpec {
	spec := &ebpf.CollectionSpec{Maps: map[string]*ebpf.MapSpec{}, Programs: map[string]*ebpf.ProgramSpec{}}
	for _, name := range mapNames {
		spec.Maps[name] = &ebpf.MapSpec{Name: name}
	}

	var insns asm.Instructions
	for _, name := range used {
		insns = append(insns, asm.LoadMapPtr(asm.R1, 0).WithReference(name))
	}
	insns = append(insns, asm.Return())
	spec.Programs["prog"] = &ebpf.ProgramSpec{Name: "prog", Instructions: insns}

	return spec
}

func TestCheckObjectReportsUnusedMap(t *testing.T) {
	spec := collection([]string{"used", "leaked"}, "used")

	problems := checkObject(testObject, "pkg/tracer/bpf", spec, nil)

	require.Len(t, problems, 1)
	assert.Contains(t, problems[0], `map "leaked" has no program reference`)
	assert.Contains(t, problems[0], `unusedMapsAllowed["pkg/tracer/bpf"]`)
}

func TestCheckObjectIgnoresSections(t *testing.T) {
	spec := collection([]string{"used", ".rodata", ".bss"}, "used")

	assert.Empty(t, checkObject(testObject, "pkg/tracer/bpf", spec, nil))
}

func TestCheckObjectAcceptsAllowedMap(t *testing.T) {
	spec := collection([]string{"used", "leaked"}, "used")

	assert.Empty(t, checkObject(testObject, "pkg/tracer/bpf", spec, map[string]string{"leaked": "reason"}))
}

func TestCheckObjectReportsStaleEntry(t *testing.T) {
	spec := collection([]string{"used"}, "used")

	problems := checkObject(testObject, "pkg/tracer/bpf", spec, map[string]string{"used": "reason", "gone": "reason"})

	require.Len(t, problems, 2)
	assert.Contains(t, problems[0], `map "gone" is in unusedMapsAllowed`)
	assert.Contains(t, problems[1], `map "used" is in unusedMapsAllowed`)
}

func TestCheckObjectWithoutPrograms(t *testing.T) {
	spec := &ebpf.CollectionSpec{Maps: map[string]*ebpf.MapSpec{"shared": {Name: "shared"}}}

	assert.Empty(t, checkObject(testObject, "pkg/tracer/bpf", spec, nil))

	problems := checkObject(testObject, "pkg/tracer/bpf", spec, map[string]string{"shared": "reason"})
	require.Len(t, problems, 1)
	assert.Contains(t, problems[0], "the object has no programs")
}

func TestMissingObjects(t *testing.T) {
	allowlist := map[string]map[string]string{
		"pkg/a/bpf": {"m": "reason"},
		"pkg/b/bpf": {"m": "reason"},
	}

	problems := missingObjects(map[string]bool{"pkg/a/bpf": true}, allowlist)

	require.Len(t, problems, 1)
	assert.Contains(t, problems[0], `unusedMapsAllowed["pkg/b/bpf"] has no generated object`)
}

func TestObjectKey(t *testing.T) {
	for object, want := range map[string]string{
		"pkg/internal/ebpf/gotracer/bpf_x86_bpfel.o":                  "pkg/internal/ebpf/gotracer/bpf",
		"./pkg/internal/ebpf/gotracer/bpf_arm64_bpfel.o":              "pkg/internal/ebpf/gotracer/bpf",
		"pkg/internal/ebpf/tpinjector/bpfh2mutationprobe_x86_bpfel.o": "pkg/internal/ebpf/tpinjector/bpfh2mutationprobe",
	} {
		got, err := objectKey(object)
		require.NoError(t, err)
		assert.Equal(t, want, got, object)
	}

	_, err := objectKey("pkg/internal/ebpf/gotracer/bpf.o")
	assert.Error(t, err)
}

func TestLintNeedsObjects(t *testing.T) {
	_, err := lint(nil, nil)
	assert.Error(t, err)
}
