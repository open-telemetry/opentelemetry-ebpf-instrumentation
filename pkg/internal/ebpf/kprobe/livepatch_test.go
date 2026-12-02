// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package kprobe

import (
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"go.opentelemetry.io/obi/pkg/internal/ebpf/tracefs"
)

type countedLink struct{ closes int }

func (l *countedLink) Close() error {
	l.closes++
	return nil
}

func useTestMonitor(t *testing.T) *probeMonitor {
	t.Helper()
	root := t.TempDir()
	patchDir := filepath.Join(root, "livepatch")
	require.NoError(t, os.Mkdir(patchDir, 0o755))
	previous := kernelProbes
	kernelProbes = &probeMonitor{patchDir: patchDir, kallsyms: filepath.Join(root, "kallsyms"), interval: time.Hour}
	t.Cleanup(func() { kernelProbes = previous })
	return kernelProbes
}

func writePatchAttribute(t *testing.T, dir, name, value string) {
	t.Helper()
	require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(value+"\n"), 0o600))
}

func addTestLivepatch(t *testing.T, root, module, symbol string) string {
	t.Helper()
	dir := filepath.Join(root, module)
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "vmlinux", symbol+",1"), 0o755))
	writePatchAttribute(t, dir, "enabled", "1")
	writePatchAttribute(t, dir, "transition", "0")
	return dir
}

func TestActiveLivepatches(t *testing.T) {
	root := t.TempDir()
	// A patch to a different kernel object can name the same function.
	require.NoError(t, os.MkdirAll(filepath.Join(root, "unrelated", "other_object", "listener,1"), 0o755))
	first := addTestLivepatch(t, root, "z_first", "listener")
	modules, err := activeLivepatches(root, "listener")
	require.NoError(t, err)
	require.Equal(t, []string{"z_first"}, modules)

	second := addTestLivepatch(t, root, "a_second", "listener")
	modules, err = activeLivepatches(root, "listener")
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"z_first", "a_second"}, modules)
	writePatchAttribute(t, second, "stack_order", "invalid")
	_, err = activeLivepatches(root, "listener")
	require.ErrorContains(t, err, "cannot order livepatches")
	writePatchAttribute(t, first, "stack_order", "9")
	writePatchAttribute(t, second, "stack_order", "10")
	modules, err = activeLivepatches(root, "listener")
	require.NoError(t, err)
	require.Equal(t, []string{"a_second"}, modules)

	writePatchAttribute(t, second, "enabled", "0")
	writePatchAttribute(t, second, "transition", "1")
	modules, err = activeLivepatches(root, "listener")
	require.NoError(t, err)
	require.Equal(t, []string{"z_first"}, modules)
	writePatchAttribute(t, second, "transition", "0")
	modules, err = activeLivepatches(root, "listener")
	require.NoError(t, err)
	require.Equal(t, []string{"z_first"}, modules)
}

func TestUnorderedLivepatchStack(t *testing.T) {
	restoreAttachments(t)
	m := useTestMonitor(t)
	addTestLivepatch(t, m.patchDir, "first", "listener")
	second := addTestLivepatch(t, m.patchDir, "second", "listener")
	const symbols = "0 T listener\n0 t listener [first]\n0 t listener [second]\n0 t listener [unrelated]\n"
	require.NoError(t, os.WriteFile(m.kallsyms, []byte(symbols), 0o600))
	attachPMU = func(string, *ebpf.Program, bool) (io.Closer, error) { return nil, unix.EADDRNOTAVAIL }
	links := map[string]*countedLink{}
	attachExactPMU = func(target string, _ *ebpf.Program, _ bool) (io.Closer, error) {
		require.NotContains(t, links, target, "each target must be armed only once")
		links[target] = &countedLink{}
		return links[target], nil
	}

	probe, err := Attach("listener", nil, false)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, probe.Close()) })
	require.Len(t, links, 2)
	require.Contains(t, links, "first:listener")
	require.Contains(t, links, "second:listener")
	require.NoError(t, m.scan())

	writePatchAttribute(t, second, "enabled", "0")
	writePatchAttribute(t, second, "transition", "1")
	require.NoError(t, m.scan())
	require.Zero(t, links["first:listener"].closes)
	writePatchAttribute(t, second, "transition", "0")
	require.NoError(t, m.scan())
	require.Equal(t, 1, links["second:listener"].closes)

	addTestLivepatch(t, m.patchDir, "third", "listener")
	require.NoError(t, os.WriteFile(m.kallsyms, []byte(symbols+"0 t listener [third]\n"), 0o600))
	require.NoError(t, m.scan())
	require.Len(t, links, 3)
	require.Contains(t, links, "third:listener")
	require.NoError(t, probe.Close())
	require.NoError(t, probe.Close())
	for _, link := range links {
		require.Equal(t, 1, link.closes)
	}
}

func TestAttachCleansUpPartialLivepatchStack(t *testing.T) {
	restoreAttachments(t)
	m := useTestMonitor(t)
	addTestLivepatch(t, m.patchDir, "first", "listener")
	addTestLivepatch(t, m.patchDir, "second", "listener")
	require.NoError(t, os.WriteFile(m.kallsyms, []byte("0 T listener\n0 t listener [first]\n0 t listener [second]\n"), 0o600))
	attachPMU = func(string, *ebpf.Program, bool) (io.Closer, error) { return nil, unix.EADDRNOTAVAIL }
	first := &countedLink{}
	attachExactPMU = func(target string, _ *ebpf.Program, _ bool) (io.Closer, error) {
		if target == "first:listener" {
			return first, nil
		}
		require.Equal(t, "second:listener", target)
		return nil, unix.EBUSY
	}
	probe, err := Attach("listener", nil, true)
	require.ErrorIs(t, err, unix.EBUSY)
	require.Nil(t, probe)
	require.Equal(t, 1, first.closes)
	require.Empty(t, m.probes)
}

func TestReplacementHandoff(t *testing.T) {
	restoreAttachments(t)
	m := useTestMonitor(t)
	patch := addTestLivepatch(t, m.patchDir, "patch", "listener")
	const hidden = "0 T listener\n0 t listener [patch]\n0 t listener [unrelated]\n"
	require.NoError(t, os.WriteFile(m.kallsyms, []byte(hidden), 0o600))
	attachPMU = func(string, *ebpf.Program, bool) (io.Closer, error) { return nil, unix.EADDRNOTAVAIL }
	links := map[string]*countedLink{}
	fail := false
	attachExactPMU = func(target string, _ *ebpf.Program, ret bool) (io.Closer, error) {
		require.True(t, ret)
		if fail {
			return nil, unix.EBUSY
		}
		require.NotContains(t, links, target)
		links[target] = &countedLink{}
		return links[target], nil
	}

	l, err := Attach("listener", nil, true)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, l.Close()) })
	require.Len(t, links, 1)
	previous := links["patch:listener"]
	require.NotNil(t, previous)

	// Keep the working replacement if the next attachment fails.
	next := addTestLivepatch(t, m.patchDir, "next", "listener")
	writePatchAttribute(t, patch, "stack_order", "1")
	writePatchAttribute(t, next, "stack_order", "2")
	require.NoError(t, os.WriteFile(m.kallsyms, []byte(hidden+"0 t listener [next]\n"), 0o600))
	fail = true
	require.NoError(t, m.scan())
	require.Zero(t, previous.closes)
	fail = false
	require.NoError(t, m.scan())
	require.Equal(t, 1, previous.closes)
	current := links["next:listener"]
	require.NotNil(t, current)
	require.NoError(t, m.scan())
	require.Zero(t, current.closes)

	// Rollback can leave the disabled modules in kallsyms until they are unloaded.
	writePatchAttribute(t, patch, "enabled", "0")
	writePatchAttribute(t, next, "enabled", "0")
	require.NoError(t, m.scan())
	require.Equal(t, 1, current.closes)
	require.Contains(t, links, "listener", "try the original name as soon as rollback is detected")
	require.Empty(t, m.probes)
	require.NoError(t, os.WriteFile(m.kallsyms, []byte("0 T listener\n"), 0o600))
	require.NoError(t, m.scan())
	require.Empty(t, m.probes)
	require.Contains(t, links, "listener")
	require.NoError(t, l.Close())
	require.NoError(t, l.Close())
	for _, link := range links {
		assert.Equal(t, 1, link.closes)
	}
}

func TestScanContinuesRetriesAfterSysfsError(t *testing.T) {
	for _, missing := range []string{"", "patch/enabled"} {
		t.Run(filepath.Join("livepatch", missing), func(t *testing.T) {
			restoreAttachments(t)
			m := useTestMonitor(t)
			patch := addTestLivepatch(t, m.patchDir, "patch", "listener")
			otherPatch := addTestLivepatch(t, m.patchDir, "other_patch", "other")
			const remaining = "0 T listener\n0 t listener [patch]\n0 T other\n"
			require.NoError(t, os.WriteFile(m.kallsyms, []byte(remaining+"0 t other [other_patch]\n"), 0o600))

			attachPMU = func(string, *ebpf.Program, bool) (io.Closer, error) { return nil, unix.EADDRNOTAVAIL }
			links := map[string]*countedLink{}
			otherNameAttempts := 0
			attachExactPMU = func(target string, _ *ebpf.Program, _ bool) (io.Closer, error) {
				if target == "other" {
					otherNameAttempts++
					if otherNameAttempts == 1 {
						return nil, unix.EADDRNOTAVAIL
					}
				}
				require.NotContains(t, links, target)
				links[target] = &countedLink{}
				return links[target], nil
			}
			for _, symbol := range []string{"listener", "other"} {
				probe, err := Attach(symbol, nil, false)
				require.NoError(t, err)
				t.Cleanup(func() { assert.NoError(t, probe.Close()) })
			}

			require.Contains(t, links, "patch:listener")
			require.Contains(t, links, "other_patch:other")

			// Rollback leaves the other probe waiting until its module unloads.
			require.NoError(t, os.RemoveAll(otherPatch))
			require.NoError(t, m.scan())
			require.Equal(t, 1, otherNameAttempts)
			require.NotContains(t, links, "other")
			require.Equal(t, 1, links["other_patch:other"].closes)
			require.NoError(t, m.scan())
			require.Equal(t, 1, otherNameAttempts, "the same duplicate need not be retried on every scan")

			require.NoError(t, os.WriteFile(m.kallsyms, []byte(remaining), 0o600))
			path := filepath.Join(m.patchDir, missing)
			require.NoError(t, os.Rename(path, path+".away"))
			err := m.scan()
			require.Equal(t, 2, otherNameAttempts)
			require.Contains(t, links, "other")
			require.Zero(t, links["patch:listener"].closes)
			require.ErrorIs(t, err, os.ErrNotExist)
			require.ErrorContains(t, err, path)

			require.NoError(t, os.Rename(path+".away", path))
			writePatchAttribute(t, patch, "enabled", "0")
			require.NoError(t, m.scan())
			require.Equal(t, 1, links["patch:listener"].closes)
		})
	}
}

func TestRollbackRetriesOriginalAfterUnload(t *testing.T) {
	restoreAttachments(t)
	m := useTestMonitor(t)
	patch := addTestLivepatch(t, m.patchDir, "patch", "listener")
	require.NoError(t, os.WriteFile(m.kallsyms, []byte("0 T listener\n0 t listener [patch]\n"), 0o600))
	attachPMU = func(string, *ebpf.Program, bool) (io.Closer, error) { return nil, unix.EADDRNOTAVAIL }
	replacement, original := &countedLink{}, &countedLink{}
	var nameAttempts int
	attachExactPMU = func(target string, _ *ebpf.Program, _ bool) (io.Closer, error) {
		if target == "patch:listener" {
			return replacement, nil
		}
		require.Equal(t, "listener", target)
		nameAttempts++
		if nameAttempts == 1 {
			return nil, unix.EADDRNOTAVAIL
		}
		if nameAttempts == 2 {
			return nil, unix.EBUSY
		}
		return nil, unix.EACCES
	}
	attachTraceFSEvent = func(_ *ebpf.Program, opts tracefs.Options) (io.Closer, error) {
		require.Equal(t, tracefs.Options{Type: tracefs.Kprobe, Targets: []string{"listener"}, Return: true}, opts)
		require.Equal(t, 3, nameAttempts)
		return original, nil
	}
	probe, err := Attach("listener", nil, true)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, probe.Close()) })
	writePatchAttribute(t, patch, "enabled", "0")
	require.NoError(t, m.scan())
	require.Equal(t, 1, nameAttempts)
	require.Equal(t, 1, replacement.closes)
	require.Len(t, m.probes, 1)
	require.NoError(t, os.WriteFile(m.kallsyms, []byte("0 T listener\n"), 0o600))
	require.NoError(t, m.scan())
	require.Equal(t, 2, nameAttempts)
	require.Len(t, m.probes, 1)
	require.NoError(t, m.scan())
	require.Empty(t, m.probes)
	require.NoError(t, probe.Close())
	require.Equal(t, 1, original.closes)
}

func TestAttachDuringRollback(t *testing.T) {
	restoreAttachments(t)
	m := useTestMonitor(t)
	const base = "0 T listener\n"
	require.NoError(t, os.WriteFile(m.kallsyms, []byte(base+"0 t listener [patch]\n"), 0o600))
	attachPMU = func(string, *ebpf.Program, bool) (io.Closer, error) { return nil, unix.EADDRNOTAVAIL }
	probe, err := Attach("listener", nil, true)
	require.NoError(t, err, "an ambiguous listener must not stop the process tracer")
	t.Cleanup(func() { assert.NoError(t, probe.Close()) })
	require.Len(t, m.probes, 1)

	closed, err := Attach("listener", nil, false)
	require.NoError(t, err)
	require.NoError(t, closed.Close())
	require.NoError(t, closed.Close())
	require.Len(t, m.probes, 1)

	var attempts int
	original := &countedLink{}
	attachExactPMU = func(target string, _ *ebpf.Program, ret bool) (io.Closer, error) {
		require.Equal(t, "listener", target)
		require.True(t, ret)
		attempts++
		return original, nil
	}
	require.NoError(t, m.scan())
	require.Zero(t, attempts)
	require.NoError(t, os.WriteFile(m.kallsyms, []byte(base), 0o600))
	require.NoError(t, m.scan())
	require.Equal(t, 1, attempts)
	require.Empty(t, m.probes)
	require.NoError(t, probe.Close())
	require.Equal(t, 1, original.closes)
}

func TestAttachDuringLivepatchTransition(t *testing.T) {
	restoreAttachments(t)
	m := useTestMonitor(t)
	timeout := tracefs.EffectiveShutdownTimeout(time.Second)
	dir := addTestLivepatch(t, m.patchDir, "patch", "listener")
	writePatchAttribute(t, dir, "transition", "1")
	require.NoError(t, os.WriteFile(m.kallsyms, []byte("0010 T listener\n0020 t listener [patch]\n"), 0o600))
	attachPMU = func(string, *ebpf.Program, bool) (io.Closer, error) { return nil, unix.EACCES }
	var targets []string
	attachTraceFSEvent = func(_ *ebpf.Program, opts tracefs.Options) (io.Closer, error) {
		targets = append(targets, opts.Targets...)
		if opts.Targets[0] == "listener" {
			return nil, unix.EINVAL
		}
		return nopCloser{}, nil
	}
	probe, err := Attach("listener", nil, false)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, probe.Close()) })
	require.NoError(t, m.scan())
	require.Equal(t, []string{"listener"}, targets)
	require.Equal(t, timeout, tracefs.EffectiveShutdownTimeout(time.Second))
	attachExactPMU = attachPMU
	writePatchAttribute(t, dir, "transition", "0")
	require.NoError(t, m.scan())
	require.Equal(t, []string{"listener", "patch:listener"}, targets)
}

func TestLivepatchMustDefineTheFunction(t *testing.T) {
	restoreAttachments(t)
	m := useTestMonitor(t)
	attachPMU = func(string, *ebpf.Program, bool) (io.Closer, error) { return nil, unix.EADDRNOTAVAIL }
	attachExactPMU = func(string, *ebpf.Program, bool) (io.Closer, error) {
		t.Fatal("unexpected attachment")
		return nil, nil
	}
	addTestLivepatch(t, m.patchDir, "patch", "listener")
	for _, extra := range []string{"", "0 d listener [patch]\n", "0 w listener [patch]\n0 t listener [patch]\n"} {
		require.NoError(t, os.WriteFile(m.kallsyms, []byte("0 T listener\n0 t listener [other]\n"+extra), 0o600))
		_, err := Attach("listener", nil, false)
		require.ErrorContains(t, err, "cannot identify function")
		require.Empty(t, m.probes)
	}
}
