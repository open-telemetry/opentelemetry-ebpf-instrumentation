// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && privileged_tests && livepatch_vm

package kprobe

import (
	"io"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"go.opentelemetry.io/obi/pkg/internal/ebpf/tracefs"
)

// The AL2023 VM runner supplies the matching signed module to this disposable guest.
func TestAL2023Livepatch(t *testing.T) {
	release, err := os.ReadFile("/proc/sys/kernel/osrelease")
	require.NoError(t, err)
	require.Equal(t, "6.12.113-138.209.amzn2023.x86_64\n", string(release))
	require.NoError(t, rlimit.RemoveMemlock())

	t.Run("PMU with read-only tracefs", func(t *testing.T) {
		const root = "/sys/kernel/tracing"
		require.NoError(t, unix.Mount("", root, "", unix.MS_REMOUNT|unix.MS_RDONLY, ""))
		t.Cleanup(func() { assert.NoError(t, unix.Mount("", root, "", unix.MS_REMOUNT, "")) })
		testLivepatchAttachments(t, false)
		assert.Equal(t, time.Second, tracefs.EffectiveShutdownTimeout(time.Second))
	})
	t.Run("PMU denied with writable tracefs", func(t *testing.T) {
		testLivepatchAttachments(t, true)
		assert.Equal(t, 3*time.Second, tracefs.EffectiveShutdownTimeout(time.Second))
	})
}

func testLivepatchAttachments(t *testing.T, pmuDenied bool) {
	t.Helper()
	const symbol = "inet_csk_listen_stop"
	const patch = "/sys/kernel/livepatch/livepatch_inet_reject"
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	// The perf event opens on CPU 0. Listener closes on CPU 1 must still reach BPF.
	var original, otherCPU unix.CPUSet
	require.NoError(t, unix.SchedGetaffinity(0, &original))
	otherCPU.Set(1)
	require.NoError(t, unix.SchedSetaffinity(0, &otherCPU))
	defer func() { assert.NoError(t, unix.SchedSetaffinity(0, &original)) }()

	if pmuDenied {
		restoreAttachments(t)
		attachPMU = func(string, *ebpf.Program, bool) (io.Closer, error) { return nil, unix.EACCES }
		attachExactPMU = attachPMU
	}
	originalMonitor := kernelProbes
	kernelProbes = &probeMonitor{patchDir: originalMonitor.patchDir, kallsyms: originalMonitor.kallsyms, interval: 100 * time.Millisecond}
	t.Cleanup(func() { kernelProbes = originalMonitor })
	attachPair := func() []listenerProbe {
		t.Helper()
		var probes []listenerProbe
		for _, ret := range []bool{false, true} {
			hits, prog := newProbeCounter(t, unix.Gettid())
			probe, err := Attach(symbol, prog, ret)
			require.NoError(t, err)
			t.Cleanup(func() { assert.NoError(t, probe.Close()) })
			require.NoError(t, prog.Close()) // Retries must work after the caller releases its program.
			probes = append(probes, listenerProbe{hits, probe})
		}
		return probes
	}

	early := attachPair()
	requireListenerHits(t, 1, early)

	module, err := os.Open("/livepatch-inet-reject.ko")
	require.NoError(t, err)
	defer module.Close()
	require.NoError(t, unix.FinitModule(int(module.Fd()), "", 0))
	require.Eventually(t, func() bool {
		b, e := os.ReadFile(patch + "/transition")
		return e == nil && string(b) == "0\n"
	}, 15*time.Second, 50*time.Millisecond)
	enabled, err := os.ReadFile(patch + "/enabled")
	require.NoError(t, err)
	require.Equal(t, "1\n", string(enabled))

	requireAmbiguousName := func() {
		t.Helper()
		_, prog := newProbeCounter(t, unix.Gettid())
		for _, ret := range []bool{false, true} {
			var bare io.Closer
			var err error
			wantErr := unix.EADDRNOTAVAIL
			if pmuDenied {
				wantErr = unix.EINVAL
				bare, err = tracefs.Attach(prog, tracefs.Options{Type: tracefs.Kprobe, Targets: []string{symbol}, Return: ret})
			} else {
				bare, err = attachPMU(symbol, prog, ret)
			}
			if bare != nil {
				require.NoError(t, bare.Close())
			}
			require.ErrorIs(t, err, wantErr, "bare symbol %s, return=%t", symbol, ret)
		}
	}
	requireAmbiguousName()
	active := attachPair()
	requireListenerHits(t, 1, active)
	requireListenerHits(t, 1, early)
	events, err := os.ReadFile("/sys/kernel/tracing/kprobe_events")
	require.NoError(t, err)
	if pmuDenied {
		require.Contains(t, string(events), "livepatch_inet_reject:"+symbol)
	} else {
		require.Empty(t, events)
	}

	const restrict = "/proc/sys/kernel/kptr_restrict"
	initial, err := os.ReadFile(restrict)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, os.WriteFile(restrict, initial, 0)) })
	require.NoError(t, os.WriteFile(restrict, []byte("2"), 0))
	hidden := attachPair()
	requireListenerHits(t, 1, hidden)

	require.NoError(t, os.WriteFile(patch+"/enabled", []byte("0"), 0))
	require.Eventually(t, func() bool {
		_, e := os.Stat(patch)
		return os.IsNotExist(e)
	}, 15*time.Second, 50*time.Millisecond)
	requireAmbiguousName()
	require.NoError(t, kernelProbes.scan())
	pending := attachPair() // OBI starts while the disabled module still owns the duplicate name.
	requireListenerHits(t, 0, pending)
	requireListenerHits(t, 0, active)
	requireListenerHits(t, 0, hidden)
	requireListenerHits(t, 1, early)

	require.NoError(t, unix.DeleteModule("livepatch_inet_reject", unix.O_NONBLOCK))
	// Let the real watcher restore all probes while kallsyms addresses are still hidden.
	require.Eventually(t, func() bool {
		kernelProbes.mu.Lock()
		defer kernelProbes.mu.Unlock()
		return len(kernelProbes.probes) == 0
	}, 5*time.Second, 50*time.Millisecond)
	requireListenerHits(t, 1, pending)
	requireListenerHits(t, 1, active)
	requireListenerHits(t, 1, hidden)
	for _, p := range pending {
		require.NoError(t, p.link.Close())
	}
	requireListenerHits(t, 0, pending)
}

type listenerProbe struct {
	hits *ebpf.Map
	link io.Closer
}

func requireListenerHits(t *testing.T, perClose uint64, probes []listenerProbe) {
	t.Helper()
	readCount := func(p listenerProbe) uint64 {
		var count uint64
		require.NoError(t, p.hits.Lookup(uint32(0), &count))
		return count
	}
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		before := make([]uint64, len(probes))
		for i, p := range probes {
			before[i] = readCount(p)
		}
		closeListener(t, family)
		for i, p := range probes {
			require.Equal(t, perClose, readCount(p)-before[i], "listener close, family=%d return=%t", family, i == 1)
		}
	}
}

func closeListener(t *testing.T, family int) {
	t.Helper()
	fd, err := unix.Socket(family, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
	require.NoError(t, err)
	require.NoError(t, unix.Listen(fd, 1))
	require.NoError(t, unix.Close(fd))
}
