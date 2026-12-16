// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && (amd64 || arm64) && privileged_tests

package uprobe

import (
	"bufio"
	"debug/elf"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/internal/procs"
)

const (
	overlayProbeSymbol = "main.triggerOverlayProbe"
	syncReadTimeout    = 5 * time.Second
)

func TestOverlayBackingFileUnpinsMount(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root and BPF privileges; run in an isolated privileged container")
	}
	require.NoError(t, rlimit.RemoveMemlock())

	targetBin := buildOverlayProbeBinary(t)
	probeOffset := symbolFileOffset(t, targetBin, overlayProbeSymbol)

	for _, legacy := range []bool{true, false} {
		t.Run(fmt.Sprintf("legacy=%t", legacy), func(t *testing.T) {
			ConfigureMulti(legacy)
			t.Cleanup(func() { ConfigureMulti(false) })

			if !legacy && !multiSupported() {
				t.Skip("kernel does not support process-scoped uprobe_multi links")
			}

			t.Run("negative control raw overlay fd pins mount with EBUSY", func(t *testing.T) {
				mounts := setupOverlayPair(t, targetBin)
				procA := startOverlayProbeProc(t, filepath.Join(mounts.mergedA, "bin", "target"))

				origFile, err := os.Open(fmt.Sprintf("/proc/%d/exe", procA.pid()))
				require.NoError(t, err)
				require.True(t, procs.IsOverlayFile(origFile))

				origExe, origPath, err := OpenExecutableFile(origFile)
				require.NoError(t, err)

				prog, _ := loadCountingUprobe(t, !legacy)
				closer, err := Attach(origExe, origPath, prog, Options{Addresses: []uint64{probeOffset}})
				require.NoError(t, err)
				assertAttachBackend(t, closer, legacy)

				require.NoError(t, origFile.Close())
				procA.triggerAndWait(t)

				err = unix.Unmount(mounts.mergedA, 0)
				require.ErrorIs(t, err, unix.EBUSY, "raw OverlayFS uprobe attachment must pin the OverlayFS mount")

				require.NoError(t, closer.Close())
				requireUnmountSucceeds(t, mounts.mergedA)
				mounts.mergedAUnmounted = true
			})

			t.Run("resolved backing file unpins mount while B keeps firing", func(t *testing.T) {
				mounts := setupOverlayPair(t, targetBin)
				procA := startOverlayProbeProc(t, filepath.Join(mounts.mergedA, "bin", "target"))

				origFile, err := os.Open(fmt.Sprintf("/proc/%d/exe", procA.pid()))
				require.NoError(t, err)
				require.True(t, procs.IsOverlayFile(origFile))

				identity := statIdentity(t, filepath.Join(mounts.lower, "bin", "target"))
				backing, err := procs.OpenBackingFile(app.PID(procA.pid()), origFile, identity)
				require.NoError(t, err)
				require.NotNil(t, backing)
				require.False(t, procs.IsOverlayFile(backing), "resolved backing file must not reside on overlayfs")

				backingExe, backingPath, err := OpenExecutableFile(backing)
				require.NoError(t, err)

				prog, hits := loadCountingUprobe(t, !legacy)
				closer, err := Attach(backingExe, backingPath, prog, Options{Addresses: []uint64{probeOffset}})
				require.NoError(t, err)
				t.Cleanup(func() { _ = closer.Close() })
				assertAttachBackend(t, closer, legacy)

				require.NoError(t, backing.Close())
				require.NoError(t, origFile.Close())
				procA.exitWithoutTrigger(t)

				// Unmount A WHILE the uprobe is still alive: must succeed without EBUSY.
				requireUnmountSucceeds(t, mounts.mergedA)
				mounts.mergedAUnmounted = true

				// Execute via B sharing the same lowerdir: probe must fire exactly once.
				procB := startOverlayProbeProc(t, filepath.Join(mounts.mergedB, "bin", "target"))
				procB.triggerAndWait(t)

				var count uint64
				require.NoError(t, hits.Lookup(uint32(0), &count))
				require.Equal(t, uint64(1), count, "uprobe on backing file must fire exactly once for mount B")

				// Close the probe and verify another run through B does not increment the counter.
				require.NoError(t, closer.Close())
				procB2 := startOverlayProbeProc(t, filepath.Join(mounts.mergedB, "bin", "target"))
				procB2.triggerAndWait(t)

				require.NoError(t, hits.Lookup(uint32(0), &count))
				require.Equal(t, uint64(1), count, "detached uprobe must not fire")
			})
		})
	}
}

func TestAttachTraceFSThreadScopedIdentityProbe(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root and BPF privileges; run in an isolated privileged container")
	}
	if _, err := os.Stat("/sys/kernel/debug/tracing/uprobe_events"); err != nil {
		if _, err2 := os.Stat("/sys/kernel/tracing/uprobe_events"); err2 != nil {
			t.Skip("tracefs uprobe_events is unavailable")
		}
	}
	require.NoError(t, rlimit.RemoveMemlock())

	targetBin := buildOverlayProbeBinary(t)
	probeOffset := symbolFileOffset(t, targetBin, "main.triggerOverlayProbe")
	// Force legacy program loading without PrepareSpecs so AttachTraceUprobeMulti
	// is never requested on kernels with uprobe_multi support.
	prog, hits := loadCountingUprobe(t, false)

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	closer, err := attachTraceFS(targetBin, prog, Options{
		Addresses: []uint64{probeOffset},
		PID:       uint32(unix.Gettid()),
	})
	require.NoError(t, err, "thread-scoped tracefs uprobe attach must succeed for locked resolver TID")
	closed := false
	defer func() {
		if !closed {
			_ = closer.Close()
		}
	}()

	// An unrelated process executing the same binary must not trigger our thread-scoped probe.
	unrelated := startOverlayProbeProc(t, targetBin)
	unrelated.triggerAndWait(t)

	var count uint64
	require.NoError(t, hits.Lookup(uint32(0), &count))
	require.Zero(t, count, "thread-scoped tracefs probe must not fire on unrelated processes")
	require.NoError(t, closer.Close())
	closed = true
}

func assertAttachBackend(t *testing.T, closer io.Closer, legacy bool) {
	t.Helper()
	if legacy {
		return
	}
	l, ok := closer.(link.Link)
	require.True(t, ok, "uprobe_multi must return a link.Link")
	info, err := l.Info()
	require.NoError(t, err)
	require.NotNil(t, info.UprobeMulti(), "expected actual uprobe_multi link, got fallback link")
}

type overlayPair struct {
	base             string
	lower            string
	mergedA          string
	mergedB          string
	mergedAUnmounted bool
}

func setupOverlayPair(t *testing.T, targetBin string) *overlayPair {
	t.Helper()

	base := t.TempDir()
	if err := unix.Mount("tmpfs", base, "tmpfs", 0, "size=64m"); err != nil {
		t.Skipf("cannot mount tmpfs backing layer: %v", err)
	}
	t.Cleanup(func() { _ = unix.Unmount(base, unix.MNT_DETACH) })

	pair := &overlayPair{
		base:    base,
		lower:   filepath.Join(base, "lower"),
		mergedA: filepath.Join(base, "mergedA"),
		mergedB: filepath.Join(base, "mergedB"),
	}
	upperA := filepath.Join(base, "upperA")
	workA := filepath.Join(base, "workA")
	upperB := filepath.Join(base, "upperB")
	workB := filepath.Join(base, "workB")

	for _, dir := range []string{
		filepath.Join(pair.lower, "bin"),
		upperA, workA, pair.mergedA,
		upperB, workB, pair.mergedB,
	} {
		require.NoError(t, os.MkdirAll(dir, 0o755))
	}

	copyExecutable(t, targetBin, filepath.Join(pair.lower, "bin", "target"))

	optsA := fmt.Sprintf("lowerdir=%s,upperdir=%s,workdir=%s", pair.lower, upperA, workA)
	if err := unix.Mount("overlay", pair.mergedA, "overlay", 0, optsA); err != nil {
		t.Skipf("cannot mount overlay A: %v", err)
	}
	t.Cleanup(func() {
		if !pair.mergedAUnmounted {
			_ = unix.Unmount(pair.mergedA, unix.MNT_DETACH)
		}
	})

	optsB := fmt.Sprintf("lowerdir=%s,upperdir=%s,workdir=%s", pair.lower, upperB, workB)
	if err := unix.Mount("overlay", pair.mergedB, "overlay", 0, optsB); err != nil {
		t.Skipf("cannot mount overlay B: %v", err)
	}
	t.Cleanup(func() { _ = unix.Unmount(pair.mergedB, unix.MNT_DETACH) })

	return pair
}

func requireUnmountSucceeds(t *testing.T, target string) {
	t.Helper()

	var lastErr error
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		lastErr = unix.Unmount(target, 0)
		if lastErr == nil {
			return
		}
		if !errors.Is(lastErr, unix.EBUSY) {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	require.NoError(t, lastErr, "non-lazy unmount of %s failed", target)
}

func statIdentity(t *testing.T, filePath string) procs.FileIdentity {
	t.Helper()
	var st unix.Stat_t
	require.NoError(t, unix.Stat(filePath, &st))
	return procs.FileIdentity{Dev: st.Dev, Ino: st.Ino}
}

func buildOverlayProbeBinary(t *testing.T) string {
	t.Helper()

	srcDir := t.TempDir()
	srcFile := filepath.Join(srcDir, "main.go")
	const src = `package main

import (
	"bufio"
	"os"
)

//go:noinline
func triggerOverlayProbe() int {
	return 42
}

func main() {
	_, _ = os.Stdout.Write([]byte{'R'})
	reader := bufio.NewReader(os.Stdin)
	b, err := reader.ReadByte()
	if err == nil && b == 'T' {
		_ = triggerOverlayProbe()
		_, _ = os.Stdout.Write([]byte{'D'})
	}
}
`
	require.NoError(t, os.WriteFile(srcFile, []byte(src), 0o600))

	outBin := filepath.Join(srcDir, "target")
	cmd := exec.Command("go", "build", "-o", outBin, srcFile)
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "building overlay probe binary: %s", string(out))
	return outBin
}

func copyExecutable(t *testing.T, src, dst string) {
	t.Helper()
	data, err := os.ReadFile(src)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(dst, data, 0o755))
}

func symbolFileOffset(t *testing.T, binPath, symbolName string) uint64 {
	t.Helper()
	f, err := elf.Open(binPath)
	require.NoError(t, err)
	defer f.Close()

	syms, err := f.Symbols()
	require.NoError(t, err)
	for _, sym := range syms {
		if sym.Name != symbolName {
			continue
		}
		for _, prog := range f.Progs {
			if prog.Type == elf.PT_LOAD && sym.Value >= prog.Vaddr && sym.Value < prog.Vaddr+prog.Filesz {
				return sym.Value - prog.Vaddr + prog.Off
			}
		}
	}
	t.Fatalf("symbol %s not found in %s", symbolName, binPath)
	return 0
}

func loadCountingUprobe(t *testing.T, prepareMulti bool) (*cebpf.Program, *cebpf.Map) {
	t.Helper()

	hits, err := cebpf.NewMap(&cebpf.MapSpec{
		Type:       cebpf.Array,
		KeySize:    4,
		ValueSize:  8,
		MaxEntries: 1,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = hits.Close() })

	spec := &cebpf.CollectionSpec{
		Programs: map[string]*cebpf.ProgramSpec{
			"count": {
				Name:        "obi_ovl_test",
				Type:        cebpf.Kprobe,
				SectionName: "uprobe/obi_ovl_test",
				Instructions: asm.Instructions{
					asm.StoreImm(asm.RFP, -4, 0, asm.Word),
					asm.LoadMapPtr(asm.R1, hits.FD()),
					asm.Mov.Reg(asm.R2, asm.RFP),
					asm.Add.Imm(asm.R2, -4),
					asm.FnMapLookupElem.Call(),
					asm.JEq.Imm(asm.R0, 0, "exit"),
					asm.Mov.Imm(asm.R1, 1),
					asm.StoreXAdd(asm.R0, asm.R1, asm.DWord),
					asm.Mov.Imm(asm.R0, 0).WithSymbol("exit"),
					asm.Return(),
				},
				License: "Dual MIT/GPL",
			},
		},
	}

	if prepareMulti {
		PrepareSpecs(spec)
	}
	prog, err := cebpf.NewProgram(spec.Programs["count"])
	require.NoError(t, err)
	t.Cleanup(func() { _ = prog.Close() })

	return prog, hits
}

type overlayProbeProc struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout *bufio.Reader
	done   bool
}

func startOverlayProbeProc(t *testing.T, binPath string) *overlayProbeProc {
	t.Helper()

	cmd := exec.Command(binPath)
	stdin, err := cmd.StdinPipe()
	require.NoError(t, err)
	stdout, err := cmd.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, cmd.Start())

	proc := &overlayProbeProc{
		cmd:    cmd,
		stdin:  stdin,
		stdout: bufio.NewReader(stdout),
	}
	t.Cleanup(func() {
		if !proc.done {
			_ = proc.stdin.Close()
			_ = proc.cmd.Process.Kill()
			_ = proc.cmd.Wait()
		}
	})

	require.Equal(t, byte('R'), readByteBounded(t, proc.stdout))
	return proc
}

func readByteBounded(t *testing.T, r *bufio.Reader) byte {
	t.Helper()
	type result struct {
		b   byte
		err error
	}
	ch := make(chan result, 1)
	go func() {
		b, err := r.ReadByte()
		ch <- result{b: b, err: err}
	}()
	select {
	case res := <-ch:
		require.NoError(t, res.err)
		return res.b
	case <-time.After(syncReadTimeout):
		t.Fatalf("timed out waiting for probe process synchronization")
		return 0
	}
}

func (p *overlayProbeProc) pid() int {
	return p.cmd.Process.Pid
}

func (p *overlayProbeProc) triggerAndWait(t *testing.T) {
	t.Helper()
	_, err := p.stdin.Write([]byte{'T'})
	require.NoError(t, err)
	require.NoError(t, p.stdin.Close())
	require.Equal(t, byte('D'), readByteBounded(t, p.stdout))
	require.NoError(t, p.cmd.Wait())
	p.done = true
}

func (p *overlayProbeProc) exitWithoutTrigger(t *testing.T) {
	t.Helper()
	_, err := p.stdin.Write([]byte{'Q'})
	require.NoError(t, err)
	require.NoError(t, p.stdin.Close())
	require.NoError(t, p.cmd.Wait())
	p.done = true
}
