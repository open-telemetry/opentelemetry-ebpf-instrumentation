// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && privileged_tests

package gotracer

import (
	"context"
	"io"
	"log/slog"
	"os"
	osexec "os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/features"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	discexec "go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	"go.opentelemetry.io/obi/pkg/config"
	ebpftracer "go.opentelemetry.io/obi/pkg/ebpf"
	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
	"go.opentelemetry.io/obi/pkg/export/imetrics"
	"go.opentelemetry.io/obi/pkg/internal/ebpf/uprobe"
	"go.opentelemetry.io/obi/pkg/internal/goexec"
	"go.opentelemetry.io/obi/pkg/obi"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
)

func TestGoOffsetsOfExecutablesSharingAnInode(t *testing.T) {
	forEachUprobeBackend(t, func(t *testing.T, disableMulti bool) {
		dir := mountOverlays(t, buildHTTPClientTarget(t))
		h := newUprobeTargetHarness(t, disableMulti)

		owner := startUprobeTargetProcess(t, dir+"/a/one")
		hardLink := startUprobeTargetProcess(t, dir+"/a/two")
		sibling := startUprobeTargetProcess(t, dir+"/b/one")
		ownerInfo, ownerGeneration := h.attach(owner)
		h.allow(hardLink) // it has the stat identity of its owner
		siblingInfo, siblingGeneration := h.attach(sibling)

		assert.Len(t, h.offsetsTables(), 1, "the overlays must share their probes")
		for name, process := range map[string]*uprobeTargetProcess{
			"owner": owner, "hard link": hardLink, "sibling": sibling,
		} {
			assert.Equal(t, "1", process.send(t, "NO_TP", "TP_COUNT="), name)
		}

		owner.stop()
		hardLink.stop()
		h.tracer.UnlinkExecutable(ownerInfo, ownerGeneration)
		unrelated := startUprobeTargetProcess(t, dir+"/a/other")
		unrelatedInfo, unrelatedGeneration := h.attach(unrelated)
		assert.Equal(t, "1", sibling.send(t, "NO_TP", "TP_COUNT="), "sibling without the owner")
		assert.Equal(t, "1", unrelated.send(t, "NO_TP", "TP_COUNT="), "unrelated")

		// an exec changes the offsets before OBI notices
		sibling.send(t, "EXEC "+dir+"/a/other", "READY")
		assert.Equal(t, "1", sibling.send(t, "NO_TP", "TP_COUNT="), "after exec")
		sibling.send(t, "EXEC "+dir+"/a/other", "READY")
		assert.Equal(t, "1", sibling.send(t, "NO_TP", "TP_COUNT="), "after executing the same file")

		h.tracer.UnlinkExecutable(siblingInfo, siblingGeneration)
		h.tracer.UnlinkExecutable(unrelatedInfo, unrelatedGeneration)
		assert.Empty(t, h.offsetsTables())
	})
}

func TestGoOffsetsOfBtrfsSubvolumes(t *testing.T) {
	if _, err := osexec.LookPath("mkfs.btrfs"); err != nil {
		t.Skip("mkfs.btrfs is not available")
	}

	forEachUprobeBackend(t, func(t *testing.T, disableMulti bool) {
		mnt := filepath.Join(t.TempDir(), "btrfs")
		t.Cleanup(func() { _ = osexec.Command("umount", "-l", mnt).Run() })
		// one transaction per subvolume gives both files the first inode number
		runShell(t, `truncate -s 400M "$1.img"; mkfs.btrfs -q "$1.img"; mkdir "$1"; mount -o loop "$1.img" "$1"
btrfs subvolume create "$1/a"; btrfs subvolume create "$1/b"
cp "$2" "$1/a/app"; cp "$3" "$1/b/app"; sync`, mnt, buildHTTPClientTarget(t), buildGRPCClientTarget(t, "tpgrpcclient"))
		var httpStat, grpcStat syscall.Stat_t
		require.NoError(t, syscall.Stat(mnt+"/a/app", &httpStat))
		require.NoError(t, syscall.Stat(mnt+"/b/app", &grpcStat))
		require.Equal(t, httpStat.Ino, grpcStat.Ino)
		require.NotEqual(t, httpStat.Dev, grpcStat.Dev)

		h := newUprobeTargetHarness(t, disableMulti)
		httpClient := startUprobeTargetProcess(t, mnt+"/a/app")
		grpcClient := startUprobeTargetProcess(t, mnt+"/b/app")
		h.attach(httpClient)
		h.attach(grpcClient)

		tables := h.offsetsTables()
		require.Len(t, tables, 2)
		assert.NotEqual(t, tables[0], tables[1])
		assert.Equal(t, "1", httpClient.send(t, "NO_TP", "TP_COUNT="))
		assert.Regexp(t, `^1:`, grpcClient.send(t, "REQUEST", "TP_RESULT="))
	})
}

// The device number of an unmounted overlay is reused for the next one, while the
// probes of its executables stay attached for the other overlays that share them.
func TestGoOffsetsSurviveReusedStatIdentity(t *testing.T) {
	forEachUprobeBackend(t, func(t *testing.T, disableMulti bool) {
		dir := mountOverlays(t, buildHTTPClientTarget(t))
		h := newUprobeTargetHarness(t, disableMulti)
		remaining := startUprobeTargetProcess(t, dir+"/a/one")
		gone := startUprobeTargetProcess(t, dir+"/b/one")
		h.attach(remaining)
		goneInfo, _ := h.attach(gone)
		gone.stop()
		before := h.offsetsTables()
		require.Len(t, before, 1)

		unrelated := startUprobeTargetProcess(t, buildGRPCClientTarget(t, "tpgrpcclient"))
		info := goProcessFileInfo(t, unrelated.pid())
		offsets, err := goexec.InspectOffsets(info, goFunctionNames(&h.cfg))
		require.NoError(t, err)
		reused := discexec.New(discexec.Init{
			Pid: info.Pid(), Ns: info.Ns(), ProExeLinkPath: info.ProExeLinkPath(), Dev: goneInfo.Dev(), Ino: goneInfo.Ino(),
		})
		var during []BpfOffTableT
		h.goTracer.beforeGoProbes = func() {
			during = h.offsetsTables()
			assert.Equal(t, "1", remaining.send(t, "NO_TP", "TP_COUNT="))
		}
		file, err := os.Open(info.ProExeLinkPath())
		require.NoError(t, err)
		defer file.Close()
		require.NoError(t, h.tracer.NewExecutableFile(file, &ebpftracer.Instrumentable{
			Type: svc.InstrumentableGolang, FileInfo: reused, Offsets: offsets,
		}))

		assert.Len(t, during, 2)
		assert.Contains(t, during, before[0])
		assert.Contains(t, h.offsetsTables(), before[0])
		assert.Equal(t, "1", remaining.send(t, "NO_TP", "TP_COUNT="))
	})
}

// The process exits before its libraries are inspected, which fails after all
// the Go probes are attached.
func TestFailedGoAttachmentRemovesOffsets(t *testing.T) {
	forEachUprobeBackend(t, func(t *testing.T, disableMulti bool) {
		bin := buildHTTPClientTarget(t)
		h := newUprobeTargetHarness(t, disableMulti)
		process := startUprobeTargetProcess(t, bin)
		tablesBeforeProbes := 0
		h.goTracer.beforeGoProbes = func() {
			tablesBeforeProbes = len(h.offsetsTables())
			process.stop()
		}

		info := goProcessFileInfo(t, process.pid())
		offsets, err := goexec.InspectOffsets(info, goFunctionNames(&h.cfg))
		require.NoError(t, err)
		_, err = h.attachOffsets(info, offsets)

		require.Error(t, err)
		assert.Equal(t, 1, tablesBeforeProbes)
		assert.Empty(t, h.offsetsTables())

		h.goTracer.beforeGoProbes = nil
		process = startUprobeTargetProcess(t, bin)
		h.attach(process)
		assert.Equal(t, "1", process.send(t, "NO_TP", "TP_COUNT="))
	})
}

func TestNewExecutableAttachesToTheInspectedExecutable(t *testing.T) {
	forEachUprobeBackend(t, func(t *testing.T, disableMulti bool) {
		bin := buildHTTPClientTarget(t)
		other := bin + "-copy"
		runShell(t, `cp "$1" "$2"`, bin, other)
		h := newUprobeTargetHarness(t, disableMulti)
		process := startUprobeTargetProcess(t, bin)
		info := goProcessFileInfo(t, process.pid())
		offsets, err := goexec.InspectOffsets(info, goFunctionNames(&h.cfg))
		require.NoError(t, err)
		attach := func(path string) error {
			executable, err := link.OpenExecutable(path)
			require.NoError(t, err)
			return h.tracer.NewExecutable(executable, &ebpftracer.Instrumentable{
				Type: svc.InstrumentableGolang, FileInfo: info, Offsets: offsets,
			})
		}
		h.goTracer.beforeGoProbes = func() { t.Error("no probe may be attached") }

		process.send(t, "EXEC "+other, "READY")
		require.ErrorContains(t, attach(info.ProExeLinkPath()), "executable identity changed")
		assert.Empty(t, h.offsetsTables())

		h.goTracer.beforeGoProbes = nil
		process.send(t, "EXEC "+bin, "READY")
		require.NoError(t, attach(other))
		h.tracer.AllowPID(info.Pid(), info.Ns(), info)
		assert.Equal(t, "1", process.send(t, "NO_TP", "TP_COUNT="))
	})
}

// Go restarts a function that has to grow the stack, which hits its entry probe again.
// A second run of execDC finds the entry of the first one and takes it as the parent.
func TestEntryProbeRunsOncePerCall(t *testing.T) {
	functions := []struct {
		name     string
		restarts bool
	}{
		{name: "main.smallFrame", restarts: true},
		{name: "main.mediumFrame", restarts: true},
		{name: "main.largeFrame", restarts: true},
		{name: "main.noStackCheck"},
	}

	forEachUprobeBackend(t, func(t *testing.T, disableMulti bool) {
		stats, err := ebpf.EnableStats(uint32(unix.BPF_STATS_RUN_TIME))
		require.NoError(t, err)
		defer stats.Close()

		h := newUprobeTargetHarness(t, disableMulti)
		program := h.goTracer.bpfObjects.ObiUprobeExecDC
		queries := h.goTracer.bpfObjects.OngoingSqlQueries
		process := startUprobeTargetProcess(t, buildGRPCClientTarget(t, "stackgrowth"))
		info := goProcessFileInfo(t, process.pid())
		executable, err := link.OpenExecutable(info.ProExeLinkPath())
		require.NoError(t, err)

		for _, function := range functions {
			t.Run(function.name, func(t *testing.T) {
				offsets, err := goexec.InspectOffsets(info, []string{function.name})
				require.NoError(t, err)
				require.Len(t, offsets.Funcs[function.name], 1)
				probe, err := uprobe.Attach(executable, info.ProExeLinkPath(), program, uprobe.Options{
					Addresses: []uint64{offsets.Funcs[function.name][0].EntryProbe()},
				})
				require.NoError(t, err)
				defer probe.Close()
				before, err := program.Stats()
				require.NoError(t, err)

				calls, err := strconv.Atoi(process.send(t, function.name, "CALLS="))
				require.NoError(t, err)

				after, err := program.Stats()
				require.NoError(t, err)
				hits := int(after.RunCount - before.RunCount)
				if function.restarts {
					assert.Greater(t, hits, calls, "no call grew the stack")
				} else {
					assert.Equal(t, calls, hits)
				}

				var key BpfGoAddrKeyT
				var query BpfSqlFuncInvocationT
				var recorded []BpfGoAddrKeyT
				recordedTwice := 0
				entries := queries.Iterate()
				for entries.Next(&key, &query) {
					recorded = append(recorded, key)
					if query.Tp.ParentId != [8]uint8{} {
						recordedTwice++
					}
				}
				require.NoError(t, entries.Err())
				assert.Len(t, recorded, calls)
				assert.Zero(t, recordedTwice)
				for _, key := range recorded {
					require.NoError(t, queries.Delete(&key))
				}
			})
		}
	})
}

func forEachUprobeBackend(t *testing.T, test func(t *testing.T, disableMulti bool)) {
	require.Equal(t, 0, os.Geteuid(), "privileged eBPF test must run as root")
	require.NoError(t, rlimit.RemoveMemlock())
	if !ebpfcommon.SupportsContextPropagationWithProbe(slog.Default()) {
		t.Skip("kernel does not support bpf_probe_write_user context propagation (e.g. lockdown); skipping")
	}

	t.Run("default", func(t *testing.T) { test(t, false) })
	if features.HaveBPFLinkUprobeMulti() == nil {
		t.Run("uprobe_multi disabled", func(t *testing.T) {
			t.Cleanup(func() { uprobe.ConfigureMulti(false) })
			test(t, true)
		})
	}
}

// mountOverlays mounts bin twice, as containers of one image do. xino=off makes
// overlayfs report another device than the one of its superblock.
func mountOverlays(t *testing.T, bin string) string {
	t.Helper()
	dir := t.TempDir()
	t.Cleanup(func() {
		for _, mount := range []string{"a", "b", "upper"} {
			_ = osexec.Command("umount", "-l", filepath.Join(dir, mount)).Run()
		}
	})
	runShell(t, `cd "$1"; mkdir lower upper a b; cp "$2" lower/one; ln lower/one lower/two; cp "$2" lower/other
mount -t tmpfs tmpfs upper
for m in a b; do
  mkdir "upper/$m" "upper/$m-work"
  mount -t overlay overlay -o "index=off,xino=off,lowerdir=lower,upperdir=upper/$m,workdir=upper/$m-work" "$m"
done`, dir, bin)
	return dir
}

func runShell(t *testing.T, script string, args ...string) {
	t.Helper()
	out, err := osexec.Command("sh", append([]string{"-ec", script, "sh"}, args...)...).CombinedOutput()
	require.NoErrorf(t, err, "%s", out)
}

type uprobeTargetProcess struct {
	cmd   *osexec.Cmd
	stdin io.Writer
	lines <-chan string
}

func startUprobeTargetProcess(t *testing.T, bin string) *uprobeTargetProcess {
	t.Helper()
	cmd := osexec.Command(bin)
	stdin, err := cmd.StdinPipe()
	require.NoError(t, err)
	stdout, err := cmd.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, cmd.Start())
	process := &uprobeTargetProcess{cmd: cmd, stdin: stdin, lines: collectClientLines(t, bin, stdout)}
	t.Cleanup(process.stop)
	waitForClientLine(t, process.lines, "READY", 30*time.Second)
	return process
}

func (p *uprobeTargetProcess) pid() app.PID { return app.PID(p.cmd.Process.Pid) }

func (p *uprobeTargetProcess) stop() {
	_ = p.cmd.Process.Kill()
	_ = p.cmd.Wait()
}

func (p *uprobeTargetProcess) send(t *testing.T, command, resultPrefix string) string {
	t.Helper()
	_, err := io.WriteString(p.stdin, command+"\n")
	require.NoError(t, err)
	line := waitForClientLine(t, p.lines, resultPrefix, 30*time.Second)
	return strings.TrimPrefix(strings.TrimSpace(line), resultPrefix)
}

type hookedTracer struct {
	*Tracer
	beforeGoProbes func()
}

func (h *hookedTracer) GoProbes() map[string][]*ebpfcommon.ProbeDesc {
	if h.beforeGoProbes != nil {
		h.beforeGoProbes()
	}
	return h.Tracer.GoProbes()
}

type uprobeTargetHarness struct {
	t        *testing.T
	cfg      obi.Config
	goTracer *hookedTracer
	tracer   *ebpftracer.ProcessTracer
}

func newUprobeTargetHarness(t *testing.T, disableMulti bool) *uprobeTargetHarness {
	t.Helper()
	h := &uprobeTargetHarness{t: t, cfg: obi.DefaultConfig}
	h.cfg.EBPF.ContextPropagation = config.ContextPropagationAll
	h.cfg.EBPF.DisableUprobeMulti = disableMulti

	filter := ebpfcommon.NewPIDsFilter(&h.cfg.Discovery, slog.Default(), imetrics.NoopReporter{})
	h.goTracer = &hookedTracer{Tracer: New(filter, &h.cfg, imetrics.NoopReporter{}, false)}
	eventContext := ebpfcommon.NewEBPFEventContext()
	eventContext.CommonPIDsFilter = filter
	h.tracer = ebpftracer.NewProcessTracer(ebpftracer.Go, []ebpftracer.Tracer{h.goTracer}, &h.cfg, imetrics.NoopReporter{})
	require.NoError(t, h.tracer.Init(eventContext, &h.cfg))

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.tracer.Run(ctx, eventContext, msg.NewQueue[[]request.Span](msg.ChannelBufferLen(100)))
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return h
}

func (h *uprobeTargetHarness) attach(process *uprobeTargetProcess) (*discexec.FileInfo, uint64) {
	h.t.Helper()
	info := goProcessFileInfo(h.t, process.pid())
	offsets, err := goexec.InspectOffsets(info, goFunctionNames(&h.cfg))
	require.NoError(h.t, err)
	generation, err := h.attachOffsets(info, offsets)
	require.NoError(h.t, err)
	return info, generation
}

func (h *uprobeTargetHarness) attachOffsets(info *discexec.FileInfo, offsets *goexec.Offsets) (uint64, error) {
	h.t.Helper()
	file, err := info.OpenExecutable()
	require.NoError(h.t, err)
	defer file.Close()
	ie := &ebpftracer.Instrumentable{Type: svc.InstrumentableGolang, FileInfo: info, Offsets: offsets}
	if err := h.tracer.NewExecutableFile(file, ie); err != nil {
		return 0, err
	}
	h.tracer.AllowPID(info.Pid(), info.Ns(), info)
	return ie.ExecutableGeneration, nil
}

func (h *uprobeTargetHarness) allow(process *uprobeTargetProcess) {
	info := goProcessFileInfo(h.t, process.pid())
	h.tracer.AllowPID(info.Pid(), info.Ns(), info)
}

func (h *uprobeTargetHarness) offsetsTables() []BpfOffTableT {
	h.t.Helper()
	var target uint64
	var table BpfOffTableT
	var tables []BpfOffTableT
	entries := h.goTracer.bpfObjects.GoOffsetsMap.Iterate()
	for entries.Next(&target, &table) {
		tables = append(tables, table)
	}
	require.NoError(h.t, entries.Err())
	return tables
}
