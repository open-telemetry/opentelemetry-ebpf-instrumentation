// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && (amd64 || arm64)

package discover

import (
	"fmt"
	"io"
	"os"
	osexec "os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/prometheus/procfs"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/obi"
)

const (
	zombieSettleTimeout = 10 * time.Second
	zombieSettleTick    = 5 * time.Millisecond
	repeatedPolls       = 25
)

type zombiePoller struct {
	t         *testing.T
	pid       app.PID
	scanPorts bool
	acc       pollAccounter
}

func newZombiePoller(t *testing.T, pid int, scanPorts bool) *zombiePoller {
	t.Helper()
	previous := processPidsFunc
	processPidsFunc = func() ([]app.PID, error) {
		if _, err := os.Stat(fmt.Sprintf("/proc/%d", pid)); err != nil {
			return nil, nil
		}

		return []app.PID{app.PID(pid)}, nil
	}
	t.Cleanup(func() { processPidsFunc = previous })

	return &zombiePoller{
		t:         t,
		pid:       app.PID(pid),
		scanPorts: scanPorts,
		acc:       pollAccounter{cfg: &obi.Config{}, executableReady: ExecutableReady},
	}
}

func (p *zombiePoller) poll() (listed bool, events []Event[ProcessAttrs]) {
	p.t.Helper()
	fetched, err := fetchProcessInfo(p.scanPorts)
	require.NoError(p.t, err)
	_, listed = fetched[p.pid]

	return listed, p.acc.snapshot(fetched, false)
}

func (p *zombiePoller) pollUntilDropped() []Event[ProcessAttrs] {
	p.t.Helper()
	var events []Event[ProcessAttrs]
	require.Eventually(p.t, func() bool {
		listed, polled := p.poll()
		events = append(events, polled...)

		return !listed
	}, zombieSettleTimeout, zombieSettleTick)

	return events
}

func (p *zombiePoller) requireStable(wantListed bool) {
	p.t.Helper()
	for range repeatedPolls {
		listed, events := p.poll()
		require.Equal(p.t, wantListed, listed)
		require.Empty(p.t, events)
	}
}

func buildThreadsRepro(t *testing.T) string {
	t.Helper()
	binary := filepath.Join(t.TempDir(), "threads")
	cmd := osexec.CommandContext(t.Context(), "go", "build", "-o", binary, filepath.Join("testdata", "threads", "main.go"))
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "%s", out)

	return binary
}

func procStat(pid int) (procfs.ProcStat, error) {
	proc, err := procfs.NewProc(pid)
	if err != nil {
		return procfs.ProcStat{}, err
	}

	return proc.Stat()
}

func requireEventTypes(t *testing.T, events []Event[ProcessAttrs], want ...WatchEventType) {
	t.Helper()
	got := make([]WatchEventType, 0, len(events))
	for _, e := range events {
		got = append(got, e.Type)
	}
	require.Equal(t, want, got)
}

func startWatchedRepro(t *testing.T, binary, mode string, scanPorts bool) (*execveReproProcess, *zombiePoller) {
	t.Helper()
	child := startExecveRepro(t, binary, mode)
	child.expect(t, 'R')
	poller := newZombiePoller(t, child.cmd.Process.Pid, scanPorts)
	listed, events := poller.poll()
	require.True(t, listed)
	requireEventTypes(t, events, EventCreated)

	return child, poller
}

func forEachScanMode(t *testing.T, test func(t *testing.T, scanPorts bool)) {
	t.Helper()
	for _, scanPorts := range []bool{false, true} {
		t.Run(fmt.Sprintf("scanPorts=%t", scanPorts), func(t *testing.T) { test(t, scanPorts) })
	}
}

func TestUnreapedZombieIsReportedDeleted(t *testing.T) {
	binary := buildThreadsRepro(t)
	forEachScanMode(t, func(t *testing.T, scanPorts bool) {
		child, poller := startWatchedRepro(t, binary, "idle", scanPorts)

		require.NoError(t, child.cmd.Process.Kill())
		requireEventTypes(t, poller.pollUntilDropped(), EventDeleted)

		stat, err := procStat(child.cmd.Process.Pid)
		require.NoError(t, err)
		assert.Equal(t, "Z", stat.State, "the process must still be an unreaped zombie")
		assert.Equal(t, 1, stat.NumThreads)
		poller.requireStable(false)

		_ = child.wait()
		poller.requireStable(false)
	})
}

func TestZombieLeaderWithLiveThreadsIsKept(t *testing.T) {
	binary := buildThreadsRepro(t)
	forEachScanMode(t, func(t *testing.T, scanPorts bool) {
		child, poller := startWatchedRepro(t, binary, "leader-exit", scanPorts)
		pid := child.cmd.Process.Pid

		child.send(t)
		require.Eventually(t, func() bool {
			stat, err := procStat(pid)
			return err == nil && stat.State == "Z"
		}, zombieSettleTimeout, zombieSettleTick)
		stat, err := procStat(pid)
		require.NoError(t, err)
		require.Greater(t, stat.NumThreads, 1)
		poller.requireStable(true)

		require.NoError(t, child.cmd.Process.Kill())
		requireEventTypes(t, poller.pollUntilDropped(), EventDeleted)
		_ = child.wait()
	})
}

func TestExecveFromNonLeaderThreadIsKept(t *testing.T) {
	binary := buildThreadsRepro(t)
	forEachScanMode(t, func(t *testing.T, scanPorts bool) {
		child, poller := startWatchedRepro(t, binary, "thread-exec", scanPorts)

		execDone := make(chan error, 1)
		go func() {
			var b [1]byte
			_, err := io.ReadFull(child.stdout, b[:])
			if err == nil && b[0] != 'S' {
				err = io.ErrUnexpectedEOF
			}
			execDone <- err
		}()
		child.send(t)

		for polls := 0; ; polls++ {
			listed, events := poller.poll()
			require.True(t, listed, "process dropped after %d polls", polls)
			require.Empty(t, events)
			select {
			case err := <-execDone:
				require.NoError(t, err)
				poller.requireStable(true)
				child.send(t)
				_ = child.wait()
				return
			default:
			}
		}
	})
}
