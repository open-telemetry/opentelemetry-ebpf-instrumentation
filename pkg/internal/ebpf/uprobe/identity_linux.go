// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package uprobe // import "go.opentelemetry.io/obi/pkg/internal/ebpf/uprobe"

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"runtime"
	"syscall"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

// ResolveTargetIdentity attaches a short-lived legacy uprobe at offset so the
// kernel's uprobe_register kprobe captures the real target inode identity for
// the current thread in its own PID namespace into valueOut.
//
// Callers supply their bpf2go-generated map key and value types so Go map
// accesses stay aligned with the eBPF C ABI, and must pass a valid,
// non-semaphore instruction offset in executable.
func ResolveTargetIdentity[K, V any](
	requests *ebpf.Map,
	program *ebpf.Program,
	executable *link.Executable,
	executablePath string,
	offset uint64,
	makeKey func(pidNsInum, tid uint32) K,
	valueOut *V,
) error {
	if requests == nil || program == nil || executable == nil || makeKey == nil || valueOut == nil {
		return errors.New("executable identity resolver is unavailable")
	}

	pidNsInum, err := currentPIDNamespaceInum()
	if err != nil {
		return fmt.Errorf("reading current PID namespace: %w", err)
	}

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	tid := uint32(unix.Gettid())
	key := makeKey(pidNsInum, tid)
	var value V
	*valueOut = value
	if err := requests.Put(&key, &value); err != nil {
		return fmt.Errorf("requesting executable identity: %w", err)
	}
	defer func() {
		_ = requests.Delete(&key)
	}()

	// Always attach through the legacy path (RefCtrOffset=0) scoped to the
	// locked resolver thread so Linux invokes uprobe_register() on 6.8-6.11
	// kernels without delivering probes to unrelated processes sharing the binary.
	temporaryProbe, err := AttachLegacy(
		executable,
		executablePath,
		program,
		Options{Addresses: []uint64{offset}, PID: tid},
	)
	if err != nil {
		return fmt.Errorf("registering temporary uprobe: %w", err)
	}

	lookupErr := requests.Lookup(&key, &value)
	closeErr := temporaryProbe.Close()
	if closeErr != nil {
		slog.Warn("failed to close temporary uprobe used for identity resolution",
			"path", executablePath, "offset", fmt.Sprintf("%#x", offset), "error", closeErr)
	}
	if lookupErr != nil {
		return errors.Join(fmt.Errorf("reading executable identity: %w", lookupErr), closeErr)
	}
	if closeErr != nil {
		return fmt.Errorf("closing temporary uprobe: %w", closeErr)
	}

	*valueOut = value
	return nil
}

func currentPIDNamespaceInum() (uint32, error) {
	info, err := os.Stat("/proc/self/ns/pid")
	if err != nil {
		return 0, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Ino == 0 {
		return 0, errors.New("invalid PID namespace stat")
	}
	return uint32(stat.Ino), nil
}
