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

// IdentityKey mirrors struct uprobe_identity_key in bpf/common/uprobe_identity.h.
type IdentityKey struct {
	PidNsInum uint32
	Tid       uint32
}

// ExecutableIdentity mirrors struct executable_key in bpf/common/executable.h.
type ExecutableIdentity struct {
	Dev uint64
	Ino uint64
}

// ResolveTargetIdentity attaches a short-lived legacy uprobe at offset so the
// kernel's uprobe_register kprobe captures the real target inode (dev, ino)
// for the current thread in its own PID namespace.
//
// Callers must pass a valid, non-semaphore instruction offset in executable.
func ResolveTargetIdentity(
	requests *ebpf.Map,
	program *ebpf.Program,
	executable *link.Executable,
	executablePath string,
	offset uint64,
) (uint64, uint64, error) {
	if requests == nil || program == nil || executable == nil {
		return 0, 0, errors.New("executable identity resolver is unavailable")
	}

	pidNsInum, err := currentPIDNamespaceInum()
	if err != nil {
		return 0, 0, fmt.Errorf("reading current PID namespace: %w", err)
	}

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	key := IdentityKey{
		PidNsInum: pidNsInum,
		Tid:       uint32(unix.Gettid()),
	}
	identity := ExecutableIdentity{}
	if err := requests.Put(&key, &identity); err != nil {
		return 0, 0, fmt.Errorf("requesting executable identity: %w", err)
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
		Options{Addresses: []uint64{offset}, PID: key.Tid},
	)
	if err != nil {
		return 0, 0, fmt.Errorf("registering temporary uprobe: %w", err)
	}

	lookupErr := requests.Lookup(&key, &identity)
	closeErr := temporaryProbe.Close()
	if closeErr != nil {
		slog.Warn("failed to close temporary uprobe used for identity resolution",
			"path", executablePath, "offset", fmt.Sprintf("%#x", offset), "error", closeErr)
	}
	if lookupErr != nil {
		return 0, 0, errors.Join(fmt.Errorf("reading executable identity: %w", lookupErr), closeErr)
	}
	if closeErr != nil {
		return 0, 0, fmt.Errorf("closing temporary uprobe: %w", closeErr)
	}
	if identity.Ino == 0 {
		return 0, 0, errors.New("the kernel did not report the executable identity")
	}

	return identity.Dev, identity.Ino, nil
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
