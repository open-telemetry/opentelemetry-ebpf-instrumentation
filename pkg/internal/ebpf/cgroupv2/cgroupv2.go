// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package cgroupv2 // import "go.opentelemetry.io/obi/pkg/internal/ebpf/cgroupv2"

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/internal/helpers/container"
)

const (
	cgroupV2Hybrid = container.CgroupRoot + "/unified"

	// kernfs numbers the root of a hierarchy 1 (fs/kernfs/dir.c)
	rootCgroupID = 1
	// the handle type of kernfs files, whose handle is the node id: the cgroup id (fs/kernfs/mount.c)
	fileIDKernfs = 0xfe
)

var errNoCgroupV2 = errors.New("no cgroupv2 hierarchy found")

// cgroupV2Result holds either a path (tier 1/2) or an mfd (tier 3 anonymous
// mount). The mfd is kept open for the process lifetime by sync.OnceValue.
type cgroupV2Result struct {
	path string
	mfd  int
	err  error
}

var cgroupV2Once = sync.OnceValue(func() cgroupV2Result {
	log := slog.With("component", "ebpf.cgroupv2")
	if container.IsCgroup2Mount(container.CgroupRoot) {
		return cgroupV2Result{path: container.CgroupRoot, mfd: -1}
	}
	if container.IsCgroup2Mount(cgroupV2Hybrid) {
		return cgroupV2Result{path: cgroupV2Hybrid, mfd: -1}
	}
	mfd, err := fsmountCgroupV2()
	if err != nil {
		log.Warn("could not self-mount cgroupv2", "error", err)
		return cgroupV2Result{mfd: -1, err: errNoCgroupV2}
	}
	log.Info("self-mounted cgroup2 hierarchy via fsmount", "mfd", mfd)
	return cgroupV2Result{mfd: mfd}
})

// resolveCgroupV2 uses the configured hierarchy when one is given, so a host
// cgroup2 mounted outside /sys/fs/cgroup can be targeted from a container with
// its own cgroup namespace.
func resolveCgroupV2(cgroupPath string) cgroupV2Result {
	if cgroupPath == "" {
		return cgroupV2Once()
	}
	if !container.IsCgroup2Mount(cgroupPath) {
		return cgroupV2Result{mfd: -1, err: fmt.Errorf("%s is not a cgroupv2 mount", cgroupPath)}
	}
	return cgroupV2Result{path: cgroupPath, mfd: -1}
}

// fsmountCgroupV2 creates an anonymous cgroupv2 mount via fsopen+fsmount.
// The returned fd must stay open for the lifetime of any BPF link attached
// to it. Works on read-only filesystems; leaves no entry in /proc/mounts.
func fsmountCgroupV2() (int, error) {
	fsfd, err := unix.Fsopen("cgroup2", unix.FSOPEN_CLOEXEC)
	if err != nil {
		return -1, err
	}
	defer unix.Close(fsfd)
	if err := unix.FsconfigCreate(fsfd); err != nil {
		return -1, err
	}
	return unix.Fsmount(fsfd, unix.FSMOUNT_CLOEXEC, 0)
}

// id returns the cgroup id of a path relative to the root of the hierarchy.
func (r cgroupV2Result) id(rel string) (uint64, error) {
	if r.path != "" {
		return cgroupID(unix.AT_FDCWD, filepath.Join(r.path, rel))
	}
	return cgroupID(r.mfd, strings.TrimPrefix(rel, "/"))
}

func cgroupID(dirfd int, path string) (uint64, error) {
	flags := 0
	if path == "" {
		flags = unix.AT_EMPTY_PATH
	}
	handle, _, err := unix.NameToHandleAt(dirfd, path, flags)
	if err != nil {
		return 0, err
	}
	id := handle.Bytes()
	if handle.Type() != fileIDKernfs || len(id) != binary.Size(uint64(0)) {
		return 0, fmt.Errorf("%q is not in a cgroup filesystem", path)
	}
	return binary.NativeEndian.Uint64(id), nil
}

// IDForPID returns the cgroup v2 id of a process, or 0 when it is in the root cgroup, as
// every process is on hosts with cgroup v1 only.
func IDForPID(pid app.PID) (uint64, error) {
	cgroupFile := "/proc/" + strconv.Itoa(int(pid)) + "/cgroup"
	content, err := os.ReadFile(cgroupFile)
	if err != nil {
		return 0, err
	}
	rel, err := v2Path(content)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", cgroupFile, err)
	}
	// without mounting a hierarchy on hosts that have none
	if rel == "/" {
		return 0, nil
	}
	r := cgroupV2Once()
	if r.err != nil {
		return 0, r.err
	}
	id, err := r.id(rel)
	if err != nil || id == rootCgroupID {
		return 0, err
	}
	return id, nil
}

// v2Path returns the cgroup v2 path of a /proc/<pid>/cgroup file, relative to the root of
// the reader's cgroup namespace.
func v2Path(content []byte) (string, error) {
	for line := range bytes.SplitSeq(content, []byte{'\n'}) {
		rel, ok := bytes.CutPrefix(line, []byte("0::"))
		if !ok {
			continue
		}
		// a process outside the reader's cgroup namespace has a path above its root
		if !bytes.HasPrefix(rel, []byte("/")) || bytes.Contains(rel, []byte("/..")) {
			return "", fmt.Errorf("cgroup %q is outside the cgroup namespace", rel)
		}
		return string(rel), nil
	}
	return "", errors.New("no cgroup v2 entry")
}

// warnIfNotHostRoot reports a hierarchy whose root is a cgroup namespace's, not the host's.
func warnIfNotHostRoot(r cgroupV2Result, prog *ebpf.Program) {
	log := slog.With("component", "ebpf.cgroupv2")
	id, err := r.id("")
	if err != nil {
		log.Debug("can't read the id of the cgroup v2 root", "error", err)
		return
	}
	if id != rootCgroupID {
		log.Warn("the cgroup v2 hierarchy is not the host's, so the program only sees the processes "+
			"of its cgroup namespace. Run OBI in the host cgroup namespace, or set "+
			"capture.engine.cgroup_filesystem.path to the host hierarchy", "program", prog, "cgroupID", id)
	}
}

// Attach attaches a program to the root of the cgroupv2 hierarchy, hiding the
// path-vs-fd distinction between tier 1/2 and tier 3. It uses the configured
// hierarchy, or auto-detects it when cgroupPath is empty.
func Attach(prog *ebpf.Program, attach ebpf.AttachType, cgroupPath string) (link.Link, error) {
	r := resolveCgroupV2(cgroupPath)
	if r.err != nil {
		return nil, r.err
	}
	warnIfNotHostRoot(r, prog)
	if r.path != "" {
		return link.AttachCgroup(link.CgroupOptions{
			Path:    r.path,
			Program: prog,
			Attach:  attach,
		})
	}
	return link.AttachRawLink(link.RawLinkOptions{
		Target:  r.mfd,
		Program: prog,
		Attach:  attach,
	})
}
