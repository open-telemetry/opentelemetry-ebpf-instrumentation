// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package gotracer // import "go.opentelemetry.io/obi/pkg/internal/ebpf/gotracer"

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"

	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
)

// readExecutableSuperblockDevice returns the device of the superblock that holds the
// executable of a process, in the kernel's internal dev_t encoding. This is the value BPF
// reads from mm->exe_file->f_inode->i_sb->s_dev.
//
// It is not always the st_dev that stat reports for the executable: filesystems such as
// overlayfs (when its layers are on different filesystems and xino is off) and btrfs
// (subvolumes) report a per-layer or per-subvolume device in stat instead.
func readExecutableSuperblockDevice(fileInfo *exec.FileInfo) (uint64, error) {
	exePath := fileInfo.ProExeLinkPath()
	if exePath == "" {
		return 0, errors.New("unknown executable path")
	}

	var stx unix.Statx_t
	if err := unix.Statx(unix.AT_FDCWD, exePath, 0, unix.STATX_MNT_ID, &stx); err != nil {
		return 0, fmt.Errorf("statx %s: %w", exePath, err)
	}
	// STATX_MNT_ID requires Linux 5.8
	if stx.Mask&unix.STATX_MNT_ID == 0 {
		return 0, errors.New("the kernel does not report mount IDs in statx")
	}

	// the mount of the executable belongs to the mount namespace of its process
	mountinfo, err := os.Open(fmt.Sprintf("/proc/%d/mountinfo", fileInfo.Pid()))
	if err != nil {
		return 0, err
	}
	defer mountinfo.Close()

	return mountSuperblockDevice(mountinfo, stx.Mnt_id)
}
