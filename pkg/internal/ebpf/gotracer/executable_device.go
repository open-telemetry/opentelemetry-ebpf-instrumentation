// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package gotracer // import "go.opentelemetry.io/obi/pkg/internal/ebpf/gotracer"

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

var errMountNotFound = errors.New("mount ID not found in mountinfo")

// mountSuperblockDevice returns the device of the superblock mounted with the given mount ID,
// in the kernel's internal dev_t encoding, from the contents of a /proc/<pid>/mountinfo file.
//
// Each mountinfo line starts with "<mount ID> <parent ID> <major>:<minor> ...", where
// major:minor is the device of the mounted superblock (see proc_pid_mountinfo(5)).
func mountSuperblockDevice(mountinfo io.Reader, mountID uint64) (uint64, error) {
	scanner := bufio.NewScanner(mountinfo)
	// mountinfo lines can carry long option strings (e.g. overlayfs lowerdir lists)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 3 {
			continue
		}
		id, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil || id != mountID {
			continue
		}
		majorStr, minorStr, ok := strings.Cut(fields[2], ":")
		if !ok {
			return 0, fmt.Errorf("malformed device %q for mount ID %d", fields[2], mountID)
		}
		major, err := strconv.ParseUint(majorStr, 10, 32)
		if err != nil {
			return 0, fmt.Errorf("malformed major device number for mount ID %d: %w", mountID, err)
		}
		minor, err := strconv.ParseUint(minorStr, 10, 32)
		if err != nil {
			return 0, fmt.Errorf("malformed minor device number for mount ID %d: %w", mountID, err)
		}
		// Linux's internal dev_t keeps the minor number in the low 20 bits (MINORBITS).
		const kernelMinorDeviceBits = 20
		return major<<kernelMinorDeviceBits | minor, nil
	}
	if err := scanner.Err(); err != nil {
		return 0, err
	}
	return 0, errMountNotFound
}
