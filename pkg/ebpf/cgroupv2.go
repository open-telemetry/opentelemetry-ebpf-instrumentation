// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpf // import "go.opentelemetry.io/obi/pkg/ebpf"

import (
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"

	"go.opentelemetry.io/obi/pkg/internal/ebpf/cgroupv2"
)

// AttachCgroupSockOps attaches a sockops program to the cgroupv2 hierarchy,
// hiding the path-vs-fd distinction between tier 1/2 and tier 3.
func AttachCgroupSockOps(prog *ebpf.Program, attach ebpf.AttachType) (link.Link, error) {
	return AttachCgroupSockOpsAtPath(prog, attach, "")
}

// AttachCgroupSockOpsAtPath uses the configured hierarchy, or auto-detects it when empty.
func AttachCgroupSockOpsAtPath(prog *ebpf.Program, attach ebpf.AttachType, cgroupPath string) (link.Link, error) {
	return cgroupv2.Attach(prog, attach, cgroupPath)
}
