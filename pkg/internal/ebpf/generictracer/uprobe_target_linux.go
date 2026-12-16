// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package generictracer // import "go.opentelemetry.io/obi/pkg/internal/ebpf/generictracer"

import (
	"errors"

	"github.com/cilium/ebpf/link"

	"go.opentelemetry.io/obi/pkg/internal/ebpf/uprobe"
)

func (p *Tracer) ResolveUprobeTarget(
	executable *link.Executable,
	executablePath string,
	offset uint64,
) (uint64, uint64, error) {
	if p == nil {
		return 0, 0, errors.New("generic executable identity resolver is unavailable")
	}

	return uprobe.ResolveTargetIdentity(
		p.bpfObjects.GenericExecutableIdentityRequests,
		p.bpfObjects.ObiCaptureGenericExecutableIdentity,
		executable,
		executablePath,
		offset,
	)
}
