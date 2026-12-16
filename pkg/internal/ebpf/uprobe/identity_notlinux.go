// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package uprobe // import "go.opentelemetry.io/obi/pkg/internal/ebpf/uprobe"

import (
	"errors"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

func ResolveTargetIdentity(
	*ebpf.Map,
	*ebpf.Program,
	*link.Executable,
	string,
	uint64,
) (uint64, uint64, error) {
	return 0, 0, errors.New("executable identity resolver is unsupported on this platform")
}
