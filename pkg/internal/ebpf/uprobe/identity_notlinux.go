// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package uprobe // import "go.opentelemetry.io/obi/pkg/internal/ebpf/uprobe"

import (
	"errors"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

func ResolveTargetIdentity[K, V any](
	*ebpf.Map,
	*ebpf.Program,
	*link.Executable,
	string,
	uint64,
	func(pidNsInum, tid uint32) K,
	*V,
) error {
	return errors.New("executable identity resolver is unsupported on this platform")
}
