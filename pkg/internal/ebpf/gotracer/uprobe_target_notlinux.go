// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package gotracer // import "go.opentelemetry.io/obi/pkg/internal/ebpf/gotracer"

import (
	"errors"

	"github.com/cilium/ebpf/link"
)

func (p *Tracer) ResolveUprobeTarget(*link.Executable, string, uint64) (uint64, uint64, error) {
	return 0, 0, errors.New("go executable identity resolver is unsupported on this platform")
}
