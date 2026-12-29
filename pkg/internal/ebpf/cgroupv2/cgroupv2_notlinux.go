// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package cgroupv2 // import "go.opentelemetry.io/obi/pkg/internal/ebpf/cgroupv2"

import (
	"errors"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"

	"go.opentelemetry.io/obi/pkg/appolly/app"
)

var errNotSupported = errors.New("cgroupv2 not supported on this platform")

func Attach(_ *ebpf.Program, _ ebpf.AttachType, _ string) (link.Link, error) {
	return nil, errNotSupported
}

func IDForPID(_ app.PID) (uint64, error) {
	return 0, errNotSupported
}
