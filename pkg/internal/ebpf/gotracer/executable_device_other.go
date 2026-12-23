// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package gotracer // import "go.opentelemetry.io/obi/pkg/internal/ebpf/gotracer"

import (
	"errors"

	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
)

func readExecutableSuperblockDevice(*exec.FileInfo) (uint64, error) {
	return 0, errors.New("not supported")
}
