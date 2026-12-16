// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package procs // import "go.opentelemetry.io/obi/pkg/internal/procs"

import (
	"errors"
	"os"

	"go.opentelemetry.io/obi/pkg/appolly/app"
)

var errBackingFileUnsupported = errors.New("overlayfs backing file resolution is unsupported on this platform")

type FileIdentity struct {
	Dev uint64
	Ino uint64
}

func FileIdentityFromKernel(kernelDev, ino uint64) FileIdentity {
	return FileIdentity{Dev: kernelDev, Ino: ino}
}

func IsOverlayFile(*os.File) bool {
	return false
}

func OpenBackingFile(app.PID, *os.File, FileIdentity) (*os.File, error) {
	return nil, errBackingFileUnsupported
}

func ProvideBackingIdentity(app.PID, uint64, uint64, FileIdentity) func() {
	return func() {}
}

func LookupProvidedBackingIdentity(app.PID, uint64, uint64) (FileIdentity, bool) {
	return FileIdentity{}, false
}
