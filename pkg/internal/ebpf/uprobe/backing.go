// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package uprobe // import "go.opentelemetry.io/obi/pkg/internal/ebpf/uprobe"

import (
	"errors"
	"log/slog"
	"os"
	"strconv"

	"github.com/cilium/ebpf/link"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/internal/procs"
)

// TargetResolver captures the kernel's underlying (s_dev, i_ino) for a uprobe target.
type TargetResolver interface {
	ResolveUprobeTarget(*link.Executable, string, uint64) (uint64, uint64, error)
}

// OpenExecutableFile opens a link.Executable pinned to file's descriptor path.
func OpenExecutableFile(file *os.File) (*link.Executable, string, error) {
	if file == nil {
		return nil, "", errors.New("executable file is nil")
	}

	path := "/proc/self/fd/" + strconv.Itoa(int(file.Fd()))
	exe, err := link.OpenExecutable(path)
	if err != nil {
		return nil, "", err
	}

	return exe, path, nil
}

// BackingTargetInput provides context for resolving an OverlayFS attachment
// target to its verified host backing file.
type BackingTargetInput struct {
	PID           app.PID
	Original      *os.File
	OriginalExe   *link.Executable
	OriginalPath  string
	Resolver      TargetResolver
	ProbeOffset   uint64
	HasOffset     bool
	KnownIdentity procs.FileIdentity
}

// ResolveBackingFile returns a newly owned host backing file and its verified
// backing FileIdentity when Original resides on OverlayFS and the kernel's
// underlying target inode can be verified. Returns (nil, zero) when Original is
// not on OverlayFS or identity cannot be verified, and (nil, identity) when
// identity was verified but opening the backing file fell back; the caller
// always retains ownership of Original.
func ResolveBackingFile(in BackingTargetInput, log *slog.Logger) (*os.File, procs.FileIdentity) {
	if in.Original == nil || !procs.IsOverlayFile(in.Original) {
		return nil, procs.FileIdentity{}
	}
	if log == nil {
		log = slog.Default()
	}

	identity, ok := resolveBackingIdentity(in, log)
	if !ok {
		log.Debug("overlayfs backing identity unavailable, using original target fd", "pid", in.PID)
		return nil, procs.FileIdentity{}
	}

	backing, err := procs.OpenBackingFile(in.PID, in.Original, identity)
	if err != nil {
		log.Debug("overlayfs backing file resolution fell back to original fd", "pid", in.PID, "error", err)
		return nil, identity
	}

	return backing, identity
}

func resolveBackingIdentity(in BackingTargetInput, log *slog.Logger) (procs.FileIdentity, bool) {
	if in.KnownIdentity.Ino != 0 {
		return in.KnownIdentity, true
	}

	if in.Resolver == nil || !in.HasOffset {
		return procs.FileIdentity{}, false
	}

	origPath := in.OriginalPath
	if origPath == "" {
		origPath = "/proc/self/fd/" + strconv.Itoa(int(in.Original.Fd()))
	}
	origExe := in.OriginalExe
	if origExe == nil {
		var err error
		origExe, err = link.OpenExecutable(origPath)
		if err != nil {
			log.Debug("opening original executable for identity lookup failed",
				"pid", in.PID, "error", err)
			return procs.FileIdentity{}, false
		}
	}

	dev, ino, err := in.Resolver.ResolveUprobeTarget(origExe, origPath, in.ProbeOffset)
	if err != nil || ino == 0 {
		log.Debug("kernel uprobe target identity lookup failed", "pid", in.PID, "error", err)
		return procs.FileIdentity{}, false
	}

	return procs.FileIdentityFromKernel(dev, ino), true
}
