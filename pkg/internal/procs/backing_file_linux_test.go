// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package procs

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"go.opentelemetry.io/obi/pkg/appolly/app"
)

func TestFileIdentityFromKernelRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		name  string
		major uint32
		minor uint32
		ino   uint64
	}{
		{name: "nvme root", major: 259, minor: 3, ino: 47756447},
		{name: "high minor", major: 8, minor: 300, ino: 999999},
		{name: "anon bdev", major: 0, minor: 204, ino: 1318003},
	} {
		t.Run(tc.name, func(t *testing.T) {
			statDev := unix.Mkdev(tc.major, tc.minor)
			kernelDev := KernelDeviceNumber(statDev)
			got := FileIdentityFromKernel(kernelDev, tc.ino)
			require.Equal(t, FileIdentity{Dev: statDev, Ino: tc.ino}, got)
		})
	}
}

func TestParseOverlayMountInfoLine(t *testing.T) {
	t.Run("standard containerd overlay with optional fields", func(t *testing.T) {
		line := `2798 2668 0:204 / / rw,relatime shared:609 master:1 - overlay overlay rw,lowerdir=/var/lib/containerd/snapshots/79/fs,upperdir=/var/lib/containerd/snapshots/80/fs,workdir=/var/lib/containerd/snapshots/80/work`
		info, err := parseOverlayMountInfoLine(line)
		require.NoError(t, err)
		require.Equal(t, "/", info.mountRoot)
		require.Equal(t, "/", info.mountPoint)
		require.Contains(t, info.rawSuperOpts, "lowerdir=/var/lib/containerd/snapshots/79/fs")
	})

	t.Run("octal escaped mount point and mount root", func(t *testing.T) {
		line := `50 28 0:99 /sub\040dir /mnt/my\040app rw - overlay overlay rw,lowerdir=/base`
		info, err := parseOverlayMountInfoLine(line)
		require.NoError(t, err)
		require.Equal(t, "/sub dir", info.mountRoot)
		require.Equal(t, "/mnt/my app", info.mountPoint)
	})

	t.Run("non-overlay rejected", func(t *testing.T) {
		line := `27 1 259:3 / / rw,relatime - ext4 /dev/nvme0n1p3 rw`
		_, err := parseOverlayMountInfoLine(line)
		require.ErrorIs(t, err, errNotOverlayFile)
	})

	t.Run("malformed line rejected", func(t *testing.T) {
		_, err := parseOverlayMountInfoLine("27 1 0:99 / / rw")
		require.Error(t, err)
	})
}

func TestParseOverlaySuperOptions(t *testing.T) {
	t.Run("legacy lowerdir with data-only separator and escaped characters", func(t *testing.T) {
		raw := `rw,upperdir=/layers/up\040dir,workdir=/layers/work,lowerdir=/layers/l1\134:v1:/layers/l2\054comma::/layers/data1:/layers/data2`
		parsed := parseOverlaySuperOptions(raw)

		require.Equal(t, "/layers/up dir", parsed.upperDir)
		require.Equal(t, "/layers/work", parsed.workDir)
		require.Equal(t, []string{
			"/layers/l1:v1",
			"/layers/l2,comma",
			"/layers/data1",
			"/layers/data2",
		}, parsed.lowerDirs)
		require.Equal(t, []string{
			"/layers/up dir",
			"/layers/l1:v1",
			"/layers/l2,comma",
			"/layers/data1",
			"/layers/data2",
		}, parsed.candidateLayers())
	})

	t.Run("octal-escaped colon in lowerdir does not split layer path", func(t *testing.T) {
		raw := `rw,lowerdir=/layers/a\072tag:/layers/b::/layers/data\0721:/layers/data2`
		parsed := parseOverlaySuperOptions(raw)
		require.Equal(t, []string{
			"/layers/a:tag",
			"/layers/b",
			"/layers/data:1",
			"/layers/data2",
		}, parsed.lowerDirs)
	})

	t.Run("escaped backslashes in lowerdir preserve delimiters and literal octal text", func(t *testing.T) {
		raw := `rw,lowerdir=/layers/a\134\134:/layers/b\134\134072c:/layers/d\134\134\134:e:/layers/f`
		parsed := parseOverlaySuperOptions(raw)
		require.Equal(t, []string{
			`/layers/a\`,
			`/layers/b\072c`,
			`/layers/d\:e`,
			`/layers/f`,
		}, parsed.lowerDirs)
	})

	t.Run("does not double-unescape literal backslash before octal digits", func(t *testing.T) {
		raw := `rw,lowerdir+=/layers/a\134040b`
		parsed := parseOverlaySuperOptions(raw)
		require.Equal(t, []string{`/layers/a\040b`}, parsed.lowerPlus)
	})

	t.Run("linux 6.8 additive lowerdir+ and datadir+ preserve order and literal colons", func(t *testing.T) {
		raw := `rw,upperdir=/u,lowerdir+=/l1:tag,lowerdir+=/l2:v2,datadir+=/d1:blob,datadir+=/d2`
		parsed := parseOverlaySuperOptions(raw)

		require.Equal(t, "/u", parsed.upperDir)
		require.Equal(t, []string{"/l1:tag", "/l2:v2"}, parsed.lowerPlus)
		require.Equal(t, []string{"/d1:blob", "/d2"}, parsed.dataPlus)
		require.Equal(t, []string{"/u", "/l1:tag", "/l2:v2", "/d1:blob", "/d2"}, parsed.candidateLayers())
	})

	t.Run("containerd relative lowerdir anchored to absolute upperdir", func(t *testing.T) {
		raw := `rw,lowerdir=1266/fs:1265/fs,upperdir=/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/1267/fs,workdir=/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/1267/work`
		parsed := parseOverlaySuperOptions(raw)
		candidates := parsed.candidateLayers()

		require.Contains(t, candidates, "/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/1267/fs")
		require.Contains(t, candidates, "/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/1266/fs")
		require.Contains(t, candidates, "/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/1265/fs")
	})

	t.Run("read-only relative lowerdir without anchor fails closed", func(t *testing.T) {
		raw := `ro,lowerdir=1266/fs:1265/fs`
		parsed := parseOverlaySuperOptions(raw)
		require.Empty(t, parsed.candidateLayers())
	})

	t.Run("layer count is bounded", func(t *testing.T) {
		var b strings.Builder
		b.WriteString("ro,lowerdir=")
		for i := range maxOverlayLayers + 50 {
			if i > 0 {
				b.WriteByte(':')
			}
			b.WriteString("/layer/")
			b.WriteString(strings.Repeat("a", 2))
			b.WriteByte(byte('0' + (i % 10)))
			b.WriteByte(byte('a' + (i / 10 % 26)))
			b.WriteByte(byte('A' + (i / 260 % 26)))
		}
		parsed := parseOverlaySuperOptions(b.String())
		require.Len(t, parsed.lowerDirs, maxOverlayLayers)
		require.LessOrEqual(t, len(parsed.candidateLayers()), maxCandidateAttempts)
	})
}

func TestOverlayRelativePath(t *testing.T) {
	tests := []struct {
		name       string
		fdPath     string
		mountRoot  string
		mountPoint string
		want       string
		ok         bool
	}{
		{
			name:       "root mount",
			fdPath:     "/usr/lib/libssl.so.3",
			mountRoot:  "/",
			mountPoint: "/",
			want:       "usr/lib/libssl.so.3",
			ok:         true,
		},
		{
			name:       "submount exact component boundary",
			fdPath:     "/mnt/ovl/bin/app",
			mountRoot:  "/",
			mountPoint: "/mnt/ovl",
			want:       "bin/app",
			ok:         true,
		},
		{
			name:       "submount rejects sibling prefix collision",
			fdPath:     "/mnt/ovl2/bin/app",
			mountRoot:  "/",
			mountPoint: "/mnt/ovl",
			ok:         false,
		},
		{
			name:       "subdir bind mount uses mountRoot",
			fdPath:     "/target/bin/app",
			mountRoot:  "/sub",
			mountPoint: "/target",
			want:       "sub/bin/app",
			ok:         true,
		},
		{
			name:       "deleted suffix rejected",
			fdPath:     "/usr/bin/app (deleted)",
			mountRoot:  "/",
			mountPoint: "/",
			ok:         false,
		},
		{
			name:       "dotdot traversal rejected",
			fdPath:     "/usr/../etc/passwd",
			mountRoot:  "/",
			mountPoint: "/",
			ok:         false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := overlayRelativePath(tc.fdPath, tc.mountRoot, tc.mountPoint)
			require.Equal(t, tc.ok, ok)
			require.Equal(t, tc.want, got)
		})
	}
}

func mustStatFile(t *testing.T, f *os.File) *syscall.Stat_t {
	t.Helper()
	info, err := f.Stat()
	require.NoError(t, err)
	stat, ok := info.Sys().(*syscall.Stat_t)
	require.True(t, ok)
	return stat
}

func openat2Supported(t *testing.T, dir string) bool {
	t.Helper()
	fd, err := unix.Openat2(unix.AT_FDCWD, dir, &unix.OpenHow{
		Flags: unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC,
	})
	if err != nil {
		if errors.Is(err, unix.ENOSYS) {
			return false
		}
		require.NoError(t, err)
	}
	_ = unix.Close(fd)
	return true
}

func TestOpenVerifiedBackingFileOpenat2UnsupportedFallsBack(t *testing.T) {
	tmpRoot := t.TempDir()
	origOpenat2 := openat2
	openat2 = func(int, string, *unix.OpenHow) (int, error) {
		return -1, unix.ENOSYS
	}
	t.Cleanup(func() { openat2 = origOpenat2 })

	got, err := openVerifiedBackingFile(tmpRoot, []string{"/lower"}, "bin/app", FileIdentity{Dev: 1, Ino: 2})
	require.ErrorIs(t, err, unix.ENOSYS)
	require.Nil(t, got)
}

func TestOpenVerifiedBackingFileSafetyAndCopyUp(t *testing.T) {
	tmpRoot := t.TempDir()
	if !openat2Supported(t, tmpRoot) {
		t.Skip("openat2 syscall not supported on this kernel")
	}
	var rootFS unix.Statfs_t
	require.NoError(t, unix.Statfs(tmpRoot, &rootFS))
	if rootFS.Type == unix.OVERLAYFS_SUPER_MAGIC {
		t.Skip("temp directory resides on overlayfs; run on a non-overlay filesystem")
	}

	upperDir := filepath.Join(tmpRoot, "upper")
	lowerDir := filepath.Join(tmpRoot, "lower")
	symlinkLayer := filepath.Join(tmpRoot, "l", "SHORTID")
	require.NoError(t, os.MkdirAll(filepath.Join(upperDir, "bin"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(lowerDir, "bin"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Dir(symlinkLayer), 0o755))
	require.NoError(t, os.Symlink("../lower", symlinkLayer))

	lowerFile := filepath.Join(lowerDir, "bin", "app")
	require.NoError(t, os.WriteFile(lowerFile, []byte("lower-binary"), 0o755))
	lowerInfo, err := os.Stat(lowerFile)
	require.NoError(t, err)
	lowerStat := lowerInfo.Sys().(*syscall.Stat_t)
	expected := FileIdentity{Dev: lowerStat.Dev, Ino: lowerStat.Ino}

	t.Run("skips copy-up upper file with different inode and resolves lower", func(t *testing.T) {
		upperFile := filepath.Join(upperDir, "bin", "app")
		require.NoError(t, os.WriteFile(upperFile, []byte("copied-up-binary"), 0o755))
		t.Cleanup(func() { _ = os.Remove(upperFile) })

		got, err := openVerifiedBackingFile(tmpRoot, []string{"/upper", "/lower"}, "bin/app", expected)
		require.NoError(t, err)
		defer got.Close()

		gotStat := mustStatFile(t, got)
		require.Equal(t, expected, FileIdentity{Dev: gotStat.Dev, Ino: gotStat.Ino})
	})

	t.Run("allows docker-style symlinked layer directory inside host root", func(t *testing.T) {
		got, err := openVerifiedBackingFile(tmpRoot, []string{"/l/SHORTID"}, "bin/app", expected)
		require.NoError(t, err)
		defer got.Close()

		gotStat := mustStatFile(t, got)
		require.Equal(t, expected, FileIdentity{Dev: gotStat.Dev, Ino: gotStat.Ino})
	})

	t.Run("rejects symlink inside layer relPath without escaping", func(t *testing.T) {
		symDir := filepath.Join(tmpRoot, "sym_layer", "bin")
		require.NoError(t, os.MkdirAll(symDir, 0o755))
		require.NoError(t, os.Symlink(lowerFile, filepath.Join(symDir, "app")))

		got, err := openVerifiedBackingFile(tmpRoot, []string{"/sym_layer"}, "bin/app", expected)
		require.Error(t, err)
		require.Nil(t, got)
	})

	t.Run("skips FIFO in upper layer without blocking", func(t *testing.T) {
		fifoPath := filepath.Join(upperDir, "bin", "app")
		require.NoError(t, unix.Mkfifo(fifoPath, 0o600))
		t.Cleanup(func() { _ = os.Remove(fifoPath) })

		got, err := openVerifiedBackingFile(tmpRoot, []string{"/upper", "/lower"}, "bin/app", expected)
		require.NoError(t, err)
		defer got.Close()

		gotStat := mustStatFile(t, got)
		require.Equal(t, expected, FileIdentity{Dev: gotStat.Dev, Ino: gotStat.Ino})
	})
}

func TestProvideBackingIdentityLifecycleAndConflictProtection(t *testing.T) {
	const (
		pid = app.PID(4242)
		dev = uint64(10)
		ino = uint64(20)
	)
	idA := FileIdentity{Dev: unix.Mkdev(259, 3), Ino: 9001}
	idB := FileIdentity{Dev: unix.Mkdev(259, 3), Ino: 9002}

	t.Run("matching concurrent entries stay visible until all release", func(t *testing.T) {
		release1 := ProvideBackingIdentity(pid, dev, ino, idA)
		release2 := ProvideBackingIdentity(pid, dev, ino, idA)

		got, ok := LookupProvidedBackingIdentity(pid, dev, ino)
		require.True(t, ok)
		require.Equal(t, idA, got)

		release1()
		release1() // idempotent
		got, ok = LookupProvidedBackingIdentity(pid, dev, ino)
		require.True(t, ok)
		require.Equal(t, idA, got)

		release2()
		_, ok = LookupProvidedBackingIdentity(pid, dev, ino)
		require.False(t, ok)
	})

	t.Run("conflicting overlapping entries decline lookup and preserve owner on release", func(t *testing.T) {
		releaseA := ProvideBackingIdentity(pid, dev, ino, idA)
		releaseB := ProvideBackingIdentity(pid, dev, ino, idB)

		_, ok := LookupProvidedBackingIdentity(pid, dev, ino)
		require.False(t, ok, "conflicting identities must not silently overwrite each other")

		// Releasing B removes only B's token, restoring A's ownership.
		releaseB()
		got, ok := LookupProvidedBackingIdentity(pid, dev, ino)
		require.True(t, ok)
		require.Equal(t, idA, got)

		releaseA()
		_, ok = LookupProvidedBackingIdentity(pid, dev, ino)
		require.False(t, ok)
	})
}
