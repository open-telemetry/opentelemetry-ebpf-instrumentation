// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package cgroupv2

import (
	"testing"

	"github.com/cilium/ebpf"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"go.opentelemetry.io/obi/pkg/internal/helpers/container"
)

func TestResolveCgroupV2RejectsNonCgroup2Path(t *testing.T) {
	r := resolveCgroupV2(t.TempDir())

	require.Error(t, r.err)
	require.Empty(t, r.path)
}

func TestResolveCgroupV2UsesConfiguredMount(t *testing.T) {
	const hostRoot = container.CgroupRoot
	if !container.IsCgroup2Mount(hostRoot) {
		t.Skipf("%s is not a cgroupv2 mount", hostRoot)
	}

	r := resolveCgroupV2(hostRoot)

	require.NoError(t, r.err)
	require.Equal(t, hostRoot, r.path)
}

func TestAttachUsesAutomaticHierarchy(t *testing.T) {
	previous := cgroupV2Once
	cgroupV2Once = func() cgroupV2Result { return cgroupV2Result{err: errNoCgroupV2} }
	t.Cleanup(func() { cgroupV2Once = previous })

	attached, err := Attach(nil, ebpf.AttachCGroupSockOps, "")
	require.ErrorIs(t, err, errNoCgroupV2)
	require.Nil(t, attached)
}

func TestV2Path(t *testing.T) {
	tests := []struct {
		name    string
		content string
		path    string
	}{
		{name: "cgroup v2", content: "0::/kubepods/pod1/cri-containerd-1.scope\n", path: "/kubepods/pod1/cri-containerd-1.scope"},
		{name: "hybrid", content: "12:cpu,cpuacct:/docker/1\n0::/system.slice/docker-1.scope\n", path: "/system.slice/docker-1.scope"},
		{name: "namespace root", content: "0::/\n", path: "/"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path, err := v2Path([]byte(tt.content))
			require.NoError(t, err)
			assert.Equal(t, tt.path, path)
		})
	}
}

func TestV2PathRejects(t *testing.T) {
	for name, content := range map[string]string{
		"cgroup v1 only":                "12:cpu,cpuacct:/docker/1\n",
		"outside the cgroup namespace":  "0::/../../kubepods/pod1\n",
		"relative to an unknown parent": "0::kubepods\n",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := v2Path([]byte(content))
			require.Error(t, err)
		})
	}
}

func TestCgroupIDIsTheInodeNumber(t *testing.T) {
	const hostRoot = container.CgroupRoot
	if !container.IsCgroup2Mount(hostRoot) {
		t.Skipf("%s is not a cgroupv2 mount", hostRoot)
	}

	var stat unix.Stat_t
	require.NoError(t, unix.Stat(hostRoot, &stat))

	id, err := cgroupID(unix.AT_FDCWD, hostRoot)
	require.NoError(t, err)
	assert.Equal(t, stat.Ino, id)
}

func TestCgroupIDRejectsOtherFilesystems(t *testing.T) {
	_, err := cgroupID(unix.AT_FDCWD, t.TempDir())
	require.Error(t, err)
}
