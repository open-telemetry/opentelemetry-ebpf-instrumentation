// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package gotracer

import (
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
)

// an overlayfs whose lower layer lives in another filesystem (mount 1977, device 0:524)
const testMountinfo = `22 28 0:21 / /sys rw,nosuid,nodev,noexec,relatime shared:7 - sysfs sysfs rw
28 1 252:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw,discard,errors=remount-ro
1977 2128 0:524 / /m rw,relatime - overlay overlay rw,lowerdir=/l,upperdir=/uw/u,workdir=/uw/w,xino=off
malformed line
`

func TestMountSuperblockDevice(t *testing.T) {
	dev, err := mountSuperblockDevice(strings.NewReader(testMountinfo), 1977)
	require.NoError(t, err)
	assert.Equal(t, uint64(524), dev)

	// the major number is shifted as in the kernel's dev_t, not as in the stat encoding
	dev, err = mountSuperblockDevice(strings.NewReader(testMountinfo), 28)
	require.NoError(t, err)
	assert.Equal(t, uint64(252<<linuxMinorDeviceBits|1), dev)

	_, err = mountSuperblockDevice(strings.NewReader(testMountinfo), 5)
	require.ErrorIs(t, err, errMountNotFound)

	_, err = mountSuperblockDevice(strings.NewReader("7 1 nodev / / rw - tmpfs tmpfs rw\n"), 7)
	require.Error(t, err)
}

func TestGoOffsetsKernelIdentityAlias(t *testing.T) {
	// stat reports the pseudo device of the overlayfs lower layer (0:622), while BPF reads the
	// device of the overlayfs superblock (0:524) from mm->exe_file.
	const statDev, kernelDev = uint64(622), uint64(524)

	fakeMap := &fakeGoOffsetsMap{maxEntries: 4}
	superblockDev := kernelDev
	var superblockErr error
	tracer := &Tracer{
		goOffsetsMap: fakeMap,
		executableSuperblockDevice: func(*exec.FileInfo) (uint64, error) {
			return superblockDev, superblockErr
		},
	}

	file := exec.New(exec.Init{Dev: statDev, Ino: 2})
	identity := goOffsetsMapKey(file)
	kernelIdentity := executableIdentity{Dev: kernelDev, Ino: 2}

	require.NoError(t, tracer.putGoOffsets(identity, BpfOffTableT{}))
	tracer.putGoOffsetsAlias(file, identity, BpfOffTableT{})
	assert.Contains(t, fakeMap.entries, identity)
	assert.Contains(t, fakeMap.entries, kernelIdentity)

	// a stale executable loses both entries
	tracer.UnregisterExecutable(file.Dev(), file.Ino())
	tracer.drainStaleGoOffsets()
	assert.NotContains(t, fakeMap.entries, identity)
	assert.NotContains(t, fakeMap.entries, kernelIdentity)
	assert.Empty(t, tracer.goOffsetsAliases)

	// so does a rolled back one
	require.NoError(t, tracer.putGoOffsets(identity, BpfOffTableT{}))
	tracer.putGoOffsetsAlias(file, identity, BpfOffTableT{})
	tracer.deleteGoOffsets(identity)
	assert.Empty(t, fakeMap.entries)
	assert.Empty(t, tracer.goOffsetsAliases)

	// no alias when stat already reports the superblock device, or when it can't be read
	superblockDev = identity.Dev
	require.NoError(t, tracer.putGoOffsets(identity, BpfOffTableT{}))
	tracer.putGoOffsetsAlias(file, identity, BpfOffTableT{})
	assert.Len(t, fakeMap.entries, 1)

	superblockDev, superblockErr = kernelDev, errors.New("no mountinfo")
	tracer.putGoOffsetsAlias(file, identity, BpfOffTableT{})
	assert.Len(t, fakeMap.entries, 1)
	assert.Empty(t, tracer.goOffsetsAliases)
}
