// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpf

import (
	"testing"
	"unsafe"

	"github.com/stretchr/testify/assert"
)

// The hand-written mirrors are decoded with unsafe casts, so a size check alone would miss two
// swapped fields; compare them with the structs bpf2go generates from the C code.
func TestTCPIoAccumMatchesTheKernelLayout(t *testing.T) {
	var mirror TCPIoAccum
	var generated StatsTcpIoAccumT

	assert.Equal(t, unsafe.Sizeof(generated), unsafe.Sizeof(mirror))
	assert.Equal(t, unsafe.Offsetof(generated.TransmitBytes), unsafe.Offsetof(mirror.TransmitBytes))
	assert.Equal(t, unsafe.Offsetof(generated.ReceiveBytes), unsafe.Offsetof(mirror.ReceiveBytes))
	assert.Equal(t, unsafe.Offsetof(generated.StartNs), unsafe.Offsetof(mirror.StartNs))
	assert.Equal(t, unsafe.Offsetof(generated.CgroupId), unsafe.Offsetof(mirror.CgroupID))
	assert.Equal(t, unsafe.Offsetof(generated.Conn), unsafe.Offsetof(mirror.Conn))
	assert.Equal(t, unsafe.Offsetof(generated.Pid), unsafe.Offsetof(mirror.PID))
	assert.Equal(t, unsafe.Offsetof(generated.Role), unsafe.Offsetof(mirror.Role))
}

func TestStatsTCPIoMatchesTheKernelLayout(t *testing.T) {
	var mirror StatsTCPIo
	var generated StatsTcpIoT

	assert.Equal(t, unsafe.Sizeof(generated), unsafe.Sizeof(mirror))
	assert.Equal(t, unsafe.Offsetof(generated.Direction), unsafe.Offsetof(mirror.Direction))
	assert.Equal(t, unsafe.Offsetof(generated.Role), unsafe.Offsetof(mirror.Role))
	assert.Equal(t, unsafe.Offsetof(generated.SockPtr), unsafe.Offsetof(mirror.SockPtr))
	assert.Equal(t, unsafe.Offsetof(generated.StartNs), unsafe.Offsetof(mirror.StartNs))
	assert.Equal(t, unsafe.Offsetof(generated.Bytes), unsafe.Offsetof(mirror.Bytes))
	assert.Equal(t, unsafe.Offsetof(generated.CgroupId), unsafe.Offsetof(mirror.CgroupID))
	assert.Equal(t, unsafe.Offsetof(generated.Conn), unsafe.Offsetof(mirror.Conn))
	assert.Equal(t, unsafe.Offsetof(generated.Pid), unsafe.Offsetof(mirror.PID))
}

func TestStatsTCPRetransmitMatchesTheKernelLayout(t *testing.T) {
	var mirror StatsTCPRetransmit
	var generated StatsTcpRetransmitT

	assert.Equal(t, unsafe.Sizeof(generated), unsafe.Sizeof(mirror))
	assert.Equal(t, unsafe.Offsetof(generated.Role), unsafe.Offsetof(mirror.Role))
	assert.Equal(t, unsafe.Offsetof(generated.Conn), unsafe.Offsetof(mirror.Conn))
}

func TestStatsTCPResetMatchesTheKernelLayout(t *testing.T) {
	var mirror StatsTCPReset
	var generated StatsTcpResetT

	assert.Equal(t, unsafe.Sizeof(generated), unsafe.Sizeof(mirror))
	assert.Equal(t, unsafe.Offsetof(generated.Direction), unsafe.Offsetof(mirror.Direction))
	assert.Equal(t, unsafe.Offsetof(generated.Cause), unsafe.Offsetof(mirror.Cause))
	assert.Equal(t, unsafe.Offsetof(generated.Role), unsafe.Offsetof(mirror.Role))
	assert.Equal(t, unsafe.Offsetof(generated.Conn), unsafe.Offsetof(mirror.Conn))
}
