// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && privileged_tests

package uprobe

import (
	"io"
	"reflect"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/features"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"github.com/prometheus/procfs"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

//go:noinline
func probedFunction() {}

func TestProgramsReadTheCookieOfTheirAttachment(t *testing.T) {
	require.NoError(t, rlimit.RemoveMemlock())
	if !KernelSupportsCookies() {
		t.Skip("kernel does not support attachment cookies")
	}
	exe, err := link.OpenExecutable("/proc/self/exe")
	require.NoError(t, err)

	for _, backend := range []struct {
		name       string
		attachType ebpf.AttachType
		attach     func(*ebpf.Program, Options) (io.Closer, error)
	}{
		{
			name:       "uprobe_multi",
			attachType: ebpf.AttachTraceUprobeMulti,
			attach:     func(p *ebpf.Program, o Options) (io.Closer, error) { return attachMulti(exe, p, o) },
		},
		{
			name:   "perf event",
			attach: func(p *ebpf.Program, o Options) (io.Closer, error) { return attachPerfEvents(exe, p, o) },
		},
		{
			name:   "tracefs",
			attach: func(p *ebpf.Program, o Options) (io.Closer, error) { return attachTraceFS("/proc/self/exe", p, o) },
		},
	} {
		t.Run(backend.name, func(t *testing.T) {
			if backend.attachType == ebpf.AttachTraceUprobeMulti && features.HaveBPFLinkUprobeMulti() != nil {
				t.Skip("kernel does not support uprobe_multi links")
			}
			for _, cookie := range []uint64{0xffff000012345678, 0} {
				assert.Equal(t, cookie, readCookie(t, backend.attachType, func(p *ebpf.Program) (io.Closer, error) {
					return backend.attach(p, Options{Addresses: []uint64{probedFunctionOffset(t)}, Cookie: cookie})
				}))
			}
		})
	}
}

func readCookie(t *testing.T, attachType ebpf.AttachType, attach func(*ebpf.Program) (io.Closer, error)) uint64 {
	t.Helper()
	const notRun = 1
	cookies, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Array, KeySize: 4, ValueSize: 8, MaxEntries: 1})
	require.NoError(t, err)
	defer cookies.Close()
	require.NoError(t, cookies.Put(uint32(0), uint64(notRun)))

	program, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Type:       ebpf.Kprobe,
		AttachType: attachType,
		License:    "GPL",
		Instructions: asm.Instructions{
			asm.FnGetAttachCookie.Call(),
			asm.StoreMem(asm.RFP, -8, asm.R0, asm.DWord),
			asm.StoreImm(asm.RFP, -12, 0, asm.Word),
			asm.LoadMapPtr(asm.R1, cookies.FD()),
			asm.Mov.Reg(asm.R2, asm.RFP),
			asm.Add.Imm(asm.R2, -12),
			asm.Mov.Reg(asm.R3, asm.RFP),
			asm.Add.Imm(asm.R3, -8),
			asm.Mov.Imm(asm.R4, 0),
			asm.FnMapUpdateElem.Call(),
			asm.Mov.Imm(asm.R0, 0),
			asm.Return(),
		},
	})
	require.NoError(t, err)
	defer program.Close()

	closer, err := attach(program)
	require.NoError(t, err)
	probedFunction()
	require.NoError(t, closer.Close())

	var cookie uint64
	require.NoError(t, cookies.Lookup(uint32(0), &cookie))
	require.NotEqual(t, uint64(notRun), cookie, "the program did not run")
	return cookie
}

// go test strips the symbol table, so the offset comes from the mapped address
func probedFunctionOffset(t *testing.T) uint64 {
	t.Helper()
	address := reflect.ValueOf(probedFunction).Pointer()
	self, err := procfs.Self()
	require.NoError(t, err)
	maps, err := self.ProcMaps()
	require.NoError(t, err)
	for _, m := range maps {
		if address >= m.StartAddr && address < m.EndAddr {
			return uint64(address-m.StartAddr) + uint64(m.Offset)
		}
	}
	require.Fail(t, "mapping not found")
	return 0
}
