// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && privileged_tests

package tracefs

import (
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/features"
	"github.com/cilium/ebpf/rlimit"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestAttachWithLinkRejectsUprobeMultiPrograms(t *testing.T) {
	require.NoError(t, rlimit.RemoveMemlock())
	if err := features.HaveBPFLinkUprobeMulti(); err != nil {
		t.Skip("kernel does not support uprobe_multi links:", err)
	}

	for _, tc := range []struct {
		name       string
		attachType ebpf.AttachType
		wantErr    error
	}{
		{name: "perf event", attachType: ebpf.AttachNone},
		{name: "uprobe_multi", attachType: ebpf.AttachTraceUprobeMulti, wantErr: unix.EINVAL},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
				Type:         ebpf.Kprobe,
				AttachType:   tc.attachType,
				Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()},
				License:      "GPL",
			})
			require.NoError(t, err)
			defer prog.Close()

			closer, err := Attach(prog, Options{Type: Uprobe, Targets: []string{"/proc/self/exe:0x1000"}, AttachMode: AttachModeLink})
			require.ErrorIs(t, err, tc.wantErr)
			if err == nil {
				require.NoError(t, closer.Close())
			}
		})
	}
}
