// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package tpinjector // import "go.opentelemetry.io/obi/pkg/internal/ebpf/tpinjector"

import (
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
)

const (
	sockDirKeySize   = 8 // u64 socket cookie
	sockDirValueSize = 4 // u32 socket descriptor

	// offsetof(struct bpf_iter__tcp, sk_common)
	iterTCPSkCommonOffset = 8

	// the kernel's wording, the same in 5.15 and 7.4
	sockmapUpdateRejection = "cannot update sockmap in this context"
)

// KernelAllowsTCPIterEnrollment is false from Linux 7.4 (18f6c47d1097, or a backport), where only iter/sockmap can update a sockhash
var KernelAllowsTCPIterEnrollment = sync.OnceValue(func() bool {
	err := loadTCPIterEnrollmentProbe()

	// any other failure is not about the update, so loading the real programs has to report it
	if !isSockmapUpdateRejection(err) {
		return true
	}

	slog.With("component", "tpinjector").Info("TCP socket iterators are not loaded: "+
		"the kernel does not let iter/tcp programs update a sockhash", "error", err)
	return false
})

func isSockmapUpdateRejection(err error) bool {
	rejected, ok := errors.AsType[*ebpf.VerifierError](err)
	return ok && slices.ContainsFunc(rejected.Log, func(line string) bool {
		return strings.Contains(line, sockmapUpdateRejection)
	})
}

func loadTCPIterEnrollmentProbe() error {
	sockHash, err := ebpf.NewMap(&ebpf.MapSpec{
		Name:       "obi_iter_probe",
		Type:       ebpf.SockHash,
		KeySize:    sockDirKeySize,
		ValueSize:  sockDirValueSize,
		MaxEntries: 1,
	})
	if err != nil {
		return err
	}
	defer sockHash.Close()

	probe, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Name:       "obi_iter_probe",
		Type:       ebpf.Tracing,
		AttachType: ebpf.AttachTraceIter,
		AttachTo:   "tcp",
		Instructions: asm.Instructions{
			asm.LoadMem(asm.R3, asm.R1, iterTCPSkCommonOffset, asm.DWord),
			asm.JEq.Imm(asm.R3, 0, "exit"),
			asm.StoreImm(asm.RFP, -sockDirKeySize, 0, asm.DWord),
			asm.Mov.Reg(asm.R2, asm.RFP),
			asm.Add.Imm(asm.R2, -sockDirKeySize),
			asm.LoadMapPtr(asm.R1, sockHash.FD()),
			asm.Mov.Imm(asm.R4, int32(ebpf.UpdateNoExist)),
			asm.FnMapUpdateElem.Call(),
			asm.Mov.Imm(asm.R0, 0).WithSymbol("exit"),
			asm.Return(),
		},
		License: "Dual MIT/GPL",
	})
	if err != nil {
		return err
	}

	return probe.Close()
}
