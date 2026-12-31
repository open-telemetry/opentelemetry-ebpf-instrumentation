// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package goexec // import "go.opentelemetry.io/obi/pkg/internal/goexec"

import (
	"encoding/binary"

	"golang.org/x/arch/arm64/arm64asm"
)

const (
	armInstructionSize = 4
)

var (
	armConditionLO = arm64asm.Cond{Value: 0b0011}
	armConditionLS = arm64asm.Cond{Value: 0b1001}
)

func FindReturnOffsets(baseOffset uint64, data []byte) ([]uint64, error) {
	var returnOffsets []uint64
	index := 0
	for index < len(data) {
		instruction, err := arm64asm.Decode(data[index:])
		if err == nil && instruction.Op == arm64asm.RET {
			returnOffsets = append(returnOffsets, baseOffset+uint64(index))
		}

		// arm64 instructions are fixed 4 bytes; advance unconditionally even on
		// decode errors so that truncated or unrecognized words are skipped cleanly.
		index += armInstructionSize
	}

	return returnOffsets, nil
}

func FindCallTargets(baseOffset uint64, data []byte) ([]uint64, error) {
	var targets []uint64
	for index := 0; index < len(data); index += armInstructionSize {
		instruction, err := arm64asm.Decode(data[index:])
		if err != nil || instruction.Op != arm64asm.BL {
			continue
		}
		relative, ok := instruction.Args[0].(arm64asm.PCRel)
		if !ok {
			continue
		}
		target := int64(baseOffset) + int64(index) + int64(relative)
		if target >= 0 {
			targets = append(targets, uint64(target))
		}
	}
	return targets, nil
}

func FindPadStartOffset(baseOffset uint64, data []byte) (uint64, uint64, error) {
	const (
		// Fields in the LDRB (immediate) encoding used to recognize a byte load from SP.
		loadByteImmediateMask = 0xffc00000
		loadByteImmediate     = 0x39400000
		stackPointerRegister  = 31
	)
	for index := 0; index+3*armInstructionSize <= len(data); index += armInstructionSize {
		word := binary.LittleEndian.Uint32(data[index:])
		if word&loadByteImmediateMask != loadByteImmediate ||
			(word>>5)&0x1f != stackPointerRegister {
			continue
		}
		offset := uint64((word >> 10) & 0xfff)
		if offset == 0 || offset >= 512 {
			continue
		}
		loadRegister := word & 0x1f
		move, moveErr := arm64asm.Decode(data[index+armInstructionSize:])
		branch, branchErr := arm64asm.Decode(data[index+2*armInstructionSize:])
		if moveErr != nil || branchErr != nil || move.Op != arm64asm.MOV || branch.Op != arm64asm.CBZ {
			continue
		}
		moveDestination, dstOK := move.Args[0].(arm64asm.Reg)
		moveSource, srcOK := move.Args[1].(arm64asm.Reg)
		branchRegister, branchOK := branch.Args[0].(arm64asm.Reg)
		destinationNumber := arm64RegisterNumber(moveDestination)
		if dstOK && srcOK && branchOK && uint32(arm64RegisterNumber(moveSource)) == loadRegister &&
			destinationNumber != 0xff && destinationNumber == arm64RegisterNumber(branchRegister) {
			return baseOffset + uint64(index), offset, nil
		}
	}
	return 0, 0, nil
}

func findStackCheckBranch(baseOffset uint64, data []byte) uint64 {
	for index := 0; index < len(data); index += armInstructionSize {
		instruction, err := arm64asm.Decode(data[index:])
		if err != nil {
			return 0
		}
		if index > 0 && instruction.Op == arm64asm.B && instruction.Args[0] == armConditionLS {
			return baseOffset + uint64(index)
		}
		if !isStackCheckInstruction(instruction) {
			return 0
		}
	}

	return 0
}

// isStackCheckInstruction accepts what stacksplit in cmd/internal/obj/arm64
// emits before the branch. It only writes X16, X17 or X27, which hold no arguments.
// The compare has to be one that go_function_restarts in
// bpf/gotracer/go_entry_prog.h knows.
func isStackCheckInstruction(instruction arm64asm.Inst) bool {
	switch instruction.Op {
	case arm64asm.CMP:
		// the type of the second operand doesn't export its register
		left, right := instruction.Args[0], instruction.Args[1]
		return (left == arm64asm.RegSP(arm64asm.SP) || left == arm64asm.X17) &&
			right.String() == arm64asm.X16.String()
	case arm64asm.LDR:
		memory, ok := instruction.Args[1].(arm64asm.MemImmediate)
		return ok && memory.Mode == arm64asm.AddrOffset && memory.Base == arm64asm.RegSP(arm64asm.X28) &&
			isStackCheckScratch(instruction.Args[0])
	case arm64asm.MOV, arm64asm.MOVK, arm64asm.SUB, arm64asm.SUBS:
		return isStackCheckScratch(instruction.Args[0])
	case arm64asm.B:
		return instruction.Args[0] == armConditionLO
	default:
		return false
	}
}

func isStackCheckScratch(arg arm64asm.Arg) bool {
	switch register := arg.(type) {
	case arm64asm.Reg:
		return register == arm64asm.X16 || register == arm64asm.X17 || register == arm64asm.X27
	case arm64asm.RegSP:
		return isStackCheckScratch(arm64asm.Reg(register))
	default:
		return false
	}
}

func arm64RegisterNumber(register arm64asm.Reg) uint8 {
	if register >= arm64asm.W0 && register <= arm64asm.W30 {
		return uint8(register - arm64asm.W0)
	}
	if register >= arm64asm.X0 && register <= arm64asm.X30 {
		return uint8(register - arm64asm.X0)
	}
	return 0xff
}
