// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>
#include <bpfcore/bpf_tracing.h>

#include <common/preempt_guard.h>

// Go functions start by comparing the stack pointer to g.stackguard0. When the stack
// has to grow, or the goroutine has to yield, the branch that follows is taken and the
// function restarts from its first instruction. Entry probes sit on that branch, so
// they would run twice for one call. The flags in ctx tell if the branch is taken

#if defined(__TARGET_ARCH_x86)

enum {
    k_x86_flag_carry = 1 << 0,
    k_x86_flag_zero = 1 << 6,
    k_go_stack_compare_len = 3,
    // cmp 0x10(%r14), %rsp or %r12. Without the REX prefix: it can be the first byte of
    // the function, where another tracer's breakpoint replaces it
    k_go_stack_compare = 0x10663b,
};

// jbe
static __always_inline bool go_stack_check_branch_taken(const struct pt_regs *ctx) {
    return ctx->flags & (k_x86_flag_carry | k_x86_flag_zero);
}

static __always_inline bool is_go_stack_compare(const u32 instruction) {
    return instruction == k_go_stack_compare;
}

#elif defined(__TARGET_ARCH_arm64)

enum {
    k_arm64_flag_carry = 1 << 29,
    k_arm64_flag_zero = 1 << 30,
    k_go_stack_compare_len = 4,
};

enum : u32 {
    k_go_stack_compare_sp = 0xeb3063ff,  // cmp sp, x16
    k_go_stack_compare_x17 = 0xeb10023f, // cmp x17, x16
};

// b.ls
static __always_inline bool go_stack_check_branch_taken(const struct pt_regs *ctx) {
    const u64 pstate = ((PT_REGS_ARM64 *)ctx)->pstate;
    return !(pstate & k_arm64_flag_carry) || (pstate & k_arm64_flag_zero);
}

static __always_inline bool is_go_stack_compare(const u32 instruction) {
    return instruction == k_go_stack_compare_sp || instruction == k_go_stack_compare_x17;
}

#endif

// Probes of functions without a stack check sit on the first instruction, where the
// flags are left over from the caller, so the compare has to be there too
static __always_inline bool go_function_restarts(struct pt_regs *ctx) {
    if (!go_stack_check_branch_taken(ctx)) {
        return false;
    }

    u32 instruction = 0;
    const u64 compare = PT_REGS_IP(ctx) - k_go_stack_compare_len;
    if (bpf_probe_read_user(&instruction, k_go_stack_compare_len, (const void *)compare)) {
        return false;
    }

    return is_go_stack_compare(instruction);
}

// GUARDED_PROG for the entry probes of Go functions: the body runs once per call.
// nosplit functions have no stack check and never restart, so they don't need it
#define GO_ENTRY_GUARDED_PROG(name, ctx_arg)                                                       \
    name(struct pt_regs *ctx_arg);                                                                 \
    static __always_inline int ____entry_##name(struct pt_regs *ctx_arg);                          \
    int GUARDED_PROG(name, struct pt_regs *, ctx_arg) {                                            \
        return go_function_restarts(ctx_arg) ? 0 : ____entry_##name(ctx_arg);                      \
    }                                                                                              \
    static __always_inline int ____entry_##name(struct pt_regs *ctx_arg)
