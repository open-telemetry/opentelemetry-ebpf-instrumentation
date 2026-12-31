// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>
#include <bpfcore/bpf_tracing.h>

#include <common/preempt_guard.h>

#define OBI_KFUNC_GUARDED(name, section, reg_args, tracing_args, args...)                          \
    name(struct pt_regs *ctx);                                                                     \
    static __always_inline int ____##name(void *ctx, ##args);                                      \
    _Pragma("GCC diagnostic push") _Pragma("GCC diagnostic ignored \"-Wint-conversion\"") int      \
    name(struct pt_regs *ctx) {                                                                    \
        return PREEMPT_GUARDED(____##name(reg_args(args)));                                        \
    }                                                                                              \
    SEC(section) int name##_tracing(unsigned long long *ctx) {                                     \
        return PREEMPT_GUARDED(____##name(tracing_args(args)));                                    \
    }                                                                                              \
    _Pragma("GCC diagnostic pop") static __always_inline int ____##name(void *ctx, ##args)

#define BPF_KFUNC_GUARDED(name, args...)                                                           \
    OBI_KFUNC_GUARDED(name, "fentry", ___bpf_kprobe_args, ___bpf_ctx_cast, ##args)

static __always_inline u64 fexit_return_value(void *ctx) {
    __u64 value = 0;
    bpf_get_func_ret(ctx, &value);
    return value;
}

#define OBI_FEXIT_ARGS(ret) ctx, fexit_return_value(ctx)
#define BPF_KRETFUNC_GUARDED(name, ret)                                                            \
    OBI_KFUNC_GUARDED(name, "fexit", ___bpf_kretprobe_args, OBI_FEXIT_ARGS, ret)
