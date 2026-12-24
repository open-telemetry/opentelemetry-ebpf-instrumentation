// Copyright The OpenTelemetry Authors
// Copyright Authors of Tetragon
// SPDX-License-Identifier: BSD-2-Clause

// Simplified definitions of the eBPF macros that Coccinelle can't parse, see
// check.sh. They only need to keep the code parsable. Based on
// contrib/coccinelle/macros.h from cilium/tetragon#6007 (commit 35fa01d3).

#define SEC(name) YACFE_ATTRIBUTE
#define __always_inline inline

// BTF map definitions
#define __uint(name, val) int name
#define __type(name, val) int *name
#define __array(name, val) int *name[]

// Program wrappers, see bpf/common/preempt_guard.h
#define GUARDED_PROG(name, ctx_type, ctx_arg) name(ctx_type ctx_arg)
#define BPF_KPROBE_GUARDED(name, args...) name(struct pt_regs *ctx, ##args)
#define BPF_KRETPROBE_GUARDED(name, args...) name(struct pt_regs *ctx, ##args)
#define BPF_UPROBE_GUARDED(name, args...) name(struct pt_regs *ctx, ##args)
#define BPF_URETPROBE_GUARDED(name, args...) name(struct pt_regs *ctx, ##args)
#define BPF_KPROBE(name, args...) name(struct pt_regs *ctx, ##args)
#define BPF_KRETPROBE(name, args...) name(struct pt_regs *ctx, ##args)
