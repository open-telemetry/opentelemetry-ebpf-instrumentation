// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>
#include <bpfcore/bpf_core_read.h>

volatile const bool g_attach_cookies_enabled;

// Without cookies (before Linux 5.15) all uprobes are perf events, which leave
// their trace_uprobe on the dispatcher's stack for their fetch handlers. It
// outlives the BPF program, tail calls included.
static __always_inline u64 perf_uprobe_target(void) {
    const struct task_struct *task = (const struct task_struct *)bpf_get_current_task();
    const struct uprobe_task *utask = BPF_CORE_READ(task, utask);
    const struct uprobe_dispatch_data *dispatch = NULL;

    if (!bpf_core_field_exists(utask->vaddr) || !bpf_core_field_exists(dispatch->tu)) {
        return 0;
    }

    dispatch = (const struct uprobe_dispatch_data *)BPF_CORE_READ(utask, vaddr);
    const struct trace_uprobe *tu = BPF_CORE_READ(dispatch, tu);
    if (!bpf_core_field_exists(tu->inode)) {
        return 0;
    }

    return (u64)BPF_CORE_READ(tu, inode);
}

// Address of the inode that the running uprobe is attached to, 0 if unknown
static __always_inline u64 uprobe_target(void *ctx) {
    if (g_attach_cookies_enabled) {
        return bpf_get_attach_cookie(ctx);
    }

    return perf_uprobe_target();
}
