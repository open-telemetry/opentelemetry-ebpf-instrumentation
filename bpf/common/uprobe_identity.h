// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_core_read.h>
#include <bpfcore/bpf_helpers.h>
#include <bpfcore/bpf_tracing.h>

#include <common/executable.h>

#include <pid/types/pid_filter.h>

enum {
    k_max_uprobe_identity_requests = 64,
};

// Identifies the calling thread in its own PID namespace so correlation works
// identically in the host PID namespace and inside a private PID namespace.
typedef struct uprobe_identity_key {
    u32 pid_ns_inum;
    u32 tid;
} uprobe_identity_key_t;

static __always_inline bool current_uprobe_identity_key(uprobe_identity_key_t *key) {
    const struct task_struct *task = (const struct task_struct *)bpf_get_current_task();
    const struct pid *thread_pid = BPF_CORE_READ(task, thread_pid);
    if (!thread_pid) {
        return false;
    }

    const unsigned int level = BPF_CORE_READ(thread_pid, level);
    if (level > k_max_pid_ns_level) {
        return false;
    }

    struct upid upid = {};
    if (bpf_probe_read_kernel(&upid, sizeof(upid), &thread_pid->numbers[level]) != 0) {
        return false;
    }

    key->tid = (u32)upid.nr;
    key->pid_ns_inum = BPF_CORE_READ(upid.ns, ns.inum);
    return key->tid != 0 && key->pid_ns_inum != 0;
}

static __always_inline void capture_uprobe_executable_identity(void *requests_map,
                                                               const struct pt_regs *ctx) {
    uprobe_identity_key_t key = {};
    if (!current_uprobe_identity_key(&key)) {
        return;
    }

    executable_key_t *identity = bpf_map_lookup_elem(requests_map, &key);
    if (!identity) {
        return;
    }

    struct inode *inode = (struct inode *)PT_REGS_PARM1_CORE(ctx);
    executable_key_from_inode(inode, identity);
}
