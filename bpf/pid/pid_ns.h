// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>
#include <bpfcore/bpf_core_read.h>

#include <pid/types/pid_filter.h>

// The pid of a task as OBI's /proc numbers it, without the pid filter maps.

volatile const u32 pid_ns_mode = k_pid_ns_mode_init;
// the inode of the pid namespace of OBI's /proc, as stat() reports it
volatile const u64 obi_pid_ns_ino = 0;

// The level of that namespace, found on the first task seen in it or below it.
// 0 until then: level 0 is the initial namespace, which uses init mode.
u32 obi_pid_ns_level = 0;

// numbers[i] is the pid in the namespace at level i, from the initial one (0)
// down to the task's own (pid->level). 0 when entry i is not in OBI's pid
// namespace. Comparing the inode is enough: all pid namespace inodes live on
// the one nsfs mount.
static __always_inline u32 pid_nr_at(const struct pid *pid, const u32 level, const u32 i) {
    if (i > level) {
        return 0;
    }

    struct upid upid = {};
    bpf_probe_read_kernel(&upid, sizeof(upid), &pid->numbers[i]);

    if (BPF_CORE_READ(upid.ns, ns.inum) != obi_pid_ns_ino) {
        return 0;
    }

    return (u32)upid.nr;
}

static __always_inline u32 find_obi_pid_ns_level(const struct pid *pid, const u32 level) {
    for (u32 i = 1; i <= k_max_pid_ns_level; i++) {
        if (i > level) {
            break;
        }
        if (pid_nr_at(pid, level, i) != 0) {
            return i;
        }
    }

    return 0;
}

// The pid of task in OBI's pid namespace, the entry pid_nr_ns() reads: it
// exists for a task in that namespace and in every namespace below it (pods on
// a node that is itself a container, a sandbox inside a sidecar's pod). 0 for
// a task outside. The level is always read from the task's own struct pid, not
// from nsproxy->pid_ns_for_children, which names the namespace of its future
// children.
static __always_inline u32 pid_in_obi_pid_ns(const struct task_struct *task) {
    const struct pid *pid = BPF_CORE_READ(task, group_leader, thread_pid);
    const u32 level = BPF_CORE_READ(pid, level);

    if (obi_pid_ns_level == 0) {
        const u32 found = find_obi_pid_ns_level(pid, level);
        // a task outside stores nothing: its 0 would reset a level another
        // CPU learned in the meantime
        if (found == 0) {
            return 0;
        }
        obi_pid_ns_level = found;
    }

    return pid_nr_at(pid, level, obi_pid_ns_level);
}

static __always_inline u32 obi_pid(u64 id) {
    if (pid_ns_mode == k_pid_ns_mode_init) {
        return id >> 32;
    }

    return pid_in_obi_pid_ns((const struct task_struct *)bpf_get_current_task());
}
