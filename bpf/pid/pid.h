// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>
#include <bpfcore/bpf_core_read.h>

#include <pid/maps/valid_pids.h>

#include <pid/pid_helpers.h>
#include <pid/pid_ns.h>

#include <pid/types/pid_filter.h>

// In this file, as in the rest of OBI, "pid" means the process id: the kernel's
// tgid. Thread ids are "tid".

volatile const s32 filter_pids = 0;

static __always_inline u32 obi_parent_pid(void) {
    const struct task_struct *task = (const struct task_struct *)bpf_get_current_task();
    const struct task_struct *parent = BPF_CORE_READ(task, real_parent);

    if (pid_ns_mode == k_pid_ns_mode_init) {
        return BPF_CORE_READ(parent, tgid);
    }

    const struct pid *pid = BPF_CORE_READ(parent, group_leader, thread_pid);
    return pid_nr_at(pid, BPF_CORE_READ(pid, level), obi_pid_ns_level);
}

// A pid past the last word cannot occur while PID_MAX_LIMIT is 2^22; it is
// rejected rather than accepted.
static __always_inline bool pid_selected(void *bitmap, u32 pid) {
    const u32 word = pid / 64;

    const u64 *bits = bpf_map_lookup_elem(bitmap, &word);
    if (!bits) {
        return false;
    }

    return (*bits >> (pid & 63)) & 1;
}

// A task passes when its own bit or its parent's is set in bitmap, so children
// forked after discovery are covered until userspace allows them too. Returns
// the pid OBI's /proc reports for a task that passes, 0 otherwise: callers match
// it against pids userspace read from that /proc, such as the USDT ip map.
static __always_inline u32 pid_in_filter(void *bitmap, u64 id) {
    const u32 host_pid = id >> 32;
    // accept all PIDs if debugging OTEL_EBPF_BPF_PID_FILTER_OFF option is set.
    // This returns the host pid: in pod mode it is not the pid OBI's /proc
    // reports, so lookups keyed by that pid, such as the USDT ip map, miss.
    if (!filter_pids) {
        return host_pid;
    }

    const u32 pid = obi_pid(id);
    if (pid == 0) {
        return 0;
    }

    if (pid_selected(bitmap, pid) || pid_selected(bitmap, obi_parent_pid())) {
        return pid;
    }

    return 0;
}

static __always_inline u32 valid_pid(u64 id) {
    return pid_in_filter(&valid_pids, id);
}
