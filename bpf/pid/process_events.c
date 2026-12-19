// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build obi_bpf_ignore

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_core_read.h>
#include <bpfcore/bpf_helpers.h>
#include <bpfcore/bpf_tracing.h>

#include <common/pin_internal.h>
#include <pid/pid.h>

enum audit_kind {
    audit_exec = 1,
    audit_exit = 2,
};

enum audit_truncation {
    audit_arguments_truncated = 1,
    audit_executable_truncated = 2,
};

enum {
    audit_max_args = 16,
    // Linux: 32 pages/arg (128 KiB on 4 KiB pages); cap at 128 bytes incl. NUL.
    audit_arg_size = 128,
    // Linux PATH_MAX: 4096 bytes; cap at 256 bytes, both including NUL.
    audit_path_size = 256,
    audit_max_processes = 16384,
    // Linux exports process start times in /proc with USER_HZ=100 on amd64/arm64.
    audit_clock_tick_ns = 10000000,
    audit_signal_group_exit = 4,
};

const volatile bool capture_arguments = false;
const volatile bool namespace_relative_start_time = false;

typedef struct audit_identity {
    u32 pid;
    u32 pad;
    u64 start_time;
} audit_identity_t;

typedef struct audit_event {
    audit_identity_t process;
    audit_identity_t root;
    u64 timestamp;
    u32 parent_pid;
    u32 uid;
    s32 exit_status;
    enum audit_kind kind;
    u32 args_count;
    enum audit_truncation truncated;
    unsigned char comm[16];
    unsigned char executable[audit_path_size];
    unsigned char args[audit_max_args][audit_arg_size];
} audit_event_t;

const audit_event_t *unused_audit_event __attribute__((unused));
_Static_assert(sizeof(audit_event_t) % sizeof(u64) == 0, "audit event must be word aligned");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, audit_max_processes);
    __uint(pinning, OBI_PIN_INTERNAL);
    __type(key, audit_identity_t);
    __type(value, audit_identity_t);
} audit_processes SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, audit_max_processes);
    __uint(pinning, OBI_PIN_INTERNAL);
    __type(key, audit_identity_t);
    __type(value, s32);
} audit_exit_codes SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, audit_max_processes);
    __uint(pinning, OBI_PIN_INTERNAL);
    __type(key, audit_identity_t);
    __type(value, u64);
} audit_root_events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);
    __uint(pinning, OBI_PIN_INTERNAL);
} audit_events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __uint(pinning, OBI_PIN_INTERNAL);
    __type(key, u32);
    __type(value, u64);
} audit_drops SEC(".maps");

static __always_inline u64 audit_boot_ticks(const struct task_struct *task) {
    const struct task_struct *leader = BPF_CORE_READ(task, group_leader);
    return BPF_CORE_READ(leader, start_boottime) / audit_clock_tick_ns;
}

static __always_inline u64 audit_start_time(const struct task_struct *task) {
    const u64 ticks = audit_boot_ticks(task);
    if (!namespace_relative_start_time) {
        return ticks;
    }
    // Container uptime mode subtracts the namespace init's start ticks in /proc.
    const struct pid *pid = BPF_CORE_READ(task, group_leader, thread_pid);
    const u32 index = pid_ns_mode == k_pid_ns_mode_init ? 0 : obi_pid_ns_level;
    if (index > BPF_CORE_READ(pid, level) || index > k_max_pid_ns_level) {
        return 0;
    }
    struct upid upid = {};
    if (bpf_probe_read_kernel(&upid, sizeof(upid), &pid->numbers[index])) {
        return 0;
    }
    const struct task_struct *init = BPF_CORE_READ(upid.ns, child_reaper);
    if (!init) {
        return 0;
    }
    const u64 init_ticks = audit_boot_ticks(init);
    return ticks >= init_ticks ? ticks - init_ticks : 0;
}

static __always_inline void audit_drop(void) {
    const u32 key = 0;
    u64 *count = bpf_map_lookup_elem(&audit_drops, &key);
    if (count) {
        (*count)++;
    }
}

static __always_inline audit_event_t *audit_reserve(u32 kind, audit_identity_t *key) {
    const u64 id = bpf_get_current_pid_tgid();
    const struct task_struct *task = (const struct task_struct *)bpf_get_current_task();
    key->pid = obi_pid(id);
    if (!key->pid) {
        return NULL;
    }
    key->pad = 0;
    key->start_time = audit_start_time(task);
    const audit_identity_t *root = bpf_map_lookup_elem(&audit_processes, key);
    if (!root) {
        return NULL;
    }

    u64 *pending = bpf_map_lookup_elem(&audit_root_events, root);
    if (!pending) {
        return NULL;
    }
    // Count before reservation so userspace cannot reclaim metadata for an unread event.
    __sync_fetch_and_add(pending, 1);

    // The Linux 5.8 verifier cannot restore ring buffer pointer types spilled to the stack.
    const u64 timestamp = bpf_ktime_get_ns();
    const u32 parent_pid = obi_parent_pid();
    const u32 uid = BPF_CORE_READ(task, cred, euid.val);
    const struct task_struct *leader =
        kind == audit_exit ? BPF_CORE_READ(task, group_leader) : NULL;

    audit_event_t *event = bpf_ringbuf_reserve(&audit_events, sizeof(*event), 0);
    if (!event) {
        __sync_fetch_and_sub(pending, 1);
        audit_drop();
        return NULL;
    }
    // volatile prevents LLVM from merging these stores into an unsupported BPF memset call.
#pragma unroll
    for (u32 i = 0; i < sizeof(*event) / sizeof(u64); i++) {
        ((volatile u64 *)event)[i] = 0;
    }
    event->process = *key;
    event->root = *root;
    event->timestamp = timestamp;
    event->parent_pid = parent_pid;
    event->uid = uid;
    event->kind = kind;
    if (kind == audit_exit) {
        BPF_CORE_READ_STR_INTO(&event->comm, leader, comm);
    } else {
        bpf_get_current_comm(event->comm, sizeof(event->comm));
    }
    return event;
}

SEC("kprobe/wake_up_new_task")
int BPF_KPROBE(obi_audit_fork, struct task_struct *child) {
    (void)ctx;
    if (BPF_CORE_READ(child, pid) != BPF_CORE_READ(child, tgid)) {
        return 0;
    }
    const struct task_struct *parent = (const struct task_struct *)bpf_get_current_task();
    const audit_identity_t parent_key = {
        .pid = obi_pid(bpf_get_current_pid_tgid()),
        .start_time = audit_start_time(parent),
    };
    const audit_identity_t *root = bpf_map_lookup_elem(&audit_processes, &parent_key);
    if (!root) {
        return 0;
    }
    const audit_identity_t selected_root = *root;
    u64 *pending = bpf_map_lookup_elem(&audit_root_events, &selected_root);
    if (!pending) {
        return 0;
    }
    __sync_fetch_and_add(pending, 1);
    root = bpf_map_lookup_elem(&audit_processes, &parent_key);
    if (!root || root->pid != selected_root.pid || root->start_time != selected_root.start_time) {
        __sync_fetch_and_sub(pending, 1);
        return 0;
    }
    const audit_identity_t child_key = {
        .pid = pid_in_obi_pid_ns(child),
        .start_time = audit_start_time(child),
    };
    // The initial namespace does not require scanning upid entries.
    audit_identity_t key = child_key;
    if (pid_ns_mode == k_pid_ns_mode_init) {
        key.pid = BPF_CORE_READ(child, tgid);
    }
    if (key.pid && bpf_map_update_elem(&audit_processes, &key, &selected_root, BPF_ANY)) {
        audit_drop();
    }
    __sync_fetch_and_sub(pending, 1);
    return 0;
}

SEC("tracepoint/sched/sched_process_exec")
int obi_audit_exec(struct trace_event_raw_sched_process_exec *ctx) {
    audit_identity_t key = {};
    audit_event_t *event = audit_reserve(audit_exec, &key);
    if (!event) {
        return 0;
    }
    const u32 offset = ctx->__data_loc_filename & 0xffff;
    const long path_len = bpf_probe_read_kernel_str(
        event->executable, sizeof(event->executable), (unsigned char *)ctx + offset);
    if (path_len <= 0 || path_len == sizeof(event->executable)) {
        event->truncated |= audit_executable_truncated;
    }
    if (capture_arguments) {
        const struct task_struct *task = (const struct task_struct *)bpf_get_current_task();
        const struct mm_struct *mm = BPF_CORE_READ(task, mm);
        unsigned long arg = BPF_CORE_READ(mm, arg_start);
        const unsigned long end = BPF_CORE_READ(mm, arg_end);
        for (u32 i = 0; i < audit_max_args; i++) {
            if (arg >= end) {
                break;
            }
            const long size =
                bpf_probe_read_user_str(event->args[i], sizeof(event->args[i]), (void *)arg);
            if (size <= 0) {
                event->truncated |= audit_arguments_truncated;
                break;
            }
            event->args_count++;
            if (size == sizeof(event->args[i])) {
                event->truncated |= audit_arguments_truncated;
                break;
            }
            arg += size;
        }
        if (arg < end) {
            event->truncated |= audit_arguments_truncated;
        }
    }
    bpf_ringbuf_submit(event, 0);
    return 0;
}

SEC("tracepoint/sched/sched_process_exit")
int obi_audit_exit(void *ctx) {
    (void)ctx;
    const struct task_struct *task = (const struct task_struct *)bpf_get_current_task();
    const u64 id = bpf_get_current_pid_tgid();
    const bool is_leader = (u32)id == (u32)(id >> 32);
    if (!is_leader && BPF_CORE_READ(task, signal, live.counter) != 0) {
        return 0;
    }
    audit_identity_t key = {
        .pid = obi_pid(id),
        .start_time = audit_start_time(task),
    };
    if (!key.pid || !bpf_map_lookup_elem(&audit_processes, &key)) {
        return 0;
    }
    // The leader's exit_code is set before this probe, but live may still be nonzero.
    if (is_leader && !(BPF_CORE_READ(task, signal, flags) & audit_signal_group_exit)) {
        const s32 code = BPF_CORE_READ(task, exit_code);
        if (bpf_map_update_elem(&audit_exit_codes, &key, &code, BPF_ANY)) {
            if (!bpf_map_delete_elem(&audit_processes, &key)) {
                audit_drop();
            }
            bpf_map_delete_elem(&audit_exit_codes, &key);
            return 0;
        }
        // Another thread or userspace deselection may have removed the tracking entry.
        if (!bpf_map_lookup_elem(&audit_processes, &key)) {
            bpf_map_delete_elem(&audit_exit_codes, &key);
            return 0;
        }
    }
    if (BPF_CORE_READ(task, signal, live.counter) != 0) {
        return 0;
    }
    s32 exit_status;
    if (BPF_CORE_READ(task, signal, flags) & audit_signal_group_exit) {
        exit_status = BPF_CORE_READ(task, signal, group_exit_code);
    } else {
        const s32 *code = bpf_map_lookup_elem(&audit_exit_codes, &key);
        if (!code) {
            return 0;
        }
        exit_status = *code;
    }
    audit_event_t *event = audit_reserve(audit_exit, &key);
    if (!event) {
        if (!bpf_map_delete_elem(&audit_processes, &key)) {
            bpf_map_delete_elem(&audit_exit_codes, &key);
        }
        return 0;
    }
    const long claimed = bpf_map_delete_elem(&audit_processes, &key);
    // Multiple threads may observe live == 0; only the thread that removes the entry reports.
    if (claimed) {
        const audit_identity_t root = event->root;
        bpf_ringbuf_discard(event, 0);
        u64 *pending = bpf_map_lookup_elem(&audit_root_events, &root);
        if (pending) {
            __sync_fetch_and_sub(pending, 1);
        }
        return 0;
    }
    bpf_map_delete_elem(&audit_exit_codes, &key);
    event->exit_status = exit_status;
    bpf_ringbuf_submit(event, 0);
    return 0;
}

char __license[] SEC("license") = "Dual MIT/GPL";
