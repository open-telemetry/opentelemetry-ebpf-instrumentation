// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build obi_bpf_ignore

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>
#include <bpfcore/bpf_tracing.h>

#include <logger/bpf_dbg.h>

#include <maps/python_context_task.h>
#include <maps/python_task_generation.h>
#include <maps/python_task_state.h>
#include <maps/python_thread_state.h>
#include <maps/connection_tracker.h>

#include <common/connection_info.h>
#include <common/preempt_guard.h>
#include <common/python_task.h>
#include <common/protocol_defs.h>

#include <generictracer/maps/pid_tid_to_conn.h>

#include <pid/valid_pid.h>

#include <shared/obi_ctx.h>

// Python task/context pointers use 0 to mean "no active state" in thread-local tracking.
enum { k_python_state_none = 0 };

static __always_inline void refresh_obi_ctx_for_task(u64 pid_tgid,
                                                     const python_task_ref_t *task_ref) {
    if (!task_ref || !task_ref->addr) {
        obi_ctx__del(pid_tgid);
        return;
    }
    python_task_resolution_t resolution = PYTHON_TASK_NOT_FOUND;
    tp_info_pid_t *tp = find_python_owning_server_trace(pid_tgid, *task_ref, &resolution);
    if (tp && tp->valid) {
        obi_ctx__set(pid_tgid, &tp->tp);
        return;
    }
    obi_ctx__del(pid_tgid);
}

static __always_inline void map_context_to_task(u64 pid_tgid, u64 context, u64 task) {
    python_context_task_t mapping = {
        .task.addr = task,
        .vars = read_python_context_vars(context),
    };

    const python_addr_key_t task_key = python_addr_key(pid_tgid, task);
    const python_task_state_t *task_state =
        (const python_task_state_t *)bpf_map_lookup_elem(&python_task_state, &task_key);
    if (task_state) {
        mapping.task.generation = task_state->generation;
    }

    const python_addr_key_t context_key = python_addr_key(pid_tgid, context);
    const long err = bpf_map_update_elem(&python_context_task, &context_key, &mapping, BPF_ANY);
    if (err) {
        bpf_dbg_printk("python context bind failed ctx=%llx, err=%ld", context, err);
    } else {
        bpf_dbg_printk("python context bind ctx=%llx, task=%llx", context, task);
    }
}

static __always_inline python_thread_state_t *get_or_create_python_thread_state(u64 id) {
    python_thread_state_t *thread_state =
        (python_thread_state_t *)bpf_map_lookup_elem(&python_thread_state, &id);
    if (thread_state) {
        return thread_state;
    }

    python_thread_state_t initial_state = {};
    bpf_map_update_elem(&python_thread_state, &id, &initial_state, BPF_ANY);
    return (python_thread_state_t *)bpf_map_lookup_elem(&python_thread_state, &id);
}

static __always_inline int update_current_task(u64 id, u64 task) {
    if (task == k_python_state_none) {
        return 0;
    }

    python_thread_state_t *thread_state = get_or_create_python_thread_state(id);
    if (!thread_state) {
        return 0;
    }

    thread_state->current_task = task;
    python_task_ref_t task_ref = {};
    resolve_python_task_ref(id, task, &task_ref);
    refresh_obi_ctx_for_task(id, &task_ref);
    return 0;
}

SEC("uprobe/_asyncio.so:task_step_legacy")
int GUARDED_PROG(obi_uprobe_task_step_legacy, struct pt_regs *, ctx) {
    const u64 id = bpf_get_current_pid_tgid();

    if (!valid_pid(id)) {
        return 0;
    }

    const u64 task = (u64)PT_REGS_PARM1(ctx);
    return update_current_task(id, task);
}

SEC("uprobe/_asyncio.so:task_step")
int GUARDED_PROG(obi_uprobe_task_step, struct pt_regs *, ctx) {
    const u64 id = bpf_get_current_pid_tgid();

    if (!valid_pid(id)) {
        return 0;
    }

    const u64 task = (u64)PT_REGS_PARM2(ctx);
    return update_current_task(id, task);
}

SEC("uprobe/_asyncio.so:task_step_ret")
int GUARDED_PROG(obi_uprobe_task_step_ret, struct pt_regs *, ctx) {
    (void)ctx;
    const u64 id = bpf_get_current_pid_tgid();

    if (!valid_pid(id)) {
        return 0;
    }

    python_thread_state_t *thread_state =
        (python_thread_state_t *)bpf_map_lookup_elem(&python_thread_state, &id);
    if (!thread_state) {
        return 0;
    }

    thread_state->current_task = k_python_state_none;
    thread_state->start_monotime_ns = bpf_ktime_get_ns();
    obi_ctx__del(id);

    return 0;
}

SEC("uprobe/libpython3.:context_run")
int GUARDED_PROG(obi_uprobe_context_run, struct pt_regs *, ctx) {
    const u64 id = bpf_get_current_pid_tgid();
    if (!valid_pid(id)) {
        return 0;
    }

    const u64 context = (u64)PT_REGS_PARM1(ctx);
    if (context == k_python_state_none) {
        return 0;
    }

    python_thread_state_t *thread_state = get_or_create_python_thread_state(id);
    if (!thread_state) {
        return 0;
    }

    // uvloop reads the socket before entering the protocol callback's context.
    // Keep the previous callback's completion time as the network-activity boundary.
    // Nested contexts and newly observed threads start a fresh window here.
    if (thread_state->current_context || thread_state->current_task ||
        !thread_state->start_monotime_ns) {
        thread_state->start_monotime_ns = bpf_ktime_get_ns();
    }
    thread_state->current_context = context;

    // asyncio.to_thread worker has no current_task; look up which task copied this context.
    // The ctx_vars check rejects stale bindings left by a freed context whose
    // address was recycled, for builds where context_tp_dealloc is not attached.
    python_task_ref_t task_ref = {};
    const python_task_resolution_t resolution =
        resolve_python_task_from_context(id, context, &task_ref);
    if (resolution == PYTHON_TASK_RESOLVED) {
        refresh_obi_ctx_for_task(id, &task_ref);
    } else if (thread_state->current_task == k_python_state_none) {
        // Worker thread (no current_task) reusing entry from a previous job:
        // drop stale obi_ctx so profiler samples taken before refresh are not
        // attributed to the previous job's trace
        obi_ctx__del(id);
    }

    return 0;
}

SEC("uretprobe/libpython3.:context_run")
int GUARDED_PROG(obi_uretprobe_context_run, struct pt_regs *, ctx) {
    (void)ctx;
    const u64 id = bpf_get_current_pid_tgid();
    if (!valid_pid(id)) {
        return 0;
    }

    python_thread_state_t *thread_state =
        (python_thread_state_t *)bpf_map_lookup_elem(&python_thread_state, &id);
    if (!thread_state) {
        return 0;
    }

    thread_state->current_context = k_python_state_none;
    thread_state->start_monotime_ns = bpf_ktime_get_ns();
    // Only worker threads have no current_task here; on the event-loop thread
    // task_step_ret owns obi_ctx cleanup so we leave it alone
    if (thread_state->current_task == k_python_state_none) {
        obi_ctx__del(id);
    }

    return 0;
}

// A context object is being freed; its address can be recycled immediately,
// so any binding for it is dead.
SEC("uprobe/libpython3.:context_tp_dealloc")
int GUARDED_PROG(obi_uprobe_context_dealloc, struct pt_regs *, ctx) {
    const u64 id = bpf_get_current_pid_tgid();
    if (!valid_pid(id)) {
        return 0;
    }

    const u64 context = (u64)PT_REGS_PARM1(ctx);
    const python_addr_key_t context_key = python_addr_key(id, context);
    bpf_map_delete_elem(&python_context_task, &context_key);
    return 0;
}

// context_new_empty is called in two key places:
//   1. In contextvars.Context() via context_tp_new -> PyContext_New
//   2. In context_get when the current thread has no context
// Mark it as ownerless to allow connection-based parent lookup.
SEC("uretprobe/libpython3.:context_new_empty")
int GUARDED_PROG(obi_uprobe_new_context, struct pt_regs *, ctx) {
    const u64 id = bpf_get_current_pid_tgid();
    if (!valid_pid(id)) {
        return 0;
    }

    const u64 context = (u64)PT_REGS_RC(ctx);
    if (context) {
        map_context_to_task(id, context, k_python_state_none);
    }
    return 0;
}

// PyContext_CopyCurrent is called in two key places:
//   1. Inside _asyncio_Task___init___impl when context=Py_None (task creation)
//   2. In asyncio.to_thread via contextvars.copy_context() (thread dispatch)
SEC("uprobe/libpython3.:PyContext_CopyCurrent")
int GUARDED_PROG(obi_uprobe_copy_context, struct pt_regs *, ctx) {
    const u64 id = bpf_get_current_pid_tgid();

    if (!valid_pid(id)) {
        return 0;
    }

    const u64 context = (u64)PT_REGS_RC(ctx);
    if (context == k_python_state_none) {
        return 0;
    }

    // Task initialization copies the new context before the child task shows up
    // in task_step, so the inflight child is the only safe owner here.
    const python_thread_state_t *thread_state =
        (const python_thread_state_t *)bpf_map_lookup_elem(&python_thread_state, &id);
    if (!thread_state) {
        bpf_dbg_printk("python context copy without thread state ctx=%llx", context);
        return 0;
    }

    if (thread_state->inflight_task != k_python_state_none) {
        map_context_to_task(id, context, thread_state->inflight_task);
        return 0;
    }

    // On the event-loop thread, copy_context still runs inside the task that is
    // serving the request, so bind the new context directly to that task.
    if (thread_state->current_task != k_python_state_none) {
        map_context_to_task(id, context, thread_state->current_task);
        return 0;
    }
    // No owner for this copy; drop any stale binding at this recycled address
    bpf_dbg_printk("python context copy unbound ctx=%llx", context);
    const python_addr_key_t context_key = python_addr_key(id, context);
    bpf_map_delete_elem(&python_context_task, &context_key);
    return 0;
}

SEC("uprobe/_asyncio.so:_asyncio_Task___init__")
int GUARDED_PROG(obi_uprobe_task_init, struct pt_regs *, ctx) {
    const u64 id = bpf_get_current_pid_tgid();

    if (!valid_pid(id)) {
        return 0;
    }

    const u64 child_task = (u64)PT_REGS_PARM1(ctx);
    if (child_task == k_python_state_none) {
        return 0;
    }

    // Store child_task so copy_context can attribute the copied context before
    // task_step starts running on the new task.
    python_thread_state_t *thread_state = get_or_create_python_thread_state(id);
    if (!thread_state) {
        return 0;
    }

    thread_state->inflight_task = child_task;
    const ssl_pid_connection_info_t *info = bpf_map_lookup_elem(&pid_tid_to_conn, &id);
    connection_info_part_t conn_part = {};
    if (info) {
        populate_ephemeral_info(
            &conn_part, &info->p_conn.conn, info->orig_dport, pid_from_pid_tgid(id), FD_SERVER);
    }

    // An accept or a server request received since the previous callback establishes a
    // new task root. The context can belong to an earlier request on the connection.
    u8 new_root = 0;
    if (!thread_state->current_task && thread_state->start_monotime_ns) {
        if (info) {
            const tracked_connection_t *conn =
                bpf_map_lookup_elem(&connection_tracker, &info->p_conn.conn);
            new_root =
                conn && conn->direction == TCP_RECV && conn->time > thread_state->start_monotime_ns;
            if (!new_root) {
                const tp_info_pid_t *server = bpf_map_lookup_elem(&server_traces_aux, &conn_part);
                new_root =
                    server && server->valid && server->tp.ts > thread_state->start_monotime_ns;
            }
        }
    }
    // Consume this callback's network activity once, before another task is created.
    thread_state->start_monotime_ns = bpf_ktime_get_ns();
    python_task_ref_t parent_ref = {};
    python_task_resolution_t parent_resolution = PYTHON_TASK_NOT_FOUND;
    // Tasks created from plain loop callbacks have no current task; the
    // entered context's owner is the logical parent.
    if (thread_state->current_task != k_python_state_none) {
        if (resolve_python_task_ref(id, thread_state->current_task, &parent_ref)) {
            parent_resolution = PYTHON_TASK_RESOLVED;
        } else {
            parent_resolution = PYTHON_TASK_STALE;
        }
    } else if (!new_root) {
        parent_resolution =
            resolve_python_task_from_context(id, thread_state->current_context, &parent_ref);
    } else {
        bpf_dbg_printk(
            "python task root from network task=%llx, port=%u", child_task, conn_part.port);
    }
    const python_addr_key_t child_task_key = python_addr_key(id, child_task);
    const u64 generation = allocate_python_task_generation();
    if (!generation) {
        bpf_dbg_printk("python task generation unavailable task=%llx", child_task);
        return 0;
    }
    python_task_state_t task_state = {
        .parent = parent_ref,
        .generation = generation,
    };

    python_task_state_t parent_state = {};
    u8 parent_state_found = 0;
    if (parent_ref.addr) {
        parent_state_found = copy_python_task_state(id, &parent_ref, &parent_state);
        if (!parent_state_found) {
            parent_resolution = PYTHON_TASK_STALE;
        }
    }

    if (parent_resolution == PYTHON_TASK_STALE) {
        bpf_dbg_printk(
            "python task rejected task=%llx, ctx=%llx", child_task, thread_state->current_context);
        bpf_map_delete_elem(&python_task_state, &child_task_key);
        return 0;
    }

    // Use the parent's connection when it exists. If there is no parent
    // connection yet, fall back to pid_tid_to_conn for the current thread.
    // pid_tid_to_conn is only thread-local and may already point to another
    // request by the time the child task is initialized.
    if (parent_state_found && parent_state.conn.port) {
        task_state.conn = parent_state.conn;
        bpf_dbg_printk("python task inherit task=%llx, parent=%llx", child_task, parent_ref.addr);
    } else if (parent_resolution != PYTHON_TASK_STALE) {
        if (info) {
            task_state.conn = conn_part;
            bpf_dbg_printk(
                "python task thread fallback task=%llx, port=%u", child_task, task_state.conn.port);
        } else {
            bpf_dbg_printk("python task has no connection task=%llx", child_task);
        }
    }
    const long err = bpf_map_update_elem(&python_task_state, &child_task_key, &task_state, BPF_ANY);
    if (err) {
        bpf_dbg_printk("python task store failed task=%llx, err=%ld", child_task, err);
    }

    return 0;
}

SEC("uprobe/_asyncio.so:_asyncio_Task___init___ret")
int GUARDED_PROG(obi_uprobe_task_init_ret, struct pt_regs *, ctx) {
    (void)ctx;
    const u64 id = bpf_get_current_pid_tgid();

    if (!valid_pid(id)) {
        return 0;
    }

    python_thread_state_t *thread_state =
        (python_thread_state_t *)bpf_map_lookup_elem(&python_thread_state, &id);
    if (!thread_state) {
        return 0;
    }

    thread_state->inflight_task = k_python_state_none;
    if (thread_state->current_task == k_python_state_none &&
        thread_state->current_context == k_python_state_none) {
        thread_state->start_monotime_ns = bpf_ktime_get_ns();
    }

    return 0;
}
