// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_builtins.h>
#include <bpfcore/utils.h>
#include <common/event_defs.h>
#include <common/runtime.h>
#include <common/trace_key.h>
#include <logger/bpf_dbg.h>

#include <maps/clone_map.h>
#include <maps/rust_tasks.h>
#include <maps/server_traces.h>
#include <pid/pid.h>

/*
 * Tokio tasks can move between workers, and one worker can poll unrelated requests,
 * so an OS thread ID alone cannot identify the request that caused an operation.
 *
 * Poll probes maintain a stack of task addresses per worker. These helpers resolve
 * the innermost active task and use its address to retrieve request context.
 * `id` is bpf_get_current_pid_tgid(). Shared address keys include the PID so
 * identical virtual addresses in different processes remain independent.
 *
 */

static __always_inline bool rust_process_instrumented(u64 id) {
    const u32 pid = obi_pid(id);
    return bpf_map_lookup_elem(&rust_capabilities, &pid) != NULL;
}

// Returns the capabilities published for the process, keyed by its pid in OBI's namespace.
static __always_inline const rust_capabilities_t *rust_process_capabilities(u32 pid) {
    return bpf_map_lookup_elem(&rust_capabilities, &pid);
}

// Tracking tasks and proving client request handoffs are separate capabilities:
// missing handoff hooks must not disable otherwise usable task tracking.
// Reports whether task-based request context tracking is enabled for the process.
static __always_inline bool rust_task_context_enabled(u64 id) {
    const rust_capabilities_t *capabilities = rust_process_capabilities(obi_pid(id));

    return capabilities && capabilities->task_context;
}

// Returns the poll state of a thread that has polled a Tokio task, or NULL for a plain
// thread. A plain thread serves one request at a time, so its thread-keyed server span
// identifies the request, while a polling thread's may belong to any task it ran.
static __always_inline const rust_thread_state_t *rust_task_thread(u64 id) {
    const rust_thread_state_t *thread = bpf_map_lookup_elem(&rust_threads, &id);

    return thread && thread->polled_task ? thread : NULL;
}

// Resolves the innermost task of a worker's poll stack into a PID-scoped key.
// Returns false when the worker is outside a task or its stack overflowed.
static __always_inline bool
rust_innermost_task(u32 pid, const rust_thread_state_t *thread, rust_task_key_t *key) {
    if (!thread->depth || thread->depth > k_rust_poll_depth) {
        return false;
    }

    u32 index = thread->depth - 1;
    if (index >= k_rust_poll_depth) {
        return false;
    }

    bpf_clamp_umax(index, k_rust_poll_depth - 1);
    *key = (rust_task_key_t){.pid = pid, .addr = thread->tasks[index]};

    return key->addr != 0;
}

// Resolves the innermost task on the current worker of a process whose pid and
// capabilities the caller already fetched. Returns false when task tracking is
// unavailable or the worker state is invalid.
static __always_inline bool
rust_process_task(u64 id, u32 pid, const rust_capabilities_t *capabilities, rust_task_key_t *key) {
    if (!capabilities || !capabilities->task_context) {
        return false;
    }

    const rust_thread_state_t *thread = bpf_map_lookup_elem(&rust_threads, &id);

    return thread && rust_innermost_task(pid, thread, key);
}

// Resolves the innermost task on the current worker into a PID-scoped key.
// Returns false when task tracking is unavailable or the worker state is invalid.
static __always_inline bool rust_current_task(u64 id, rust_task_key_t *key) {
    const u32 pid = obi_pid(id);

    return rust_process_task(id, pid, rust_process_capabilities(pid), key);
}

// Looks up the request context of a worker's innermost task, from state the caller
// already fetched after checking that task tracking is enabled.
static __always_inline tp_info_pid_t *rust_thread_context(u64 id,
                                                          const rust_thread_state_t *thread) {
    rust_task_key_t key = {};

    return rust_innermost_task(obi_pid(id), thread, &key)
               ? bpf_map_lookup_elem(&rust_task_context, &key)
               : NULL;
}

// Looks up the request context associated with the current Rust task.
static __always_inline tp_info_pid_t *rust_current_context(u64 id) {
    rust_task_key_t key = {};
    if (!rust_current_task(id, &key)) {
        return NULL;
    }

    return bpf_map_lookup_elem(&rust_task_context, &key);
}

static __always_inline rust_server_span_key_t rust_server_span_key(u32 pid, const tp_info_t *tp) {
    rust_server_span_key_t key = {.pid = pid};
    bpf_memcpy(key.span_id, tp->span_id, sizeof(key.span_id));

    return key;
}

// The server span can no longer parent the copies its tasks spawned: called when its
// response starts, or its HTTP/2 stream ends.
static __always_inline void rust_end_server_span(const tp_info_t *tp) {
    const u64 id = bpf_get_current_pid_tgid();
    if (!rust_task_context_enabled(id)) {
        return;
    }

    const rust_server_span_key_t key = rust_server_span_key(obi_pid(id), tp);
    bpf_map_delete_elem(&rust_live_spans, &key);
}

// hyper streams an HTTP/2 body from a task spawned per stream: keep the span until the stream ends
static __always_inline void rust_keep_h2_span_live(const http2_conn_stream_t *stream,
                                                   const tp_info_t *tp) {
    const u64 id = bpf_get_current_pid_tgid();
    if (!rust_task_context_enabled(id)) {
        return;
    }

    const rust_server_span_key_t key = rust_server_span_key(obi_pid(id), tp);
    bpf_map_update_elem(&rust_h2_streams, stream, &key, BPF_ANY);
}

static __always_inline u8 rust_end_h2_stream(const http2_conn_stream_t *stream) {
    const rust_server_span_key_t *key = bpf_map_lookup_elem(&rust_h2_streams, stream);
    if (!key) {
        return 0;
    }

    bpf_map_delete_elem(&rust_live_spans, key);
    bpf_map_delete_elem(&rust_h2_streams, stream);
    return 1;
}

// A copy made at spawn can outlive its request, as a pooled connection task does.
// Once that request's server span has ended, the copy is kept but marked invalid:
// a missing entry would let hyper binaries fall back to the thread lookup.
static __always_inline void rust_expire_copied_context(u64 id, tp_info_pid_t *context) {
    if (!context || !context->valid || !context->response_sent ||
        context->req_type != k_event_type_http_request) {
        return;
    }

    // Every task poll gets here: resolve the pid only for a copy.
    const rust_server_span_key_t key = rust_server_span_key(obi_pid(id), &context->tp);
    if (!bpf_map_lookup_elem(&rust_live_spans, &key)) {
        context->valid = 0;
        bpf_dbg_printk("rust copied context expired pid=%u", key.pid);
    }
}

// Records a starting server request as live, and stores or replaces it as the
// request context of the current Rust task.
static __always_inline void rust_set_context(u64 id, const tp_info_pid_t *context) {
    const u32 pid = obi_pid(id);
    const rust_capabilities_t *capabilities = rust_process_capabilities(pid);
    if (!capabilities || !capabilities->task_context) {
        return;
    }

    // Plain threads serve requests too, and the tasks they spawn copy that request.
    // TCP server requests also get here, and no path ends them.
    if (context->req_type == k_event_type_http_request) {
        const rust_server_span_key_t live_key = rust_server_span_key(pid, &context->tp);
        const u8 live = 1;
        bpf_map_update_elem(&rust_live_spans, &live_key, &live, BPF_ANY);
    }

    rust_task_key_t key = {};
    if (rust_process_task(id, pid, capabilities, &key)) {
        const long result = bpf_map_update_elem(&rust_task_context, &key, context, BPF_ANY);
        if (result) {
            bpf_dbg_printk("rust context store failed task=%llx, err=%ld", key.addr, result);
        } else {
            bpf_dbg_printk("rust context task=%llx, valid=%u", key.addr, context->valid);
        }
    }
}

// Looks up the server request the current thread is serving, under the key server
// capture stores it with.
static __always_inline const tp_info_pid_t *rust_thread_server_trace(void) {
    trace_key_t t_key = {};
    task_tid(&t_key.p_key);
    t_key.extra_id = extra_runtime_id();

    return bpf_map_lookup_elem(&server_traces, &t_key);
}

static __always_inline const tp_info_pid_t *rust_ancestor_server_trace(void) {
    enum { k_max_depth = 5 };
    trace_key_t t_key = {};
    task_tid(&t_key.p_key);
    t_key.extra_id = extra_runtime_id();

    for (u8 i = 0; i < k_max_depth; ++i) {
        const pid_key_t *parent = bpf_map_lookup_elem(&clone_map, &t_key.p_key);
        if (!parent) {
            return NULL;
        }

        t_key.p_key = *parent;
        const tp_info_pid_t *server = bpf_map_lookup_elem(&server_traces, &t_key);
        if (server && server->valid) {
            return server;
        }
    }

    return NULL;
}

// Returns the context work handed off by the current thread inherits: the polled
// task's context inside a task poll, or the request a plain thread is serving.
// A thread that has polled tasks has none between polls.
static __always_inline const tp_info_pid_t *rust_spawner_context(u64 id) {
    const rust_thread_state_t *thread = rust_task_thread(id);
    if (thread) {
        return rust_thread_context(id, thread);
    }

    return rust_thread_server_trace();
}

// Snapshots the spawner's context into a task or message map under key, for a
// caller that checked the process is instrumented.
// Without a parent the key is deleted instead: a missing entry already means no
// context, so a recycled key cannot retain an old parent, and context-less tasks
// do not fill the LRU slots that live request contexts need. An invalid parent is
// copied as is, so the child cannot fall back to the thread lookup either.
// The destination must store rust_task_key_t -> tp_info_pid_t.
static __always_inline void rust_copy_context(u64 id, void *map, const rust_task_key_t *key) {
    const tp_info_pid_t *parent = rust_spawner_context(id);
    if (!parent) {
        bpf_map_delete_elem(map, key);
        bpf_dbg_printk("rust inherit none key=%llx, pid=%u", key->addr, key->pid);
        return;
    }

    const tp_info_pid_t context = *parent;
    const long result = bpf_map_update_elem(map, key, &context, BPF_ANY);
    if (result) {
        bpf_dbg_printk("rust inherit failed key=%llx, err=%ld", key->addr, result);
    } else {
        bpf_dbg_printk(
            "rust inherit key=%llx, pid=%u, valid=%u", key->addr, key->pid, context.valid);
    }
}

// A spawned task can outlive the request that spawned it, such as a database
// connection driver started by its first caller and reused by later requests.
// Its inherited parent is therefore marked as possibly ended: parent_kind() then
// makes the link conditional, and userspace keeps it only for client calls that
// start before that request ends. The poll probes invalidate it once that request's
// response starts (rust_expire_copied_context).
static __always_inline void rust_inherit_task_context(u64 id, const rust_task_key_t *key) {
    rust_copy_context(id, &rust_task_context, key);

    // No thread can poll the new task yet, so nothing reads this copy concurrently.
    tp_info_pid_t *inherited = bpf_map_lookup_elem(&rust_task_context, key);
    if (inherited && inherited->valid) {
        inherited->response_sent = 1;
    }
}
