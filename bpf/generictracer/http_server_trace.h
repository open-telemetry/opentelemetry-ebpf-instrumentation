// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_builtins.h>
#include <bpfcore/bpf_helpers.h>

#include <common/http_info.h>
#include <common/trace_helpers.h>
#include <common/trace_key.h>
#include <common/trace_lifecycle.h>

#include <logger/bpf_dbg.h>

#include <maps/server_trace_spans.h>
#include <maps/server_traces.h>

static __always_inline void http_server_thread_trace_key(const http_info_t *info,
                                                         trace_key_t *t_key) {
    t_key->extra_id = info->extra_id;
    t_key->p_key.ns = info->pid.ns;
    t_key->p_key.tid = info->task_tid;
    t_key->p_key.pid = info->pid.user_pid;
}

// Returns the thread trace only if it still belongs to this request.
static __always_inline tp_info_pid_t *http_server_thread_trace(http_info_t *info,
                                                               trace_key_t *t_key) {
    http_server_thread_trace_key(info, t_key);

    tp_info_pid_t *existing = bpf_map_lookup_elem(&server_traces, t_key);
    if (!existing) {
        return NULL;
    }

    if (!trace_info_matches_owner(existing, &info->tp)) {
        bpf_dbg_printk("server thread trace for tid=%d replaced by a newer request",
                       t_key->p_key.tid);
        return NULL;
    }

    return existing;
}

static __always_inline void release_server_thread_trace_slot(tp_info_pid_t *existing,
                                                             const tp_info_t *owner_tp,
                                                             bool keep_responded,
                                                             bool claimed_span) {
    if (!existing) {
        return;
    }

    if (existing->valid && trace_info_matches_owner(existing, owner_tp)) {
        if (existing->owner_pid_tgid) {
            obi_ctx__del_if_owner(existing->owner_pid_tgid, owner_tp);
        }
        const u32 cur = *(volatile u32 *)&existing->in_flight;
        if (cur == 0) {
            if (keep_responded) {
                existing->response_sent = 1;
            } else {
                existing->valid = 0;
            }
            return;
        }
        if (!claimed_span) {
            // The server_trace_spans token was either claimed by a concurrent
            // release or evicted by LRU: never decrement in_flight without the
            // exact-once token. Marking response_sent prevents LRU eviction from
            // wedging the slot as active without turning it into a conflict.
            existing->response_sent = 1;
            return;
        }
        if (cur == 0xffffffffU) {
            existing->valid = 0;
            return;
        }
        if (cur == 1) {
            if (keep_responded) {
                existing->response_sent = 1;
            } else {
                existing->valid = 0;
            }
        } else {
            existing->valid = 0;
        }
        (void)__sync_fetch_and_add(&existing->in_flight, (u32)-1);
        return;
    }

    if (!claimed_span) {
        return;
    }

    if (!existing->valid && existing->req_type == k_event_type_http_request) {
        if (owner_tp->ts < existing->tp.ts) {
            return;
        }
        const u32 cur = *(volatile u32 *)&existing->in_flight;
        if (cur == 0 || cur == 0xffffffffU) {
            return;
        }
        (void)__sync_fetch_and_add(&existing->in_flight, (u32)-1);
    }
}

static __always_inline void release_server_thread_trace_by_key(const trace_key_t *t_key,
                                                               const tp_info_t *owner_tp,
                                                               bool keep_responded) {
    server_trace_span_key_t span_key = {0};
    server_trace_span_key_init(&span_key, t_key->p_key.pid, t_key->p_key.ns, owner_tp);
    const bool claimed = bpf_map_delete_elem(&server_trace_spans, &span_key) == 0;
    tp_info_pid_t *existing = bpf_map_lookup_elem(&server_traces, t_key);
    release_server_thread_trace_slot(existing, owner_tp, keep_responded, claimed);
}

static __always_inline void release_http2_server_thread_trace(const pid_info_t *pid,
                                                              const tp_info_t *owner_tp,
                                                              bool keep_responded) {
    server_trace_span_key_t span_key = {0};
    server_trace_span_key_init(&span_key, pid->user_pid, pid->ns, owner_tp);
    const trace_key_t *saved_key = bpf_map_lookup_elem(&server_trace_spans, &span_key);
    if (saved_key) {
        const trace_key_t owner_key = *saved_key;
        if (bpf_map_delete_elem(&server_trace_spans, &span_key) != 0) {
            return;
        }
        tp_info_pid_t *existing = bpf_map_lookup_elem(&server_traces, &owner_key);
        release_server_thread_trace_slot(existing, owner_tp, keep_responded, true);
        return;
    }

    trace_key_t cur_key = {0};
    task_tid(&cur_key.p_key);
    java_vt_translate_tid(&cur_key.p_key);
    cur_key.extra_id = extra_runtime_id();
    tp_info_pid_t *existing = bpf_map_lookup_elem(&server_traces, &cur_key);
    release_server_thread_trace_slot(existing, owner_tp, keep_responded, false);
}

static __always_inline void release_http_server_thread_trace(http_info_t *info,
                                                             bool keep_responded) {
    trace_key_t t_key = {0};
    http_server_thread_trace_key(info, &t_key);
    release_server_thread_trace_by_key(&t_key, &info->tp, keep_responded);
}

static __always_inline void mark_http_server_thread_trace_response_sent(http_info_t *info) {
    release_http_server_thread_trace(info, true);
}

static __always_inline void
cleanup_http_server_thread_trace_for_key(http_info_t *info, const trace_key_t *current_key) {
    trace_key_t t_key = {0};
    tp_info_pid_t *existing = http_server_thread_trace(info, &t_key);
    if (!existing) {
        return;
    }

    if (*(volatile u32 *)&existing->in_flight > 0) {
        return;
    }

    if (info->delayed &&
        (current_key->extra_id != t_key.extra_id || current_key->p_key.tid != t_key.p_key.tid ||
         current_key->p_key.pid != t_key.p_key.pid || current_key->p_key.ns != t_key.p_key.ns)) {
        bpf_dbg_printk("Skipping delayed server thread trace cleanup from non-owner tid=%d",
                       current_key->p_key.tid);
        return;
    }

    existing->valid = 0;
    bpf_dbg_printk("Cleared server thread trace for tid=%d", t_key.p_key.tid);
}
