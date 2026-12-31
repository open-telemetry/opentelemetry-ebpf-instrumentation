// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_builtins.h>
#include <bpfcore/bpf_helpers.h>

#include <common/connection_info.h>
#include <common/http2_conn_info_data.h>
#include <common/http_info.h>
#include <common/scratch_mem.h>
#include <common/trace_helpers.h>
#include <common/trace_key.h>
#include <common/trace_lifecycle.h>

#include <logger/bpf_dbg.h>

#include <maps/http2_server_claims.h>
#include <maps/ongoing_http2_connections.h>
#include <maps/server_trace_spans.h>
#include <maps/server_traces.h>

SCRATCH_MEM_TYPED(http2_server_claims_init, http2_server_claims_t)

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

// A continuation can correct the request and server trace from another
// thread, but only the current thread can safely replace its log context.
static __always_inline void correct_http1_context(const obi_ctx_info_t *before,
                                                  const tp_info_t *corrected) {
    const u64 id = bpf_get_current_pid_tgid();
    const obi_ctx_info_t *current = obi_ctx__get(id);
    if (current && bpf_memcmp(current, before, sizeof(*before)) == 0) {
        obi_ctx__set(id, corrected);
    }
}

// The last request of the entry is done: keep it as a responded parent or retire it.
static __always_inline void finish_server_thread_trace(tp_info_pid_t *existing,
                                                       bool keep_responded) {
    if (keep_responded) {
        existing->response_sent = 1;
    } else {
        existing->valid = 0;
    }
}

static __always_inline void release_server_thread_trace_slot(tp_info_pid_t *existing,
                                                             const tp_info_t *owner_tp,
                                                             bool keep_responded,
                                                             bool claimed_span,
                                                             bool http1) {
    if (!existing) {
        return;
    }

    const u32 cur = *(volatile u32 *)&existing->in_flight;

    if (existing->valid && trace_info_matches_owner(existing, owner_tp)) {
        // Only the current thread: another thread may be publishing a newer context.
        if (existing->owner_pid_tgid == bpf_get_current_pid_tgid()) {
            // A remote late traceparent changes the trace ID, but the
            // server span ID used for the release token stays the same.
            const obi_ctx_info_t *ctx = obi_ctx__get(existing->owner_pid_tgid);
            if (g_traces_ctx_v1_enabled && ctx &&
                bpf_memcmp(ctx->span_id, owner_tp->span_id, SPAN_ID_SIZE_BYTES) == 0 &&
                ((http1 && claimed_span) ||
                 bpf_memcmp(ctx->trace_id, owner_tp->trace_id, TRACE_ID_SIZE_BYTES) == 0)) {
                obi_ctx__del(existing->owner_pid_tgid);
            }
        }
        if (cur == 0) {
            finish_server_thread_trace(existing, keep_responded);
            return;
        }
        if (!claimed_span) {
            // A missing token can also mean a duplicate response to the
            // newest of two requests. Even a count of one may belong to
            // its sibling. Only a never-shared slot can retire this way.
            if (!existing->shared) {
                existing->response_sent = 1;
            }
            return;
        }
        if (cur == 0xffffffffU) {
            existing->valid = 0;
            return;
        }
    } else {
        if (!claimed_span || cur == 0 || cur == 0xffffffffU ||
            existing->req_type != k_event_type_http_request || owner_tp->ts < existing->tp.ts) {
            return;
        }
        // A valid entry counts only overlapping requests of its own trace.
        if (existing->valid && !same_trace_id(&existing->tp, owner_tp)) {
            return;
        }
    }

    (void)__sync_fetch_and_add(&existing->in_flight, (u32)-1);
    if (*(volatile u32 *)&existing->in_flight == 0 && existing->valid) {
        finish_server_thread_trace(existing, keep_responded);
    }
}

static __always_inline void release_server_thread_trace_by_key(const trace_key_t *t_key,
                                                               const tp_info_t *owner_tp,
                                                               bool keep_responded) {
    server_trace_span_key_t span_key = {0};
    server_trace_span_key_init(&span_key, t_key->p_key.pid, t_key->p_key.ns, owner_tp);
    // Decide which delete grants the release before removing either key.
    // An index miss can use the HTTP/1 token only because every responder
    // removes that token first. A duplicate after index deletion cannot win.
    const bool indexed = bpf_map_lookup_elem(&server_trace_spans, &span_key) != NULL;
    const bool token = bpf_map_delete_elem(&http1_server_claims, &span_key) == 0;
    tp_info_pid_t *existing = bpf_map_lookup_elem(&server_traces, t_key);
    const bool claimed = indexed ? bpf_map_delete_elem(&server_trace_spans, &span_key) == 0
                                 : token && existing && existing->shared;
    release_server_thread_trace_slot(existing, owner_tp, keep_responded, claimed, true);
}

static __always_inline http2_server_claims_t *http2_server_claims_for(u64 conn_id) {
    http2_server_claims_t *claims = bpf_map_lookup_elem(&http2_server_claims, &conn_id);
    if (claims) {
        return claims;
    }

    http2_server_claims_t *empty = http2_server_claims_init_mem();
    if (!empty) {
        return NULL;
    }
    bpf_memset(empty, 0, sizeof(*empty));
    bpf_map_update_elem(&http2_server_claims, &conn_id, empty, BPF_NOEXIST);
    return bpf_map_lookup_elem(&http2_server_claims, &conn_id);
}

static __always_inline bool same_trace_key(const trace_key_t *a, const trace_key_t *b) {
    return bpf_memcmp(a, b, sizeof(*a)) == 0;
}

static __always_inline void untrack_http2_server_claim(http2_server_claims_t *claims,
                                                       const trace_key_t *t_key,
                                                       const tp_info_t *owner_tp) {
    for (u8 i = 0; i < k_http2_claim_threads; i++) {
        http2_thread_claims_t *thread = &claims->threads[i];
        if (thread->count && owner_tp->ts >= thread->first_ts &&
            same_trace_key(&thread->t_key, t_key)) {
            (void)__sync_fetch_and_add(&thread->count, (u32)-1);
            break;
        }
    }
}

static __always_inline void drain_http2_server_claims(u64 conn_id, http2_server_claims_t *claims) {
    if (*(volatile u32 *)&claims->releasing ||
        bpf_map_delete_elem(&http2_close_tokens, &conn_id) != 0) {
        return;
    }
    for (u8 i = 0; i < k_http2_claim_threads; i++) {
        http2_thread_claims_t *thread = &claims->threads[i];
        u32 count = *(volatile u32 *)&thread->count;
        if (!count) {
            continue;
        }
        tp_info_pid_t *existing = bpf_map_lookup_elem(&server_traces, &thread->t_key);
        if (!existing || existing->req_type != k_event_type_http_request ||
            existing->tp.ts != thread->first_ts) {
            continue;
        }
        const u32 cur = *(volatile u32 *)&existing->in_flight;
        if (cur == 0 || cur == 0xffffffffU) {
            continue;
        }
        if (count > cur) {
            count = cur;
        }
        (void)__sync_fetch_and_add(&existing->in_flight, -count);
        if (*(volatile u32 *)&existing->in_flight == 0) {
            existing->valid = 0;
            if (existing->owner_pid_tgid == bpf_get_current_pid_tgid()) {
                obi_ctx__del_if_owner(existing->owner_pid_tgid, &existing->tp);
            }
        }
    }
}

// Count the claim a server stream just took in server_traces for its connection.
static __always_inline void add_http2_server_claim(u64 conn_id,
                                                   http2_server_claims_t *claims,
                                                   const trace_key_t *t_key,
                                                   const tp_info_pid_t *server_tp) {
    // Prefer this thread's active slot even if an earlier slot is free.
    u8 start = 0;
    for (u8 i = 0; i < k_http2_claim_threads; i++) {
        http2_thread_claims_t *thread = &claims->threads[i];
        if (thread->count && same_trace_key(&thread->t_key, t_key)) {
            start = i;
            break;
        }
    }

    // Reserve before checking for reuse. A concurrent writer may already
    // have set the key but not yet incremented the count. Try the next slot
    // on contention without spinning or requiring BPF atomic fetch.
    const u32 token = 1;
    for (u8 i = 0; i < k_http2_claim_threads; i++) {
        const u8 index = (start + i) % k_http2_claim_threads;
        http2_thread_claims_t *slot = &claims->threads[index];
        // Avoid blocking the owner of an unrelated active slot.
        if (slot->count && !same_trace_key(&slot->t_key, t_key)) {
            continue;
        }
        const http2_claim_slot_t key = {.conn_id = conn_id, .index = index};
        if (bpf_map_update_elem(&http2_claim_slots, &key, &token, BPF_NOEXIST) != 0) {
            continue;
        }
        if (!*(volatile u32 *)&slot->count || same_trace_key(&slot->t_key, t_key)) {
            if (!slot->count || slot->first_ts != server_tp->tp.ts) {
                slot->count = 0;
                slot->t_key = *t_key;
                slot->first_ts = server_tp->tp.ts;
            }
            (void)__sync_fetch_and_add(&slot->count, 1);
            bpf_map_delete_elem(&http2_claim_slots, &key);
            return;
        }
        bpf_map_delete_elem(&http2_claim_slots, &key);
    }
}

static __always_inline void track_http2_server_claim(const pid_connection_info_t *pid_conn,
                                                     u64 conn_id,
                                                     const pid_info_t *pid,
                                                     const tp_info_t *owner_tp) {
    if (!conn_id) {
        return;
    }

    server_trace_span_key_t span_key = {0};
    server_trace_span_key_init(&span_key, pid->user_pid, pid->ns, owner_tp);
    const trace_key_t *t_key = bpf_map_lookup_elem(&server_trace_spans, &span_key);
    if (!t_key) {
        return;
    }
    tp_info_pid_t *server_tp = bpf_map_lookup_elem(&server_traces, t_key);
    if (!server_tp) {
        return;
    }
    http2_server_claims_t *claims = http2_server_claims_for(conn_id);
    if (!claims) {
        return;
    }

    // Pin the registration against close before rechecking the connection.
    // Close may already have removed it before the first claim was visible.
    (void)__sync_fetch_and_add(&claims->releasing, 1);
    const http2_conn_info_data_t *conn = bpf_map_lookup_elem(&ongoing_http2_connections, pid_conn);
    if (conn && conn->id == conn_id && !*(volatile u32 *)&claims->closed) {
        add_http2_server_claim(conn_id, claims, t_key, server_tp);
    } else if (bpf_map_delete_elem(&server_trace_spans, &span_key) == 0) {
        release_server_thread_trace_slot(server_tp, owner_tp, false, true, false);
    }
    (void)__sync_fetch_and_add(&claims->releasing, (u32)-1);
    if (*(volatile u32 *)&claims->closed) {
        drain_http2_server_claims(conn_id, claims);
    }
}

// Streams still open when the connection closes never see a response or a reset.
static __always_inline void close_http2_connection(const pid_connection_info_t *pid_conn) {
    const http2_conn_info_data_t *conn = bpf_map_lookup_elem(&ongoing_http2_connections, pid_conn);
    if (!conn) {
        return;
    }
    const u64 conn_id = conn->id;
    if (bpf_map_delete_elem(&ongoing_http2_connections, pid_conn) != 0) {
        return;
    }

    http2_server_claims_t *claims = bpf_map_lookup_elem(&http2_server_claims, &conn_id);
    if (!claims || claims->closed) {
        return;
    }
    const u32 token = 1;
    if (bpf_map_update_elem(&http2_close_tokens, &conn_id, &token, BPF_NOEXIST) != 0) {
        return;
    }
    // Pair with the responder's increment before checking closed. Use only
    // non-fetching XADD so kernels without BPF atomic fetch can load this.
    (void)__sync_fetch_and_add(&claims->closed, 1);
    drain_http2_server_claims(conn_id, claims);
}

static __always_inline void release_http2_server_thread_trace(const pid_connection_info_t *pid_conn,
                                                              u64 conn_id,
                                                              const pid_info_t *pid,
                                                              const tp_info_t *owner_tp,
                                                              bool keep_responded) {
    server_trace_span_key_t span_key = {0};
    server_trace_span_key_init(&span_key, pid->user_pid, pid->ns, owner_tp);
    const trace_key_t *saved_key = bpf_map_lookup_elem(&server_trace_spans, &span_key);
    if (saved_key) {
        const trace_key_t owner_key = *saved_key;
        http2_server_claims_t *claims = bpf_map_lookup_elem(&http2_server_claims, &conn_id);
        if (claims) {
            (void)__sync_fetch_and_add(&claims->releasing, 1);
        }
        // A close may already have drained this stream before the claims
        // record was evicted. Check the connection generation on a miss.
        bool open = !conn_id;
        if (claims) {
            open = !*(volatile u32 *)&claims->closed;
        } else if (conn_id) {
            const http2_conn_info_data_t *conn =
                bpf_map_lookup_elem(&ongoing_http2_connections, pid_conn);
            open = conn && conn->id == conn_id;
        }
        if (bpf_map_delete_elem(&server_trace_spans, &span_key) == 0 && open) {
            if (claims) {
                untrack_http2_server_claim(claims, &owner_key, owner_tp);
            }
            tp_info_pid_t *existing = bpf_map_lookup_elem(&server_traces, &owner_key);
            release_server_thread_trace_slot(existing, owner_tp, keep_responded, true, false);
        }
        if (claims) {
            (void)__sync_fetch_and_add(&claims->releasing, (u32)-1);
            if (*(volatile u32 *)&claims->closed) {
                drain_http2_server_claims(conn_id, claims);
            }
        }
        return;
    }

    trace_key_t cur_key = {0};
    task_tid(&cur_key.p_key);
    java_vt_translate_tid(&cur_key.p_key);
    cur_key.extra_id = extra_runtime_id();
    tp_info_pid_t *existing = bpf_map_lookup_elem(&server_traces, &cur_key);
    release_server_thread_trace_slot(existing, owner_tp, keep_responded, false, false);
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
