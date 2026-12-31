// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "common/lw_thread.h"
#include <bpfcore/utils.h>

#include <common/event_defs.h>
#include <common/go_goroutine.h>
#include <common/runtime.h>
#include <common/rust_task.h>
#include <common/trace_helpers.h>
#include <common/trace_key.h>
#include <common/tracing.h>

#include <maps/cp_support_connect_info.h>
#include <maps/go_trace_map.h>
#include <maps/incoming_trace_map.h>
#include <maps/java_vt_threads.h>
#include <maps/outgoing_trace_map.h>
#include <maps/server_trace_spans.h>
#include <maps/server_traces.h>

#include <shared/obi_ctx.h>

static __always_inline bool trace_info_matches_owner(const tp_info_pid_t *existing,
                                                     const tp_info_t *owner_tp) {
    return existing &&
           bpf_memcmp(existing->tp.trace_id, owner_tp->trace_id, TRACE_ID_SIZE_BYTES) == 0 &&
           bpf_memcmp(existing->tp.span_id, owner_tp->span_id, SPAN_ID_SIZE_BYTES) == 0;
}

static __always_inline bool same_trace_id(const tp_info_t *a, const tp_info_t *b) {
    return bpf_memcmp(a->trace_id, b->trace_id, TRACE_ID_SIZE_BYTES) == 0;
}

static __always_inline bool obi_ctx_matches_owner(const obi_ctx_info_t *current,
                                                  const tp_info_t *owner_tp) {
    return current && bpf_memcmp(current->trace_id, owner_tp->trace_id, TRACE_ID_SIZE_BYTES) == 0 &&
           bpf_memcmp(current->span_id, owner_tp->span_id, SPAN_ID_SIZE_BYTES) == 0;
}

static __always_inline void obi_ctx__del_if_owner(const u64 pid_tgid, const tp_info_t *owner_tp) {
    if (!g_traces_ctx_v1_enabled || !pid_tgid) {
        return;
    }
    const obi_ctx_info_t *current = obi_ctx__get(pid_tgid);
    if (!owner_tp || obi_ctx_matches_owner(current, owner_tp)) {
        obi_ctx__del(pid_tgid);
    }
}

static __always_inline void
server_trace_span_key_init(server_trace_span_key_t *key, u32 pid, u32 ns, const tp_info_t *tp) {
    key->pid = pid;
    key->ns = ns;
    __builtin_memcpy(key->span_id, tp->span_id, SPAN_ID_SIZE_BYTES);
}

static __always_inline void
track_server_span(const trace_key_t *key, const tp_info_t *tp, u32 stream_id) {
    server_trace_span_key_t span_key = {0};
    server_trace_span_key_init(&span_key, key->p_key.pid, key->p_key.ns, tp);
    if (!stream_id) {
        const u8 token = 1;
        bpf_map_update_elem(&http1_server_claims, &span_key, &token, BPF_ANY);
    }
    bpf_map_update_elem(&server_trace_spans, &span_key, key, BPF_ANY);
}

static __always_inline bool server_trace_entry_stale(const tp_info_pid_t *existing, u64 now_ns) {
    const u64 ref_ts = existing->last_ts > existing->tp.ts ? existing->last_ts : existing->tp.ts;
    return max_transaction_time != 0 && now_ns > ref_ts && (now_ns - ref_ts) > max_transaction_time;
}

static __always_inline bool server_trace_http_active(const tp_info_pid_t *existing,
                                                     const tp_info_t *incoming_tp) {
    if (!existing || existing->req_type != k_event_type_http_request) {
        return false;
    }
    if (server_trace_entry_stale(existing, incoming_tp->ts)) {
        return false;
    }
    if (existing->valid && !existing->shared) {
        return !existing->response_sent;
    }
    return existing->in_flight > 0;
}

static __always_inline void delete_server_trace(pid_connection_info_t *pid_conn,
                                                trace_key_t *t_key,
                                                const tp_info_t *owner_tp) {
    const tp_info_pid_t *conn_tp = trace_info_for_connection(&pid_conn->conn, TRACE_TYPE_SERVER);
    if (!owner_tp || trace_info_matches_owner(conn_tp, owner_tp)) {
        delete_trace_info_for_connection(&pid_conn->conn, TRACE_TYPE_SERVER);
    }

    const tp_info_pid_t *server_tp = bpf_map_lookup_elem(&server_traces, t_key);
    if (!owner_tp || trace_info_matches_owner(server_tp, owner_tp)) {
        int res = bpf_map_delete_elem(&server_traces, t_key);
        (void)res;
        bpf_dbg_printk("Deleting server span for id=%llx, pid=%d, ns=%x",
                       bpf_get_current_pid_tgid(),
                       t_key->p_key.pid,
                       t_key->p_key.ns);
        bpf_dbg_printk("Deleting server span for res=%d", res);
    }

    if (!(t_key->p_key.tid & JAVA_VT_TID_FLAG)) {
        // Only the current thread: another thread may be publishing a newer context.
        obi_ctx__del_if_owner(bpf_get_current_pid_tgid(), owner_tp);
    }
}

// A client span ended: point the thread's context back at its parent server span
static __always_inline void obi_ctx__restore_server(const tp_info_t *client_tp) {
    if (!client_tp) {
        return;
    }
    const u64 id = bpf_get_current_pid_tgid();
    // only when the thread still points at this client span
    const obi_ctx_info_t *current = obi_ctx__get(id);
    if (!current || *(const u64 *)current->span_id != *(const u64 *)client_tp->span_id) {
        return;
    }
    // Task tracking is checked once here, so the parent comes from the thread state directly.
    // Threads that never polled a Tokio task restore their thread-keyed server span below.
    const rust_thread_state_t *thread = rust_task_context_enabled(id) ? rust_task_thread(id) : NULL;
    if (thread) {
        const tp_info_pid_t *parent = rust_thread_context(id, thread);
        if (parent && parent->valid &&
            *(const u64 *)parent->tp.span_id == *(const u64 *)client_tp->parent_id) {
            obi_ctx__set(id, &parent->tp);
        }
        return;
    }
    trace_key_t t_key = {0};
    task_tid(&t_key.p_key);
    if (java_vt_translate_tid(&t_key.p_key)) {
        return; // virtual thread requests do not use the thread context
    }
    t_key.extra_id = extra_runtime_id();
    tp_info_pid_t *server_tp = bpf_map_lookup_elem(&server_traces, &t_key);
    if (server_tp && server_tp->valid &&
        *(const u64 *)server_tp->tp.span_id == *(const u64 *)client_tp->parent_id) {
        obi_ctx__set(id, &server_tp->tp);
    }
}

static __always_inline void delete_client_trace_info(pid_connection_info_t *pid_conn) {
    const tp_info_pid_t *client_tp = trace_info_for_connection(&pid_conn->conn, TRACE_TYPE_CLIENT);
    if (client_tp) {
        obi_ctx__restore_server(&client_tp->tp);
    }

    delete_trace_info_for_connection(&pid_conn->conn, TRACE_TYPE_CLIENT);

    egress_key_t e_key = {
        .d_port = pid_conn->conn.d_port,
        .s_port = pid_conn->conn.s_port,
    };
    sort_egress_key(&e_key);
    bpf_map_delete_elem(&outgoing_trace_map, &e_key);
    bpf_map_delete_elem(&cp_support_connect_info, pid_conn);
}

static __always_inline u8 find_trace_for_server_request(pid_connection_info_t *pid_conn,
                                                        tp_info_t *tp,
                                                        const u8 type,
                                                        const bool self_ref) {
    connection_info_t *conn = &pid_conn->conn;
    u8 found_tp = 0;
    connection_info_t sorted_conn = *conn;
    sort_connection_info(&sorted_conn);
    tp_info_pid_t *existing_tp = bpf_map_lookup_elem(&incoming_trace_map, &sorted_conn);
    if (existing_tp) {
        found_tp = 1;
        bpf_dbg_printk("Found incoming (TCP/IP) tp for server request");
        __builtin_memcpy(tp->trace_id, existing_tp->tp.trace_id, sizeof(tp->trace_id));
        __builtin_memcpy(tp->parent_id, existing_tp->tp.span_id, sizeof(tp->parent_id));
        tp->flags = existing_tp->tp.flags;
        bpf_map_delete_elem(&incoming_trace_map, &sorted_conn);
    } else {
        bpf_dbg_printk("Looking up tracemap for");
        dbg_print_http_connection_info(conn);

        existing_tp = trace_info_for_connection(conn, TRACE_TYPE_CLIENT);

        bpf_dbg_printk("existing_tp=%llx", existing_tp);

        if (!disable_black_box_cp &&
            correlated_requests(tp, pid_conn->pid, self_ref, existing_tp)) {
            if (existing_tp->valid) {
                bpf_dbg_printk("Found existing correlated tp for server request");
                // Mark the client info as invalid (used), in case the client
                // request information is not cleaned up.
                if ((type == k_event_type_http_request &&
                     existing_tp->req_type == k_event_type_http_client) ||
                    (type == k_event_type_tcp_request &&
                     existing_tp->req_type == k_event_type_tcp_request)) {
                    found_tp = 1;
                    __builtin_memcpy(tp->trace_id, existing_tp->tp.trace_id, sizeof(tp->trace_id));
                    __builtin_memcpy(tp->parent_id, existing_tp->tp.span_id, sizeof(tp->parent_id));
                    tp->flags = existing_tp->tp.flags;
                    // We ensure that server requests match the client type, otherwise SSL
                    // can often be confused with TCP.
                    existing_tp->valid = 0;
                    set_trace_info_for_connection(conn, TRACE_TYPE_CLIENT, existing_tp);
                    bpf_dbg_printk("setting the client info as used");
                } else {
                    bpf_dbg_printk("incompatible trace info, not using the correlated tp, type=%d, "
                                   "other_type=%d",
                                   type,
                                   existing_tp->req_type);
                }
            } else {
                bpf_dbg_printk("the existing client tp was already used, ignoring");
            }
        }
    }

    return found_tp;
}

static __always_inline void server_or_client_trace(const u8 type,
                                                   connection_info_t *conn,
                                                   lw_thread_t lw_thread,
                                                   tp_info_pid_t *tp_p,
                                                   u8 ssl,
                                                   const u16 orig_dport,
                                                   u32 stream_id,
                                                   u64 map_update_flags) {

    const u64 id = bpf_get_current_pid_tgid();
    const u32 host_pid = pid_from_pid_tgid(id);

    if (type == k_event_type_http_request) {
        tp_p->shared = 0;
        tp_p->last_ts = tp_p->tp.ts;
        tp_p->response_sent = 0;
        tp_p->parent_status = 0;
        tp_p->in_flight = (tp_p->req_type == k_event_type_http_request) ? 1 : 0;
        __builtin_memset(tp_p->_pad, 0, sizeof(tp_p->_pad));

        trace_key_t t_key = {0};
        task_tid(&t_key.p_key);
        // Key the server trace by the mounted virtual thread's logical id,
        // if any: concurrent requests whose VTs read on the same carrier tid
        // would otherwise collide in the conflict branch below.
        const u8 vt_keyed = java_vt_translate_tid(&t_key.p_key);
        t_key.extra_id = extra_runtime_id();
        tp_p->owner_pid_tgid = vt_keyed ? 0 : id;

        connection_info_part_t conn_part = {};
        populate_ephemeral_info(&conn_part, conn, orig_dport, host_pid, FD_SERVER);

        bpf_dbg_printk("Saving connection server span for pid=%d, tid=%d, ephemeral_port=%d",
                       t_key.p_key.pid,
                       t_key.p_key.tid,
                       conn_part.port);

        bpf_map_update_elem(&server_traces_aux, &conn_part, tp_p, BPF_ANY);
        rust_set_context(id, tp_p);

        // If we have lightweight passed on (e.g. goroutine), store the traceparent information on it
        if (lw_thread != k_lw_thread_none) {
            bpf_d_printk("saving tp for lightweight thread=%llx", lw_thread);

            go_addr_key_t g_key = {};
            go_addr_key_from_id_and_pid(&g_key, (void *)lw_thread, host_pid);

            bpf_map_update_elem(&go_trace_map, &g_key, &tp_p->tp, BPF_ANY);
        }

        tp_info_pid_t *existing = bpf_map_lookup_elem(&server_traces, &t_key);
        if (server_trace_http_active(existing, &tp_p->tp)) {
            if (tp_p->req_type == k_event_type_http_request) {
                const u32 cur = *(volatile u32 *)&existing->in_flight;
                if (cur || (!existing->last_ts && existing->valid && !existing->response_sent)) {
                    if (cur < 0xffffffffU) {
                        // Reserve before publishing. Only this thread admits requests.
                        // A count of one after XADD means the previous generation
                        // drained while we were joining it. Publish a fresh map value
                        // so a pending finalizer can only update the old one.
                        existing->shared = 1;
                        (void)__sync_fetch_and_add(&existing->in_flight, cur ? 1U : 2U);
                        if (*(volatile u32 *)&existing->in_flight == 1) {
                            goto fresh;
                        }
                    }
                    // Overlapping requests of one trace can share a parent: any of
                    // their spans keeps the children in the right trace.
                    const bool same_trace = existing->valid && cur < 0xffffffffU &&
                                            same_trace_id(&existing->tp, &tp_p->tp);
                    if (!same_trace) {
                        existing->valid = 0;
                    }
                    if (cur < 0xffffffffU) {
                        if (tp_p->tp.ts > existing->last_ts) {
                            existing->last_ts = tp_p->tp.ts;
                        }
                        track_server_span(&t_key, &tp_p->tp, stream_id);
                    }
                    if (same_trace) {
                        // The newest request becomes the parent. Keep the first
                        // timestamp: it tells which claims belong to this entry.
                        const u64 first_ts = existing->tp.ts;
                        existing->tp = tp_p->tp;
                        existing->tp.ts = first_ts;
                        existing->response_sent = 0;
                        if (!vt_keyed) {
                            obi_ctx__set(id, &tp_p->tp);
                        }
                        return;
                    }
                    if (!vt_keyed) {
                        obi_ctx__del(id);
                    }
                    bpf_dbg_printk(
                        "Found conflicting thread server span, marking it invalid (in_flight=%u).",
                        existing->in_flight);
                    return;
                }
            } else {
                bpf_dbg_printk(
                    "Preserving active HTTP thread server span against non-HTTP request.");
                return;
            }
        }

    fresh:
        bpf_dbg_printk(
            "Saving thread server span for ns=%x, extra_id=%llx", t_key.p_key.ns, t_key.extra_id);
        bpf_map_update_elem(&server_traces, &t_key, tp_p, BPF_ANY);
        if (tp_p->req_type == k_event_type_http_request) {
            track_server_span(&t_key, &tp_p->tp, stream_id);
        }
        // traces_ctx_v1 stays keyed by the raw pid_tgid (external surface):
        // skip it for VT-handled requests, where a carrier-keyed entry would
        // attribute this context to whatever runs on the carrier next.
        if (!vt_keyed) {
            obi_ctx__set(id, &tp_p->tp);
        }
    } else {
        // Setup a pid, so that we can find it in TC.
        // We need the PID id to be able to query ongoing_http and update
        // the span id with the SEQ/ACK pair.
        tp_p->last_ts = 0;
        tp_p->owner_pid_tgid = 0;
        tp_p->pid = host_pid;
        tp_p->in_flight = 0;
        tp_p->response_sent = 0;
        __builtin_memset(tp_p->_pad, 0, sizeof(tp_p->_pad));
        egress_key_t e_key = {
            .d_port = conn->d_port,
            .s_port = conn->s_port,
            .stream_id = stream_id,
        };
        sort_egress_key(&e_key);

        if (ssl) {
            // Clone and mark it invalid for the purpose of storing it in the
            // outgoing_trace_map, if it's an SSL connection
            tp_info_pid_t tp_p_invalid = {0};
            __builtin_memcpy(&tp_p_invalid, tp_p, sizeof(tp_p_invalid));
            tp_p_invalid.valid = 0;
            bpf_map_update_elem(&outgoing_trace_map, &e_key, &tp_p_invalid, map_update_flags);
        } else {
            bpf_map_update_elem(&outgoing_trace_map, &e_key, tp_p, map_update_flags);
            if (!java_vt_mounted()) {
                obi_ctx__set(id, &tp_p->tp);
            }
        }
    }
}
