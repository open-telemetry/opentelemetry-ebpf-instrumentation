// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

#include <common/common.h>
#include <common/connection_info.h>
#include <common/http_types.h>
#include <common/large_buffers.h>
#include <common/lw_thread.h>
#include <common/preempt_guard.h>
#include <common/protocol_defs.h>
#include <common/ringbuf.h>
#include <common/sampling.h>
#include <common/trace_helpers.h>
#include <common/trace_lifecycle.h>
#include <common/trace_parent.h>

#include <maps/ongoing_tcp_req.h>
#include <maps/tp_info_mem.h>

#include <generictracer/failed_connect.h>
#include <generictracer/job_fetch.h>
#include <generictracer/k_tracer_tailcall.h>
#include <generictracer/protocol_common.h>
#include <generictracer/tcp_capture.h>

#include <generictracer/maps/tcp_req_mem.h>

#include <logger/bpf_dbg.h>

static __always_inline bool tcp_should_capture_mongo_legacy(const call_protocol_args_t *args) {
    // A continuation may begin inside a frame, so preserve its TCP capture path.
    const tcp_req_t *mongo = bpf_map_lookup_elem(&ongoing_tcp_req, &args->pid_conn);
    const bool continuing =
        mongo && mongo->mongo_legacy && mongo->ssl == args->ssl &&
        mongo_request_opcode(args->small_buf, args->bytes_len) != k_mongo_op_msg;
    return continuing || mongo_legacy_request(args->small_buf, args->bytes_len);
}

static __always_inline void set_tcp_trace_info(u32 type,
                                               connection_info_t *conn,
                                               lw_thread_t lw_thread,
                                               tp_info_t *tp,
                                               u32 pid,
                                               u8 ssl,
                                               u16 orig_dport) {
    tp_info_pid_t *tp_p = (tp_info_pid_t *)tp_info_mem();

    if (!tp_p) {
        return;
    }

    if (g_bpf_debug) {
        unsigned char tp_buf[TP_MAX_VAL_LENGTH];
        make_tp_string(tp_buf, tp);
        bpf_d_printk("tp_buf=[%s] [%s]", tp_buf, __FUNCTION__);
    }

    tp_p->tp = *tp;
    tp_p->valid = 1;
    tp_p->pid = pid; // used for avoiding finding stale server requests with client port reuse
    tp_p->req_type = k_event_type_tcp_request;

    set_trace_info_for_connection(conn, type, tp_p);
    dbg_print_http_connection_info(conn);

    server_or_client_trace(type, conn, lw_thread, tp_p, ssl, orig_dport, 0, BPF_ANY);
}

static __always_inline void tcp_get_client_trace_info(tcp_req_t *req,
                                                      const pid_connection_info_t *pid_conn,
                                                      lw_thread_t lw_thread,
                                                      u16 orig_dport) {
    const u8 found = find_trace_for_client_request(pid_conn, orig_dport, lw_thread, &req->tp);
    bpf_dbg_printk("Looking up client trace info, found=%d", found);
    req->parent_status = found;
    if (found) {
        urand_bytes(req->tp.span_id, SPAN_ID_SIZE_BYTES);
    } else {
        init_new_trace(&req->tp);
    }
}

static __always_inline void tcp_get_or_set_trace_info(tcp_req_t *req,
                                                      pid_connection_info_t *pid_conn,
                                                      lw_thread_t lw_thread,
                                                      u8 ssl,
                                                      u16 orig_dport) {
    if (req->direction == TCP_SEND) { // Client
        tcp_get_client_trace_info(req, pid_conn, lw_thread, orig_dport);

        set_tcp_trace_info(TRACE_TYPE_CLIENT,
                           &pid_conn->conn,
                           lw_thread,
                           &req->tp,
                           pid_conn->pid,
                           ssl,
                           orig_dport);
    } else { // Server
        const u8 found =
            find_trace_for_server_request(&pid_conn->conn, &req->tp, k_event_type_tcp_request);
        bpf_dbg_printk("Looking up server trace info, found=%d", found);
        if (found) {
            urand_bytes(req->tp.span_id, SPAN_ID_SIZE_BYTES);
            sample_remote_child(&req->tp);
        } else {
            init_new_trace(&req->tp);
        }
        set_tcp_trace_info(TRACE_TYPE_SERVER,
                           &pid_conn->conn,
                           lw_thread,
                           &req->tp,
                           pid_conn->pid,
                           ssl,
                           orig_dport);
    }
}

static __always_inline void finish_ongoing_tcp_req(pid_connection_info_t *pid_conn,
                                                   tcp_req_t *existing_tcp) {
    if (!existing_tcp) {
        return;
    }

    if (existing_tcp->end_monotime_ns == 0 &&
        existing_tcp->protocol_type == k_protocol_type_unknown) {
        existing_tcp->end_monotime_ns = bpf_ktime_get_ns();
        existing_tcp->resp_len = 0;

        bpf_dbg_printk("Sending pending TCP trace on close: len=%d", existing_tcp->len);
        emit_tcp_request(existing_tcp, 0);
    }

    cleanup_trace_info(existing_tcp, pid_conn);
    bpf_map_delete_elem(&ongoing_tcp_req, pid_conn);
}

static __always_inline void failed_to_connect_event(pid_connection_info_t *pid_conn,
                                                    lw_thread_t lw_thread,
                                                    u16 orig_dport,
                                                    u64 connect_ts) {
    tcp_req_t *req = events_ringbuf_reserve(sizeof(tcp_req_t), 0);
    if (req) {
        pid_info_t pid = {};
        task_pid(&pid);
        const u64 event_ts = bpf_ktime_get_ns();
        const u64 extra_id = extra_runtime_id();
        init_failed_connect_tcp_req(
            req, pid_conn, orig_dport, connect_ts, event_ts, extra_id, &pid);

        bpf_dbg_printk("TCP connect failed event");

        // A failed socket has no future sends. Publish only the span, not
        // propagation state that another connection could inherit by port reuse.
        tcp_get_client_trace_info(req, pid_conn, lw_thread, orig_dport);
        bpf_ringbuf_submit(req, get_flags());
    }
}

// Unix sockets information is not a real connection info, we cannot tell the server or client
// other than with the directional flow of information at request creation time. Essentially,
// if we are just creating a new request and it's TCP_RECV direction then it's a server.
static __always_inline bool is_unix_sock_server(u8 direction, u16 orig_dport) {
    return (direction == TCP_RECV && orig_dport == 0);
}

static __always_inline void handle_unknown_tcp_connection(void *ctx, call_protocol_args_t *args) {
    pid_connection_info_t *pid_conn = &args->pid_conn;
    void *u_buf = (void *)args->u_buf;
    int bytes_len = args->bytes_len;
    const u8 direction = args->direction;
    const u16 orig_dport = args->orig_dport;
    const enum protocol_type protocol_type = args->protocol_type;
    tcp_req_t *existing = bpf_map_lookup_elem(&ongoing_tcp_req, pid_conn);
    // NOTE: this shouldn't happen, but the is_server value may be incorrect,
    // for example if an unrelated service is bound to the process port (like the metrics server)
    const u32 netns = task_netns();
    u64 previous_record = 0;
    args->mongo_legacy = false;
    if (existing) {
        if (existing->direction == direction && existing->end_monotime_ns != 0) {
            previous_record = existing->start_monotime_ns;
            args->mongo_legacy =
                existing->mongo_legacy &&
                mongo_request_opcode(args->small_buf, args->bytes_len) != k_mongo_op_msg;
            bpf_map_delete_elem(&ongoing_tcp_req, pid_conn);
            existing = 0;
        }
    }
    if (!existing) {
        // must check the local port: the peer port may also have a local
        // listener (docker-proxy), which would misclassify a client as a server
        const u16 local_port =
            pid_conn->conn.d_port == orig_dport ? pid_conn->conn.s_port : pid_conn->conn.d_port;
        // Determining the server information for unix sockets is only valid on request creation
        const bool is_server =
            is_listening(local_port, netns) || is_unix_sock_server(direction, orig_dport);
        if (direction == TCP_RECV) {
            cp_support_data_t *tk = bpf_map_lookup_elem(&cp_support_connect_info, pid_conn);
            if (tk && tk->real_client) {
                bpf_dbg_printk("Got receive as first operation for client connection, ignoring...");
                return;
            }
            connection_info_part_t client_part = {};
            populate_ephemeral_info(
                &client_part, &pid_conn->conn, orig_dport, pid_conn->pid, FD_CLIENT);
            fd_info_t *fd_info = fd_info_for_conn(&client_part);
            if (fd_info) {
                bpf_dbg_printk(
                    "Got receive as first operation for part client connection, ignoring...");
                return;
            }
            // pre-agent client connection: receive-first here is a spontaneous reply,
            // registering it would invert the request/response roles
            if (!is_server) {
                connection_info_part_t server_part = {};
                populate_ephemeral_info(
                    &server_part, &pid_conn->conn, orig_dport, pid_conn->pid, FD_SERVER);
                if (!fd_info_for_conn(&server_part)) {
                    bpf_dbg_printk("Got receive as first operation for stale client "
                                   "connection, ignoring...");
                    return;
                }
            }
        } else {
            connection_info_part_t server_part = {};
            populate_ephemeral_info(
                &server_part, &pid_conn->conn, orig_dport, pid_conn->pid, FD_SERVER);
            fd_info_t *fd_info = fd_info_for_conn(&server_part);
            if (fd_info) {
                bpf_dbg_printk(
                    "Got send as first operation for part server connection, ignoring...");
                return;
            }
        }

        tcp_req_t *req = tcp_req_mem();
        if (req) {
            __builtin_memset(req, 0, sizeof(*req));
            req->is_server = is_server;
            req->mongo_legacy =
                !is_server &&
                (args->mongo_legacy || mongo_legacy_request(args->small_buf, args->bytes_len));
            req->req_len = args->full_len;
            bpf_clamp_umax(bytes_len, k_tcp_max_len);
            req->flags = k_event_type_tcp_request;
            req->conn_info = pid_conn->conn;
            fixup_connection_info(&req->conn_info, direction, orig_dport);
            req->ssl = args->ssl;
            req->direction = direction;
            req->start_monotime_ns =
                args->tcp_send_start ? args->tcp_send_start : bpf_ktime_get_ns();
            req->end_monotime_ns = 0;
            req->resp_len = 0;
            req->len = bytes_len;
            req->event_source = event_source(args->lw_thread); // generic events generated from Go
            req->extra_id = extra_runtime_id();
            pid_key_t req_task = {0};
            task_tid(&req_task);
            java_vt_translate_tid(&req_task);
            req->task_tid = req_task.tid;
            req->protocol_type = protocol_type;
            task_pid(&req->pid);
            if (bytes_len > 0) {
                bpf_probe_read(req->buf, bytes_len, u_buf);
            }

            args->tcp_previous_record_ts = previous_record;
            req->tp.ts = bpf_ktime_get_ns();

            bpf_dbg_printk("TCP request start, direction=%d, ssl=%d, protocol=%d",
                           direction,
                           args->ssl,
                           protocol_type);

            // The trace context lookups run in their own program, so the verifier does
            // not explore them once per connection classification state above
            preempt_guarded_tail_call_static(ctx, &jump_table, k_tail_continue_protocol_tcp);
        }
    } else if (existing->direction == direction) {
        tcp_capture_append(existing, args);
        if (existing->mongo_legacy) {
            preempt_guarded_tail_call_static(ctx, &jump_table, k_tail_mongo_request);
        }
    } else {
        tcp_capture_response(existing, args);
    }
}

// k_tail_protocol_tcp
SEC("kprobe/tcp")
int GUARDED_PROG(obi_protocol_tcp, void *, ctx) {
    // it assumes that the actual protocol_args have been previously set
    // from another BPF function.
    // If that's not the case, the connection details might be empty.
    // If the same thread manages multiple connections at the same thread,
    // in principle we should be anyway safe as this is part of a
    // tail-call chain, so the current thread is currently inside the kernel
    // (or blocked waiting for the kernel to complete) before it can service another connection.
    call_protocol_args_t *args = protocol_args();

    if (!args) {
        return 0;
    }

    bpf_dbg_printk("=== kprobe/tcp len=%d, pid=%d, protocol_type=%d ===",
                   args->bytes_len,
                   args->pid_conn.pid,
                   args->protocol_type);

    handle_unknown_tcp_connection(ctx, args);

    return 0;
}

// k_tail_continue_protocol_tcp
SEC("kprobe/tcp")
int GUARDED_PROG(obi_continue_protocol_tcp, void *, ctx) {
    call_protocol_args_t *args = protocol_args();
    if (!args) {
        return 0;
    }

    // obi_protocol_tcp staged the new request here
    tcp_req_t *req = tcp_req_mem();
    if (!req) {
        return 0;
    }

    job_fetch_request(&args->pid_conn, req);

    tcp_get_or_set_trace_info(req, &args->pid_conn, args->lw_thread, args->ssl, args->orig_dport);

    tcp_capture_first(req, args);
    bpf_map_update_elem(&ongoing_tcp_req, &args->pid_conn, req, BPF_ANY);
    if (req->mongo_legacy) {
        preempt_guarded_tail_call_static(ctx, &jump_table, k_tail_mongo_request);
    }

    return 0;
}

// Publish legacy socket operations so userspace can assemble and correlate frames.
// Keep emission apart from TCP setup to bound verifier state exploration.
SEC("kprobe/mongo_request")
int GUARDED_PROG(obi_mongo_request, void *, ctx) {
    (void)ctx;
    call_protocol_args_t *args = protocol_args();
    if (!args) {
        return 0;
    }

    tcp_req_t *req = bpf_map_lookup_elem(&ongoing_tcp_req, &args->pid_conn);
    if (!req || !req->mongo_legacy || req->flags != k_event_type_tcp_multiplex ||
        req->end_monotime_ns) {
        return 0;
    }

    req->end_monotime_ns = bpf_ktime_get_ns();
    req->resp_len = 0;
    emit_tcp_request(req, 0);
    cleanup_trace_info(req, &args->pid_conn);
    return 0;
}
