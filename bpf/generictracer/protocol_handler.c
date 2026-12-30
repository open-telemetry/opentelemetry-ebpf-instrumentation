// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build obi_bpf_ignore

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>
#include <bpfcore/bpf_tracing.h>

#include <common/preempt_guard.h>
#include <common/protocol_http2_helpers.h>
#include <common/sampling.h>
#include <common/tc_common.h>

#include <generictracer/protocol_aerospike.h>
#include <generictracer/protocol_http.h>
#include <generictracer/protocol_http2.h>
#include <generictracer/protocol_kafka.h>
#include <generictracer/protocol_mysql.h>
#include <generictracer/protocol_postgres.h>
#include <generictracer/protocol_sunrpc.h>
#include <generictracer/protocol_tcp.h>

#include <logger/bpf_dbg.h>

// The bpf_loop scan follows a request's headers across its buffers. Where it
// runs, it replaces looking for a traceparent at the start of each buffer.
static __always_inline bool http1_header_scan_enabled(const call_protocol_args_t *args,
                                                      bool use_bpf_loop) {
    return use_bpf_loop && g_bpf_loop_enabled && g_bpf_traceparent_enabled &&
           capture_header_buffer && args->protocols.http;
}

static __always_inline int handle_buf_with_args(void *ctx, bool use_bpf_loop) {
    call_protocol_args_t *args = protocol_args();
    if (!args) {
        return 0;
    }

    if (g_bpf_java_http1_enabled && args->protocols.http && args->ssl &&
        args->direction == TCP_SEND) {
        http_info_t *writing = bpf_map_lookup_elem(&ongoing_http, &args->pid_conn);
        if (writing && writing->type == k_event_type_http_client &&
            writing->java_http1_request_id && still_reading(writing) &&
            !java_http1_request_id(&args->pid_conn)) {
            // An active Java write scope owns these bytes before any protocol sniffing.
            return append_http1_request_buffer(ctx, args, writing);
        }
    }

    if (http1_header_scan_enabled(args, use_bpf_loop)) {
        http1_header_scan_t *scan = bpf_map_lookup_elem(&http1_header_scans, &args->pid_conn);
        http_info_t *info = scan ? bpf_map_lookup_elem(&ongoing_http, &args->pid_conn) : NULL;
        if (info && !info->submitted && still_reading(info) &&
            !http_response_direction(info, args->direction) && info->ssl == args->ssl) {
            if (continue_http1_header_scan(args, scan)) {
                // Adopting it runs in its own program, so the verifier explores it
                // apart from the header scan.
                preempt_guarded_tail_call_static(ctx, &jump_table, k_tail_protocol_http_inherit_tp);
                bpf_d_printk("tailcall failed [%s]", __FUNCTION__);
                bpf_map_delete_elem(&http1_header_scans, &args->pid_conn);
            }
            return append_http1_request_buffer(ctx, args, info);
        }
    }

    bpf_dbg_printk("=== kprobe buf=[%s], pid=%d, len=%d ===",
                   args->small_buf,
                   args->pid_conn.pid,
                   args->bytes_len);

    job_fetch_see_buffer(&args->pid_conn, args->lw_thread);

    if (args->protocols.http && is_http(args->small_buf, MIN_HTTP_SIZE, &args->packet_type)) {
        preempt_guarded_tail_call(ctx, &jump_table, k_tail_protocol_http);
    } else if ((args->protocol_type != k_protocol_type_http) &&
               (is_http2_or_grpc(args->small_buf, MIN_HTTP2_SIZE) ||
                (!already_tracked_http2(&args->pid_conn) &&
                 looks_like_http2_frames(args->u_buf, args->bytes_len)))) {
        // check after the main if condition to avoid sending the undesired http2 to the tcp parsers
        if (!args->protocols.http2) {
            return 0;
        }
        bpf_dbg_printk("Found HTTP2 or gRPC connection");
        http2_conn_info_data_t data = {
            .id = 0,
            .flags = http2_conn_flag_new,
        };
        data.id = uniqueHTTP2ConnId(&args->pid_conn);
        if (args->ssl) {
            data.flags |= http2_conn_flag_ssl;
        }
        bpf_map_update_elem(&ongoing_http2_connections, &args->pid_conn, &data, BPF_ANY);
        // an earlier connection with the same address and port may have left a cut frame
        bpf_map_delete_elem(&h2_cut_frames, &args->pid_conn);
        skip_http2_preface(args);
    }

    http2_conn_info_data_t *h2g = bpf_map_lookup_elem(&ongoing_http2_connections, &args->pid_conn);
    if (h2g && (http2_flag_ssl(h2g->flags) == args->ssl)) {
        // check after the main if condition to avoid sending the undesired http2 to the tcp parsers
        if (!args->protocols.http2) {
            return 0;
        }
        start_http2_frames(ctx, args);
    } else if (args->protocols.tcp && is_mysql(&args->pid_conn.conn,
                                               (const unsigned char *)args->u_buf,
                                               args->bytes_len,
                                               &args->protocol_type)) {
        bpf_dbg_printk("Found mysql connection");
        preempt_guarded_tail_call(ctx, &jump_table, k_tail_protocol_tcp);
    } else if (args->protocols.tcp && is_postgres(&args->pid_conn.conn,
                                                  (const unsigned char *)args->u_buf,
                                                  args->bytes_len,
                                                  &args->protocol_type)) {
        bpf_dbg_printk("Found postgres connection");
        preempt_guarded_tail_call(ctx, &jump_table, k_tail_protocol_tcp);
    } else if (args->protocols.tcp && is_mssql(&args->pid_conn.conn,
                                               (const unsigned char *)args->u_buf,
                                               args->bytes_len,
                                               &args->protocol_type)) {
        bpf_dbg_printk("Found mssql connection");
        preempt_guarded_tail_call(ctx, &jump_table, k_tail_protocol_tcp);
    } else if (args->protocols.tcp && is_kafka(&args->pid_conn.conn,
                                               (const unsigned char *)args->u_buf,
                                               args->bytes_len,
                                               &args->protocol_type,
                                               args->direction)) {
        bpf_dbg_printk("Found kafka connection");
        preempt_guarded_tail_call(ctx, &jump_table, k_tail_protocol_tcp);
    } else if (args->protocols.tcp && is_sunrpc(&args->pid_conn.conn,
                                                (const unsigned char *)args->u_buf,
                                                args->bytes_len,
                                                &args->protocol_type)) {
        bpf_dbg_printk("Found SunRPC connection");
        preempt_guarded_tail_call(ctx, &jump_table, k_tail_protocol_tcp);
    } else if (args->protocols.tcp && is_aerospike(&args->pid_conn.conn,
                                                   (const unsigned char *)args->u_buf,
                                                   args->bytes_len,
                                                   &args->protocol_type)) {
        bpf_dbg_printk("Found Aerospike connection");
        preempt_guarded_tail_call(ctx, &jump_table, k_tail_protocol_tcp);
    } else { // large request tracking and generic TCP
        http_info_t *info = bpf_map_lookup_elem(&ongoing_http, &args->pid_conn);

        bpf_d_printk("http_info=%llx, submitted=%d, still_reading=%d",
                     info,
                     (info) ? info->submitted : 0,
                     (info) ? still_reading(info) : 0);

        if (args->protocols.http && info && !info->submitted) {
            if (info->ssl && !args->ssl) {
                return 0;
            }

            const u8 reading = still_reading(info);
            const u8 responding = still_responding(info);
            const u8 unread = response_unread(info);
            // Still reading checks if we are processing buffers of a HTTP request
            // that has started, but we haven't seen a response yet.
            if (reading || responding || unread) {
                // Packets are split into chunks if OBI injected the Traceparent
                // Make sure you look for split packets containing the real Traceparent.
                // Essentially, when a packet is extended by our sock_msg program and
                // passed down another service, the receiving side may reassemble the
                // packets into one buffer or not. If they are reassembled, then the
                // call to preempt_guarded_tail_call(ctx, &jump_table, k_tail_protocol_http); will
                // scan for the incoming 'Traceparent' header. If they are not reassembled
                // we'll see something like this:
                // [before the injected header],[70 bytes for 'Traceparent...'],[the rest].
                if (reading && !http1_header_scan_enabled(args, use_bpf_loop) &&
                    is_traceparent(args->small_buf)) {
                    unsigned char *buf = (unsigned char *)tp_char_buf_mem();
                    if (buf) {
                        bpf_probe_read(buf, TP_SIZE, (unsigned char *)args->u_buf);
                        bpf_dbg_printk("Found traceparent buf=[%s]", buf);
                        unsigned char *t_id = extract_trace_id(buf);
                        unsigned char *s_id = extract_span_id(buf);
                        unsigned char *f_id = extract_flags(buf);

                        trace_key_t owner_key = {0};
                        tp_info_pid_t *owner = http_server_thread_trace(info, &owner_key);
                        const u64 owner_ctx_id = owner ? owner->owner_pid_tgid : 0;
                        const obi_ctx_info_t *owner_ctx =
                            owner_ctx_id ? obi_ctx__get(owner_ctx_id) : NULL;
                        const bool owner_holds_ctx = obi_ctx_matches_owner(owner_ctx, &info->tp);

                        decode_hex(info->tp.trace_id, t_id, TRACE_ID_CHAR_LEN);
                        decode_hex((unsigned char *)&info->tp.flags, f_id, FLAGS_CHAR_LEN);
                        decode_hex(info->tp.parent_id, s_id, SPAN_ID_CHAR_LEN);
                        sample_remote_child(&info->tp);

                        if (owner && owner->valid) {
                            owner->tp = info->tp;
                            set_trace_info_for_connection(
                                &args->pid_conn.conn, TRACE_TYPE_SERVER, owner);
                            if (owner_holds_ctx) {
                                obi_ctx__set(owner_ctx_id, &info->tp);
                            }
                        } else {
                            set_http1_connection_trace(args, info, TRACE_TYPE_SERVER);
                            bpf_dbg_printk("Didn't find existing trace, this might be a bug!");
                        }
                    }
                }

                // A buffer arriving in the response direction with no status line in it
                // is the response, unparsed. Counting it as more of the request would
                // leave the record indistinguishable from one still waiting, and the
                // next request on the connection would then destroy it unreported.
                const bool unparsed_response = unparsed_response_buffer(info, args->direction);

                u8 packet_type = PACKET_TYPE_REQUEST;
                if (responding || unparsed_response) {
                    packet_type = PACKET_TYPE_RESPONSE;
                }

                if (unparsed_response) {
                    const bool was_in_flight = still_reading(info);
                    note_unread_response(info, bpf_ktime_get_ns());
                    info->resp_len += args->bytes_len;
                    if (was_in_flight && info->type == k_event_type_http_request) {
                        rust_end_server_span(&info->tp);
                        mark_http_server_thread_trace_response_sent(info);
                    }
                } else if (reading) {
                    info->len += args->bytes_len;
                } else if (responding) {
                    info->end_monotime_ns = bpf_ktime_get_ns();
                    bpf_d_printk("bytes_len=%d, new_bytes=%d", info->resp_len, args->bytes_len);
                    info->resp_len += args->bytes_len;
                }

                http_send_large_buffer(ctx,
                                       info,
                                       &args->pid_conn,
                                       (void *)args->u_buf,
                                       args->bytes_len,
                                       packet_type,
                                       args->direction,
                                       k_large_buf_action_append);
            }
        } else if (args->protocols.tcp && !info) {
            // SSL requests will see both TCP traffic and text traffic, ignore the TCP if
            // we are processing SSL request. HTTP2 is already checked in handle_buf_with_connection.
            preempt_guarded_tail_call(ctx, &jump_table, k_tail_protocol_tcp);
        }
    }

    return 0;
}

// k_tail_handle_buf_with_args
SEC("kprobe")
int GUARDED_PROG(obi_handle_buf_with_args, void *, ctx) {
    return handle_buf_with_args(ctx, true);
}

// k_tail_handle_buf_with_args but for kernels < 5.17
SEC("kprobe")
int GUARDED_PROG(obi_handle_buf_with_args_legacy, void *, ctx) {
    return handle_buf_with_args(ctx, false);
}
