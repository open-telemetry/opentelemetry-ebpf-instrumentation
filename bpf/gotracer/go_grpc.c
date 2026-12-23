// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build obi_bpf_ignore

#include <bpfcore/utils.h>

#include <common/common.h>
#include <common/globals.h>
#include <common/go_grpc_client_conn.h>
#include <common/grpc_h2_owned_stream.h>
#include <common/h2_defs.h>
#include <common/preempt_guard.h>
#include <common/ringbuf.h>
#include <common/trace_helpers.h>

#include <maps/grpc_h2_owned_streams.h>
#include <maps/outgoing_trace_map.h>

#include <gotracer/go_common.h>
#include <gotracer/go_h2_continuation.h>
#include <gotracer/go_h2_write.h>
#include <gotracer/go_offsets.h>
#include <gotracer/go_str.h>

#include <gotracer/maps/grpc.h>

#include <gotracer/types/grpc.h>
#include <gotracer/types/stream_key.h>

#include <logger/bpf_dbg.h>

#include <pid/pid_helpers.h>

#include <gotracer/go_obi_ctx.h>

#define TRANSPORT_HTTP2 1
#define TRANSPORT_HANDLER 2

#define OPTIMISTIC_GRPC_ENCODED_HEADER_LEN                                                         \
    49 // 1 + 1 + 8 + 1 +~ 38 = type byte + hpack_len_as_byte("traceparent") + strlen(hpack("traceparent")) + len_as_byte(38) + hpack(generated tracepanent id)

enum { k_max_grpc_client_header_fields = 256 };
enum { k_grpc_status_ok = 0, k_grpc_status_unknown = 2 };

typedef struct grpc_client_headers {
    u32 stream_id;
    u32 _pad;
    go_slice_t fields;
} grpc_client_headers_t;

// grpc-go 1.56's headerFrame and current clientHeaders share this prefix.

static __always_inline bool grpc_header_name_is_traceparent(const unsigned char *name) {
    unsigned char mismatch = 0;

    mismatch |= (name[0] | 0x20) ^ 't';
    mismatch |= (name[1] | 0x20) ^ 'r';
    mismatch |= (name[2] | 0x20) ^ 'a';
    mismatch |= (name[3] | 0x20) ^ 'c';
    mismatch |= (name[4] | 0x20) ^ 'e';
    mismatch |= (name[5] | 0x20) ^ 'p';
    mismatch |= (name[6] | 0x20) ^ 'a';
    mismatch |= (name[7] | 0x20) ^ 'r';
    mismatch |= (name[8] | 0x20) ^ 'e';
    mismatch |= (name[9] | 0x20) ^ 'n';
    mismatch |= (name[10] | 0x20) ^ 't';

    return mismatch == 0;
}

static __always_inline bool grpc_client_headers_are_app_owned(const go_slice_t *fields) {
    if (fields->len <= 0) {
        return false;
    }

    // HPACK accounts at least 32 bytes per field. This covers every field that can fit
    // in grpc-go's planned 8 KiB default while keeping verifier work bounded. If the
    // slice is larger or unreadable, preserve application data instead of injecting.
    if (!fields->array || fields->len > k_max_grpc_client_header_fields) {
        return true;
    }

    for (u16 i = 0; i < k_max_grpc_client_header_fields; i++) {
        if (i >= fields->len) {
            break;
        }

        grpc_header_field_t field = {};
        if (bpf_probe_read_user(&field, sizeof(field), fields->array + (i * sizeof(field))) != 0) {
            return true;
        }
        if (field.key_len != W3C_KEY_LENGTH) {
            continue;
        }

        unsigned char name[W3C_KEY_LENGTH];
        if (bpf_probe_read_user(name, sizeof(name), field.key_ptr) != 0) {
            return true;
        }
        if (grpc_header_name_is_traceparent(name)) {
            return true;
        }
    }

    return false;
}

static __always_inline void
mark_grpc_app_owned_write(const go_addr_key_t *writer_key,
                          const grpc_h2_header_observation_t *observation) {
    bpf_map_update_elem(
        &grpc_app_owned_writes, writer_key, &observation->stream.stream_id, BPF_ANY);
    bpf_map_update_elem(
        &grpc_owned_writer_by_request, &observation->request_key, writer_key, BPF_ANY);
}

static __always_inline void
replace_grpc_h2_owned_stream(const grpc_h2_header_observation_t *observation) {
    if (!observation->stream.socket_cookie) {
        return;
    }

    grpc_h2_owned_stream_key_t *previous =
        bpf_map_lookup_elem(&grpc_owned_stream_by_request, &observation->request_key);
    if (previous && (previous->socket_cookie != observation->stream.socket_cookie ||
                     previous->pid != observation->stream.pid ||
                     previous->stream_id != observation->stream.stream_id)) {
        bpf_map_delete_elem(&grpc_h2_owned_streams, previous);
    }
    if (bpf_map_update_elem(&grpc_h2_owned_streams, &observation->stream, &(u8){1}, BPF_ANY) == 0) {
        bpf_map_update_elem(&grpc_owned_stream_by_request,
                            &observation->request_key,
                            &observation->stream,
                            BPF_ANY);
    }
}

static __always_inline void grpc_server_conn_info(void *ctx, void *tr, connection_info_t *conn) {
    if (!tr || !conn) {
        return;
    }

    off_table_t *ot = get_offsets_table(ctx);
    void *conn_type = NULL;
    void *conn_ptr = NULL;
    void *conn_iface = (void *)(tr + go_offset_of(ot, (go_offset){.v = _grpc_st_conn_pos}));
    bpf_probe_read_user(&conn_type, sizeof(conn_type), conn_iface);
    bpf_probe_read_user(&conn_ptr, sizeof(conn_ptr), conn_iface + k_go_iface_data_offset);

    const u64 syscall_conn_type_addr =
        go_offset_of(ot, (go_offset){.v = _grpc_syscall_conn_type_addr});
    if (syscall_conn_type_addr && conn_type == (void *)syscall_conn_type_addr) {
        conn_iface = conn_ptr;
        conn_type = NULL;
        conn_ptr = NULL;
        bpf_probe_read_user(&conn_type, sizeof(conn_type), conn_iface);
        bpf_probe_read_user(&conn_ptr, sizeof(conn_ptr), conn_iface + k_go_iface_data_offset);
    }

    const u64 tls_conn_type_addr = go_offset_of(ot, (go_offset){.v = _tls_conn_type_addr});
    if (tls_conn_type_addr && conn_type == (void *)tls_conn_type_addr) {
        conn_iface = conn_ptr;
        conn_type = NULL;
        conn_ptr = NULL;
        bpf_probe_read_user(&conn_type, sizeof(conn_type), conn_iface);
        bpf_probe_read_user(&conn_ptr, sizeof(conn_ptr), conn_iface + k_go_iface_data_offset);
    }

    if (conn_ptr) {
        get_conn_info(ctx, conn_ptr, conn);
    }
}

SEC("uprobe/server_handleStream")
int GUARDED_PROG(obi_uprobe_server_handleStream, struct pt_regs *, ctx) {
    bpf_dbg_printk("=== uprobe/server_handleStream ===");
    void *goroutine_addr = GOROUTINE_PTR(ctx);
    bpf_dbg_printk("goroutine_addr=%lx", goroutine_addr);
    go_addr_key_t g_key = {};
    go_addr_key_from_id(&g_key, goroutine_addr);

    void *stream_ptr = GO_PARAM4(ctx);
    void *stream_stream_ptr = stream_ptr;
    off_table_t *ot = get_offsets_table(ctx);

    u64 st_offset = go_offset_of(ot, (go_offset){.v = _grpc_stream_st_ptr_pos});

    const u64 new_handle_stream = go_offset_of(ot, (go_offset){.v = _grpc_one_six_nine});
    const u64 reduce_pointers_stream = go_offset_of(ot, (go_offset){.v = _grpc_one_seven_seven});
    bpf_dbg_printk("stream_ptr=%llx, new_handle_stream=%d, reduce_pointers_stream=%d",
                   stream_ptr,
                   new_handle_stream,
                   reduce_pointers_stream);
    if (new_handle_stream == 1 && reduce_pointers_stream != 1) {
        // Read the embedded object ptr
        bpf_probe_read(
            &stream_stream_ptr,
            sizeof(stream_stream_ptr),
            (void *)(stream_ptr + go_offset_of(ot, (go_offset){.v = _grpc_server_stream_stream})));

        bpf_dbg_printk("new stream pointer, stream_stream_ptr=%llx", stream_stream_ptr);
        if (!stream_stream_ptr) {
            bpf_dbg_printk("Error loading embedded server stream pointer from stream_ptr: %llx",
                           stream_ptr);
            return 0;
        }
        st_offset = go_offset_of(ot, (go_offset){.v = _grpc_server_stream_st_ptr_pos});
    }

    grpc_srv_func_invocation_t invocation = {
        .start_monotime_ns = bpf_ktime_get_ns(),
        .stream = (u64)stream_stream_ptr,
        .st = 0,
        .tp = {0},
    };

    if (stream_ptr) {
        void *st_ptr = 0;
        void *tp_ptr = 0;
        stream_key_t sk = {};
        // Read the embedded object ptr
        bpf_probe_read(&st_ptr, sizeof(st_ptr), (void *)(stream_ptr + st_offset + sizeof(void *)));

        bpf_dbg_printk("st_ptr=%llx", st_ptr);
        invocation.st = (u64)st_ptr;
        if (st_ptr) {
            u32 stream_id = 0;
            bpf_probe_read(
                &stream_id,
                sizeof(stream_id),
                (void *)(stream_stream_ptr +
                         go_offset_of(ot, (go_offset){.v = _grpc_transport_stream_id_pos})));
            if (stream_id) {
                sk.conn_ptr = (u64)st_ptr;
                sk.stream_id = stream_id;
                tp_info_t *stream_tp = bpf_map_lookup_elem(&ongoing_grpc_server_stream_tps, &sk);
                if (stream_tp && valid_trace(stream_tp->trace_id)) {
                    tp_ptr = stream_tp;
                }
            }
        }

        server_trace_parent(goroutine_addr, &invocation.tp, tp_ptr);

        // server_trace_parent reads tp_ptr, which points into this entry
        if (sk.stream_id) {
            bpf_map_delete_elem(&ongoing_grpc_server_stream_tps, &sk);
        }
    }

    if (bpf_map_update_elem(&ongoing_grpc_server_requests, &g_key, &invocation, BPF_ANY)) {
        bpf_dbg_printk("can't update grpc map element");
    }

    go_obi_ctx__begin(&g_key, k_obi_ctx_grpc_server, &invocation.tp, go_obi_ctx__stack_off(ctx));

    return 0;
}

// Handles finding the connection information for http2 servers in grpc
SEC("uprobe/http2Server_operateHeaders")
int GUARDED_PROG(obi_uprobe_http2Server_operateHeaders, struct pt_regs *, ctx) {
    void *goroutine_addr = GOROUTINE_PTR(ctx);
    void *tr = GO_PARAM1(ctx);
    void *frame = GO_PARAM2(ctx);
    off_table_t *ot = get_offsets_table(ctx);

    const u64 new_offset_version = go_offset_of(ot, (go_offset){.v = _grpc_one_six_zero});

    // After grpc version 1.60, they added extra context argument to the
    // function call, which adds two extra arguments.
    if (new_offset_version) {
        frame = GO_PARAM4(ctx);
    }

    bpf_dbg_printk("=== uprobe/http2Server_operateHeaders ===");
    bpf_dbg_printk("tr=%llx, goroutine_addr=%lx, new=%d", tr, goroutine_addr, new_offset_version);
    go_addr_key_t g_key = {};
    go_addr_key_from_id(&g_key, goroutine_addr);

    grpc_transports_t t = {
        .type = TRANSPORT_HTTP2,
        .conn = {0},
        .tp = {0},
    };

    grpc_server_conn_info(ctx, tr, &t.conn);
    process_meta_frame_headers(ctx, frame, &t.tp);

    bpf_map_update_elem(&ongoing_grpc_operate_headers, &g_key, &tr, BPF_ANY);
    bpf_map_update_elem(&ongoing_grpc_transports, &tr, &t, BPF_ANY);

    // Per-stream tp avoids last-writer-wins on the per-transport entry.
    // MetaHeadersFrame.HeadersFrame is *HeadersFrame at offset 0;
    // FrameHeader.StreamID is at offset 8 inside HeadersFrame.
    if (frame && valid_trace(t.tp.trace_id)) {
        void *headers_frame = NULL;
        bpf_probe_read(&headers_frame, sizeof(headers_frame), frame);
        if (headers_frame) {
            u32 stream_id = 0;
            bpf_probe_read(&stream_id, sizeof(stream_id), (unsigned char *)headers_frame + 8);
            if (stream_id) {
                stream_key_t k = {.conn_ptr = (u64)tr, .stream_id = stream_id};
                bpf_map_update_elem(&ongoing_grpc_server_stream_tps, &k, &t.tp, BPF_ANY);
            }
        }
    }

    return 0;
}

// Handles finding the connection information for grpc ServeHTTP
SEC("uprobe/serverHandlerTransport_HandleStreams")
int GUARDED_PROG(obi_uprobe_server_handler_transport_handle_streams, struct pt_regs *, ctx) {
    void *tr = GO_PARAM1(ctx);
    void *goroutine_addr = GOROUTINE_PTR(ctx);
    bpf_dbg_printk("=== uprobe/serverHandlerTransport_HandleStreams ===");
    bpf_dbg_printk("tr=%llx, goroutine_addr=%lx", tr, goroutine_addr);

    go_addr_key_t g_key = {};
    go_addr_key_from_id(&g_key, goroutine_addr);

    void *parent_go = (void *)find_parent_goroutine(&g_key);
    if (parent_go) {
        bpf_dbg_printk("found parent goroutine for transport handler, parent_go=%llx", parent_go);
        go_addr_key_t p_key = {};
        go_addr_key_from_id(&p_key, parent_go);
        http_server_connection_t *conn = bpf_map_lookup_elem(&ongoing_server_connections, &p_key);
        bpf_dbg_printk("conn=%llx", conn);
        if (conn) {
            grpc_transports_t t = {
                .type = TRANSPORT_HANDLER,
            };
            t.conn = conn->conn;

            bpf_map_update_elem(&ongoing_grpc_transports, &tr, &t, BPF_ANY);
        }
    }

    return 0;
}

SEC("uprobe/server_handleStream")
int GUARDED_PROG(obi_uprobe_server_handleStream_return, struct pt_regs *, ctx) {
    bpf_dbg_printk("=== uprobe/server_handleStream ===");

    void *goroutine_addr = GOROUTINE_PTR(ctx);
    off_table_t *ot = get_offsets_table(ctx);

    bpf_dbg_printk("goroutine_addr=%lx", goroutine_addr);
    go_addr_key_t g_key = {};
    go_addr_key_from_id(&g_key, goroutine_addr);

    grpc_srv_func_invocation_t *invocation =
        bpf_map_lookup_elem(&ongoing_grpc_server_requests, &g_key);
    if (invocation == NULL) {
        bpf_dbg_printk("can't read grpc invocation metadata");
        goto done;
    }

    u16 *status_ptr = bpf_map_lookup_elem(&ongoing_grpc_request_status, &g_key);
    u16 status = 0;
    if (status_ptr != NULL) {
        status = *status_ptr;
    } else {
        bpf_dbg_printk("can't read grpc invocation status");
    }

    void *stream_ptr = (void *)invocation->stream;
    void *st_ptr = (void *)invocation->st;
    const u64 grpc_stream_method_ptr_pos =
        go_offset_of(ot, (go_offset){.v = _grpc_stream_method_ptr_pos});
    bpf_dbg_printk("stream_ptr=%lx, st_ptr=%lx, grpc_stream_method_ptr_pos=%lx",
                   stream_ptr,
                   st_ptr,
                   grpc_stream_method_ptr_pos);

    http_request_trace_t *trace = events_ringbuf_reserve(sizeof(http_request_trace_t), 0);
    if (!trace) {
        bpf_dbg_printk("can't reserve space in the ringbuffer");
        goto done;
    }
    task_pid(&trace->pid);
    trace->type = k_event_type_grpc_request;
    trace->start_monotime_ns = invocation->start_monotime_ns;
    trace->status = status;
    trace->content_length = 0;
    trace->method[0] = '\0';
    trace->host[0] = '\0';
    trace->scheme[0] = '\0';
    trace->path[0] = '\0';
    trace->pattern[0] = '\0';
    trace->is_jsonrpc = false;
    trace->proto_major = 0;
    trace->proto_minor = 0;
    trace->go_start_monotime_ns = invocation->start_monotime_ns;
    bpf_map_delete_elem(&ongoing_goroutines, &g_key);

    // Get method from transport.Stream.Method
    if (!read_go_str("grpc method",
                     stream_ptr,
                     grpc_stream_method_ptr_pos,
                     &trace->path,
                     sizeof(trace->path))) {
        bpf_dbg_printk("can't read grpc transport.Stream.Method");
        bpf_ringbuf_discard(trace, 0);
        goto done;
    }

    u8 found_conn = 0;
    if (st_ptr) {
        grpc_transports_t *t = bpf_map_lookup_elem(&ongoing_grpc_transports, &st_ptr);

        bpf_dbg_printk("found t: %llx", t);
        if (t) {
            bpf_dbg_printk("setting up connection info from grpc handler");
            __builtin_memcpy(&trace->conn, &t->conn, sizeof(connection_info_t));
            found_conn = 1;
        }
    }

    if (!found_conn) {
        bpf_dbg_printk("can't find connection info for st_ptr: %llx", st_ptr);
        __builtin_memset(&trace->conn, 0, sizeof(connection_info_t));
    }

    // Server connections have port order reversed from what we want
    swap_connection_info_order(&trace->conn);
    trace->tp = invocation->tp;
    trace->end_monotime_ns = bpf_ktime_get_ns();
    // submit the completed trace via ringbuffer
    bpf_ringbuf_submit(trace, get_flags());

done:
    go_obi_ctx__end(&g_key, k_obi_ctx_grpc_server, invocation ? &invocation->tp : NULL);
    bpf_map_delete_elem(&ongoing_grpc_server_requests, &g_key);
    bpf_map_delete_elem(&ongoing_grpc_request_status, &g_key);
    bpf_map_delete_elem(&go_trace_map, &g_key);

    return 0;
}

SEC("uprobe/transport_writeStatus")
int GUARDED_PROG(obi_uprobe_transport_writeStatus, struct pt_regs *, ctx) {
    bpf_dbg_printk("=== uprobe/transport_writeStatus ===");

    void *goroutine_addr = GOROUTINE_PTR(ctx);
    off_table_t *ot = get_offsets_table(ctx);

    bpf_dbg_printk("goroutine_addr=%lx", goroutine_addr);
    go_addr_key_t g_key = {};
    go_addr_key_from_id(&g_key, goroutine_addr);

    void *status_ptr = GO_PARAM3(ctx);
    bpf_dbg_printk("status_ptr=%lx", status_ptr);

    if (status_ptr != NULL) {
        void *s_ptr;
        bpf_probe_read(
            &s_ptr,
            sizeof(s_ptr),
            (void *)(status_ptr + go_offset_of(ot, (go_offset){.v = _grpc_status_s_pos})));

        bpf_dbg_printk("s_ptr=%lx", s_ptr);

        if (s_ptr != NULL) {
            u16 status = -1;
            bpf_probe_read(
                &status,
                sizeof(status),
                (void *)(s_ptr + go_offset_of(ot, (go_offset){.v = _grpc_status_code_ptr_pos})));
            bpf_dbg_printk("status=%d", status);
            bpf_map_update_elem(&ongoing_grpc_request_status, &g_key, &status, BPF_ANY);
        }
    }

    return 0;
}

/* GRPC client */
static __always_inline void clientConnStart(void *ctx,
                                            void *goroutine_addr,
                                            void *cc_ptr,
                                            void *ctx_ptr,
                                            void *method_ptr,
                                            void *method_len,
                                            u64 stack_off,
                                            u8 is_stream) {
    const u64 now = bpf_ktime_get_ns();
    grpc_client_func_invocation_t invocation = {
        .start_monotime_ns = now,
        .cc = (u64)cc_ptr,
        .method = (u64)method_ptr,
        .method_len = (u64)method_len,
        .tp = {0},
        .flags = 0,
        .stream_opened_ns = is_stream ? now : 0,
    };
    off_table_t *ot = get_offsets_table(ctx);
    go_addr_key_t g_key = {};
    go_addr_key_from_id(&g_key, goroutine_addr);

    if (ctx_ptr) {
        void *val_ptr = 0;
        // Read the embedded val object ptr from ctx if there's one
        bpf_probe_read(&val_ptr,
                       sizeof(val_ptr),
                       (void *)(ctx_ptr +
                                go_offset_of(ot, (go_offset){.v = _value_context_val_ptr_pos}) +
                                sizeof(void *)));

        invocation.flags = client_trace_parent(goroutine_addr, &invocation.tp);
    } else {
        // it's OK sending empty tp for a client, the userspace id generator will make random trace_id, span_id
        bpf_dbg_printk("No ctx_ptr: %llx", ctx_ptr);
    }

    // Write event
    if (bpf_map_update_elem(&ongoing_grpc_client_requests, &g_key, &invocation, BPF_ANY)) {
        bpf_dbg_printk("can't update grpc client map element");
    }

    go_obi_ctx__begin(&g_key, k_obi_ctx_grpc_client, &invocation.tp, stack_off);
}

SEC("uprobe/ClientConn_Invoke")
int GUARDED_PROG(obi_uprobe_ClientConn_Invoke, struct pt_regs *, ctx) {
    bpf_dbg_printk("=== uprobe/ClientConn_Invoke ===");

    void *goroutine_addr = GOROUTINE_PTR(ctx);
    bpf_dbg_printk("goroutine_addr=%lx", goroutine_addr);

    void *cc_ptr = GO_PARAM1(ctx);
    void *ctx_ptr = GO_PARAM3(ctx);
    void *method_ptr = GO_PARAM4(ctx);
    void *method_len = GO_PARAM5(ctx);

    clientConnStart(ctx,
                    goroutine_addr,
                    cc_ptr,
                    ctx_ptr,
                    method_ptr,
                    method_len,
                    go_obi_ctx__stack_off(ctx),
                    0);

    return 0;
}

// Same as ClientConn_Invoke, registers for the method are offset by one
SEC("uprobe/ClientConn_NewStream")
int GUARDED_PROG(obi_uprobe_ClientConn_NewStream, struct pt_regs *, ctx) {
    bpf_dbg_printk("=== uprobe/ClientConn_NewStream ===");

    void *goroutine_addr = GOROUTINE_PTR(ctx);
    bpf_dbg_printk("goroutine_addr=%lx", goroutine_addr);

    void *cc_ptr = GO_PARAM1(ctx);
    void *ctx_ptr = GO_PARAM3(ctx);
    void *method_ptr = GO_PARAM5(ctx);
    void *method_len = GO_PARAM6(ctx);

    clientConnStart(ctx,
                    goroutine_addr,
                    cc_ptr,
                    ctx_ptr,
                    method_ptr,
                    method_len,
                    go_obi_ctx__stack_off(ctx),
                    1);

    return 0;
}

static __always_inline void cleanup_grpc_pending_ref(const go_addr_key_t *request_key) {
    bpf_map_delete_elem(&grpc_pending_header_by_request, request_key);
}

static __always_inline void cleanup_grpc_request_refs(const go_addr_key_t *request_key) {
    cleanup_grpc_pending_ref(request_key);
    bpf_map_delete_elem(&grpc_owned_writer_by_request, request_key);
    bpf_map_delete_elem(&grpc_owned_stream_by_request, request_key);
}

static __always_inline void grpc_client_submit(const grpc_client_func_invocation_t *invocation,
                                               const connection_info_t *info,
                                               u16 status) {
    http_request_trace_t *trace = events_ringbuf_reserve(sizeof(http_request_trace_t), 0);
    if (!trace) {
        bpf_dbg_printk("can't reserve space in the ringbuffer");
        return;
    }

    task_pid(&trace->pid);
    trace->type = k_event_type_grpc_client;
    trace->start_monotime_ns = invocation->start_monotime_ns;
    trace->go_start_monotime_ns = invocation->start_monotime_ns;
    trace->end_monotime_ns = bpf_ktime_get_ns();
    trace->content_length = 0;
    trace->method[0] = '\0';
    trace->host[0] = '\0';
    trace->scheme[0] = '\0';
    trace->pattern[0] = '\0';
    trace->path[0] = '\0';
    trace->is_jsonrpc = false;
    trace->proto_major = 0;
    trace->proto_minor = 0;

    // Read arguments from the original set of registers

    // Get client request value pointers
    void *method_ptr = (void *)invocation->method;
    void *method_len = (void *)invocation->method_len;

    bpf_dbg_printk("method_ptr=%lx, method_len=%d", method_ptr, method_len);

    // Get method from the incoming call arguments
    if (!read_go_str_n("method", method_ptr, (u64)method_len, trace->path, sizeof(trace->path))) {
        bpf_dbg_printk("can't read grpc client method");
        bpf_ringbuf_discard(trace, 0);
        return;
    }

    if (info) {
        __builtin_memcpy(&trace->conn, info, sizeof(connection_info_t));
    } else {
        __builtin_memset(&trace->conn, 0, sizeof(connection_info_t));
    }

    trace->tp = invocation->tp;
    trace->status = status;

    // submit the completed trace via ringbuffer
    bpf_ringbuf_submit(trace, get_flags());
}

// Getting the gRPC client status is complex, if there's an error we set Code.Unknown = 2
static __always_inline u16 grpc_client_status(const void *err) {
    return err ? k_grpc_status_unknown : k_grpc_status_ok;
}

// More than one goroutine can end the same stream, the one that deletes the entry submits its span
static __always_inline void grpc_client_stream_end(const go_addr_key_t *cs_key,
                                                   const grpc_client_stream_t *stream,
                                                   u16 status) {
    if (bpf_map_delete_elem(&ongoing_grpc_client_streams, cs_key) != 0) {
        return;
    }

    grpc_client_submit(&stream->inv, &stream->conn, status);
}

static __always_inline int grpc_connect_done(struct pt_regs *ctx, void *err) {
    void *goroutine_addr = GOROUTINE_PTR(ctx);
    bpf_dbg_printk("goroutine_addr=%lx", goroutine_addr);
    go_addr_key_t g_key = {};
    go_addr_key_from_id(&g_key, goroutine_addr);

    cleanup_grpc_request_refs(&g_key);

    grpc_client_func_invocation_t *invocation =
        bpf_map_lookup_elem(&ongoing_grpc_client_requests, &g_key);

    if (invocation == NULL) {
        bpf_dbg_printk("can't read grpc client invocation metadata");
        goto done;
    }

    grpc_client_submit(invocation,
                       bpf_map_lookup_elem(&ongoing_client_connections, &g_key),
                       grpc_client_status(err));

done:
    go_obi_ctx__end(&g_key, k_obi_ctx_grpc_client, invocation ? &invocation->tp : NULL);
    bpf_map_delete_elem(&ongoing_grpc_client_requests, &g_key);
    return 0;
}

// Same as ClientConn_Invoke, registers for the method are offset by one
SEC("uprobe/ClientConn_NewStream")
int GUARDED_PROG(obi_uprobe_ClientConn_NewStream_return, struct pt_regs *, ctx) {
    bpf_dbg_printk("=== uprobe/ClientConn_NewStream ===");

    void *stream = GO_PARAM1(ctx);

    if (!stream) {
        return grpc_connect_done(ctx, (void *)1);
    }

    return 0;
}

SEC("uprobe/ClientConn_Close")
int GUARDED_PROG(obi_uprobe_ClientConn_Close, struct pt_regs *, ctx) {
    bpf_dbg_printk("=== uprobe/ClientConn_Close ===");

    void *goroutine_addr = GOROUTINE_PTR(ctx);
    void *cc_ptr = GO_PARAM1(ctx);
    bpf_dbg_printk("goroutine_addr=%lx, cc_ptr=%llx", goroutine_addr, cc_ptr);
    go_addr_key_t g_key = {};
    go_addr_key_from_id(&g_key, goroutine_addr);

    const grpc_client_func_invocation_t *invocation =
        bpf_map_lookup_elem(&ongoing_grpc_client_requests, &g_key);
    // an interceptor can close another connection while this goroutine's RPC runs
    if (!invocation || invocation->cc != (u64)cc_ptr) {
        return 0;
    }

    go_obi_ctx__end(&g_key, k_obi_ctx_grpc_client, &invocation->tp);
    cleanup_grpc_request_refs(&g_key);
    bpf_map_delete_elem(&ongoing_grpc_client_requests, &g_key);

    return 0;
}

SEC("uprobe/ClientConn_Invoke")
int GUARDED_PROG(obi_uprobe_ClientConn_Invoke_return, struct pt_regs *, ctx) {
    bpf_dbg_printk("=== uprobe/ClientConn_Invoke ===");

    void *err = GO_PARAM1(ctx);

    if (err) {
        return grpc_connect_done(ctx, err);
    }

    return 0;
}

// google.golang.org/grpc.(*clientStream).RecvMsg
SEC("uprobe/clientStream_RecvMsg")
int GUARDED_PROG(obi_uprobe_clientStream_RecvMsg_return, struct pt_regs *, ctx) {
    bpf_dbg_printk("=== uprobe/clientStream_RecvMsg ===");
    void *err = (void *)GO_PARAM1(ctx);
    return grpc_connect_done(ctx, err);
}

// A stream can be received on another goroutine, so its span moves to the returned *clientStream
SEC("uprobe/newClientStreamWithParams")
int GUARDED_PROG(obi_uprobe_newClientStreamWithParams_return, struct pt_regs *, ctx) {
    void *cs = GO_PARAM2(ctx); // data word of the returned interface
    if (!cs) {
        return 0;
    }

    go_addr_key_t cs_key = {};
    go_addr_key_from_id(&cs_key, cs);

    go_addr_key_t g_key = {};
    go_addr_key_from_id(&g_key, GOROUTINE_PTR(ctx));

    const grpc_client_func_invocation_t *invocation =
        bpf_map_lookup_elem(&ongoing_grpc_client_requests, &g_key);
    if (!invocation || !invocation->stream_opened_ns) {
        // a finish missed while the probes attach leaves an entry at a now reused address
        bpf_map_delete_elem(&ongoing_grpc_client_streams, &cs_key);
        return 0;
    }

    grpc_client_stream_t stream = {.inv = *invocation};
    const connection_info_t *info = bpf_map_lookup_elem(&ongoing_client_connections, &g_key);
    if (info) {
        stream.conn = *info;
    }

    bpf_map_update_elem(&ongoing_grpc_client_streams, &cs_key, &stream, BPF_ANY);

    go_obi_ctx__end(&g_key, k_obi_ctx_grpc_client, &stream.inv.tp);
    bpf_map_delete_elem(&ongoing_grpc_client_requests, &g_key);

    // an older failure belongs to a previous stream at this address
    const u64 *failed_ns = bpf_map_lookup_elem(&failed_grpc_client_streams, &cs_key);
    if (failed_ns && *failed_ns >= stream.inv.stream_opened_ns) {
        grpc_client_stream_end(&cs_key, &stream, k_grpc_status_unknown);
    }

    return 0;
}

// io.EOF has no symbol in stripped binaries and PIE moves its itab, so it is matched by the
// itab's type hash and the error text
static __always_inline bool go_error_is_eof(void *ctx, const void *err_itab, const void *err_data) {
    static const char k_eof[] = "EOF";

    off_table_t *ot = get_offsets_table(ctx);
    const u64 error_string_hash = go_offset_of(ot, (go_offset){.v = _error_string_hash});
    if (!error_string_hash || error_string_hash == (u64)-1 || !err_itab || !err_data) {
        return false;
    }

    u32 err_hash = 0;
    if (bpf_probe_read_user(&err_hash, sizeof(err_hash), err_itab + k_go_itab_hash_offset) != 0 ||
        err_hash != (u32)error_string_hash) {
        return false;
    }

    go_string_t text = {};
    if (bpf_probe_read_user(&text, sizeof(text), err_data) != 0 || text.len != sizeof(k_eof) - 1) {
        return false;
    }

    // the u32 keeps the bytes aligned: the verifier rejects misaligned stack reads
    union {
        u32 word;
        unsigned char bytes[sizeof(k_eof) - 1];
    } buf = {};
    if (bpf_probe_read_user(buf.bytes, sizeof(buf.bytes), text.str) != 0) {
        return false;
    }

    return bpf_memcmp(buf.bytes, k_eof, sizeof(buf.bytes)) == 0;
}

// The first call ends the stream and later ones have no effect; io.EOF means status OK
SEC("uprobe/clientStream_finish")
int GUARDED_PROG(obi_uprobe_clientStream_finish, struct pt_regs *, ctx) {
    go_addr_key_t cs_key = {};
    go_addr_key_from_id(&cs_key, GO_PARAM1(ctx));

    void *err = GO_PARAM2(ctx);
    if (go_error_is_eof(ctx, err, GO_PARAM3(ctx))) {
        err = NULL;
    }

    if (err) {
        // a stream can be cancelled before newClientStreamWithParams returns, whose probe then ends
        // the span; recorded before the lookup so that one of the two probes always sees the other
        const u64 failed_ns = bpf_ktime_get_ns();
        bpf_map_update_elem(&failed_grpc_client_streams, &cs_key, &failed_ns, BPF_ANY);
    }

    const grpc_client_stream_t *found = bpf_map_lookup_elem(&ongoing_grpc_client_streams, &cs_key);
    if (!found) {
        return 0;
    }

    const grpc_client_stream_t stream = *found;
    grpc_client_stream_end(&cs_key, &stream, grpc_client_status(err));
    return 0;
}

// The gRPC client stream is written on another goroutine in transport loopyWriter (controlbuf.go).
// We extract the stream ID when it's just created and make a mapping of it to our goroutine that's executing ClientConn.Invoke.
SEC("uprobe/transport_http2Client_NewStream")
int GUARDED_PROG(obi_uprobe_transport_http2Client_NewStream, struct pt_regs *, ctx) {
    bpf_dbg_printk("=== uprobe/transport_http2Client_NewStream ===");

    void *goroutine_addr = GOROUTINE_PTR(ctx);
    void *t_ptr = GO_PARAM1(ctx);
    off_table_t *ot = get_offsets_table(ctx);
    go_addr_key_t g_key = {};
    go_addr_key_from_id(&g_key, goroutine_addr);

    const u64 grpc_t_conn_pos = go_offset_of(ot, (go_offset){.v = _grpc_t_scheme_pos});
    bpf_dbg_printk(
        "goroutine_addr=%lx, t_ptr=%llx, t.conn_pos=%x", goroutine_addr, t_ptr, grpc_t_conn_pos);

    grpc_client_func_invocation_t *invocation =
        bpf_map_lookup_elem(&ongoing_grpc_client_requests, &g_key);
    if (invocation && invocation->stream_opened_ns) {
        // the clientStream is allocated by now, and nothing can finish it yet
        invocation->stream_opened_ns = bpf_ktime_get_ns();
    }

    if (t_ptr) {
        void *conn_ptr = t_ptr + go_offset_of(ot, (go_offset){.v = _grpc_t_conn_pos}) + 8;
        unsigned char buf[16];
        u64 is_secure = 0;
        void *conn_ptr_key = 0;

        if (g_bpf_header_propagation && conn_ptr) {
            bpf_probe_read(&conn_ptr_key, sizeof(conn_ptr_key), conn_ptr);
        }

        // PID-scoped cache key: uses the transport pointer as the address
        // component to avoid stale entries when pointer values are recycled
        // across different processes.
        go_addr_key_t cache_key = {};
        go_addr_key_from_id(&cache_key, t_ptr);

        grpc_connection_t *cached_conn =
            bpf_map_lookup_elem(&cached_grpc_client_connections, &cache_key);
        // reading the connection can be expensive for high volume of
        // new grpc client connections. We cache it, since most grpc client
        // connections are long lived.
        if (!cached_conn) {
            void *s_ptr = 0;
            buf[0] = 0;
            bpf_probe_read(&s_ptr, sizeof(s_ptr), (void *)(t_ptr + grpc_t_conn_pos));
            bpf_probe_read(buf, sizeof(buf), s_ptr);

            //bpf_dbg_printk("scheme=%s", buf);

            if (buf[0] == 'h' && buf[1] == 't' && buf[2] == 't' && buf[3] == 'p' && buf[4] == 's') {
                is_secure = 1;
            }

            if (is_secure) {
                // double wrapped in grpc
                conn_ptr = unwrap_tls_conn_info(conn_ptr, (void *)is_secure);
                conn_ptr = unwrap_tls_conn_info(conn_ptr, (void *)is_secure);
            }
            bpf_dbg_printk("conn_ptr=%llx, is_secure=%lld", conn_ptr, is_secure);
            if (conn_ptr) {
                void *conn_conn_ptr = 0;
                bpf_probe_read(&conn_conn_ptr, sizeof(conn_conn_ptr), conn_ptr);
                bpf_dbg_printk("conn_conn_ptr=%llx", conn_conn_ptr);
                if (conn_conn_ptr) {
                    grpc_connection_t grpc_conn = {
                        .pid = pid_from_pid_tgid(bpf_get_current_pid_tgid()),
                    };
                    const u8 ok = get_conn_info(ctx, conn_conn_ptr, &grpc_conn.conn);
                    if (ok) {
                        socket_cookie_from_go_fd(
                            ctx, fd_ptr_from_conn(ctx, conn_conn_ptr), &grpc_conn.socket_cookie);
                        bpf_map_update_elem(
                            &ongoing_client_connections, &g_key, &grpc_conn.conn, BPF_ANY);
                        bpf_map_update_elem(
                            &cached_grpc_client_connections, &cache_key, &grpc_conn, BPF_ANY);

                        if (conn_ptr_key) {
                            go_addr_key_t conn_key = {};
                            go_addr_key_from_id(&conn_key, conn_ptr_key);
                            bpf_map_update_elem(
                                &grpc_conn_ptr_to_conn, &conn_key, &grpc_conn, BPF_ANY);
                        }
                    }
                }
            }
        } else {
            bpf_map_update_elem(&ongoing_client_connections, &g_key, &cached_conn->conn, BPF_ANY);

            if (conn_ptr_key) {
                go_addr_key_t conn_key = {};
                go_addr_key_from_id(&conn_key, conn_ptr_key);
                bpf_map_update_elem(&grpc_conn_ptr_to_conn, &conn_key, cached_conn, BPF_ANY);
            }
        }

        if (g_bpf_header_propagation) {
            bpf_dbg_printk("conn_ptr_key=%llx", conn_ptr_key);

            if (invocation && conn_ptr_key) {
                transport_new_client_invocation_t wrapper = {};
                wrapper.inv = *invocation;
                wrapper.s_key.stream_id = 0;
                go_addr_key_from_id(&wrapper.s_key.conn, conn_ptr_key);

                bpf_map_update_elem(&transport_new_client_invocations, &g_key, &wrapper, BPF_ANY);
            } else {
                bpf_dbg_printk(
                    "Couldn't find invocation metadata for goroutine=%lx, conn_ptr_key=%llx",
                    goroutine_addr,
                    conn_ptr_key);
            }
        }
    }

    return 0;
}

// The stream_id setup in the uprobe (on function start) might be stale, since the stream id
// is only updated under a lock inside the newStream function. Theoretically, multiple goroutines
// can hit the uprobe at the same time on different CPUs and both will grab the same stream_id, i.e
// the nextID. We read what's the right stream id on exit.
SEC("uprobe/transport_http2Client_NewStream_ret")
int GUARDED_PROG(obi_uprobe_transport_http2Client_NewStream_Returns, struct pt_regs *, ctx) {
    if (!g_bpf_header_propagation) {
        return 0;
    }

    bpf_dbg_printk("=== uprobe/transport_http2Client_NewStream_ret ===");

    void *goroutine_addr = GOROUTINE_PTR(ctx);
    void *stream = GO_PARAM1(ctx);

    if (!stream) {
        bpf_dbg_printk("stream is 0");
        return 0;
    }

    off_table_t *ot = get_offsets_table(ctx);
    go_addr_key_t g_key = {};
    go_addr_key_from_id(&g_key, goroutine_addr);

    transport_new_client_invocation_t *wrapper =
        bpf_map_lookup_elem(&transport_new_client_invocations, &g_key);

    if (!wrapper) {
        return 0;
    }

    const u64 new_stream = go_offset_of(ot, (go_offset){.v = _grpc_one_six_nine});

    const u64 reduce_pointers_stream = go_offset_of(ot, (go_offset){.v = _grpc_one_seven_seven});
    bpf_dbg_printk("stream=%llx, new_stream=%d, reduce_pointers_stream=%d",
                   stream,
                   new_stream,
                   reduce_pointers_stream);

    if (new_stream == 1 && reduce_pointers_stream != 1) {
        bpf_probe_read_user(&stream,
                            sizeof(stream),
                            stream +
                                go_offset_of(ot, (go_offset){.v = _grpc_client_stream_stream}));
        bpf_dbg_printk("stream pointer=%llx", stream);
    }

    u64 stream_id = 0;
    bpf_probe_read_user(&stream_id,
                        sizeof(stream_id),
                        stream + go_offset_of(ot, (go_offset){.v = _grpc_transport_stream_id_pos}));
    wrapper->s_key.stream_id = stream_id;

    bpf_dbg_printk("after return, stream_id=%d, conn_ptr=%llx",
                   wrapper->s_key.stream_id,
                   wrapper->s_key.conn.addr);

    // This map is an LRU map, we can't be sure that all created streams are going to be
    // seen later by writeHeader to clean up this mapping.
    bpf_map_update_elem(&ongoing_streams, &wrapper->s_key, &wrapper->inv, BPF_ANY);
    bpf_map_delete_elem(&transport_new_client_invocations, &g_key);
    return 0;
}

#define MAX_W_PTR_OFFSET 65535

SEC("uprobe/grpcFramerWriteHeaders")
int GUARDED_PROG(obi_uprobe_grpcFramerWriteHeaders, struct pt_regs *, ctx) {
    if (!g_bpf_header_propagation) {
        return 0;
    }

    bpf_dbg_printk("=== uprobe/grpcFramerWriteHeaders ===");

    void *framer = GO_PARAM1(ctx);
    off_table_t *ot = get_offsets_table(ctx);

    const u64 stream_id = golang_stream_id(ctx, ot);

    if (!framer || stream_id == 0) {
        return 0;
    }

    const u64 framer_w_pos = go_offset_of(ot, (go_offset){.v = _framer_w_pos});

    if (framer_w_pos == -1) {
        bpf_dbg_printk("framer w not found");
        return 0;
    }

    bpf_dbg_printk(
        "framer=%llx, stream_id=%llu, framer_w_pos=%llx", framer, stream_id, framer_w_pos);

    void *w_ptr = 0;
    if (bpf_probe_read_user(&w_ptr, sizeof(w_ptr), (void *)(framer + framer_w_pos + 8)) != 0) {
        return 0;
    }

    if (!w_ptr) {
        bpf_dbg_printk("w ptr is 0");
        return 0;
    }

    const u64 conn_ptr_pos =
        go_offset_of(ot, (go_offset){.v = _grpc_transport_buf_writer_conn_pos});
    if (conn_ptr_pos == (u64)-1) {
        return 0;
    }
    void *conn_ptr = 0;
    if (bpf_probe_read_user(&conn_ptr, sizeof(conn_ptr), (void *)(w_ptr + conn_ptr_pos + 8)) != 0) {
        return 0;
    }

    if (!conn_ptr) {
        bpf_dbg_printk("conn ptr is 0");
        return 0;
    } else {
        bpf_dbg_printk("conn_ptr=%llx, stream_id=%d", conn_ptr, stream_id);
    }

    grpc_stream_key_t key = {
        .stream_id = (u32)stream_id,
    };
    go_addr_key_from_id(&key.conn, conn_ptr);

    grpc_client_func_invocation_t *invocation = bpf_map_lookup_elem(&ongoing_streams, &key);
    grpc_connection_t *grpc_conn = bpf_map_lookup_elem(&grpc_conn_ptr_to_conn, &key.conn);
    const connection_info_t *conn_info = grpc_conn ? &grpc_conn->conn : NULL;

    if (invocation) {
        bpf_dbg_printk("Found invocation info: %llx", invocation);

        // Per-stream trace for sk_msg, written=0 until the return probe confirms the bytes landed
        if (conn_info && valid_trace(invocation->tp.trace_id)) {
            tp_info_pid_t tp_p = {0};
            tp_p.tp = invocation->tp;
            tp_p.valid = 1;
            tp_p.written = 0;
            tp_p.pid = pid_from_pid_tgid(bpf_get_current_pid_tgid());
            tp_p.req_type = k_event_type_http_client;

            egress_key_t e_key = {
                .d_port = conn_info->d_port,
                .s_port = conn_info->s_port,
                .stream_id = (u32)stream_id,
            };
            sort_egress_key(&e_key);
            bpf_map_update_elem(&outgoing_trace_map, &e_key, &tp_p, BPF_ANY);

            pid_connection_info_t p_conn = {.conn = *conn_info, .pid = tp_p.pid};
            sort_connection_info(&p_conn.conn);
            mark_go_grpc_client_conn(&p_conn);
        }

        void *goroutine_addr = GOROUTINE_PTR(ctx);
        go_addr_key_t g_key = {};
        go_addr_key_from_id(&g_key, goroutine_addr);

        grpc_h2_header_observation_t *observation =
            bpf_map_lookup_elem(&grpc_h2_header_observations, &g_key);
        u32 *application_owned_stream = bpf_map_lookup_elem(&grpc_app_owned_writes, &g_key);
        if (observation && observation->stream.stream_id == (u32)stream_id &&
            application_owned_stream && *application_owned_stream == (u32)stream_id) {
            if (conn_info) {
                egress_key_t e_key = {
                    .d_port = conn_info->d_port,
                    .s_port = conn_info->s_port,
                    .stream_id = (u32)stream_id,
                };
                sort_egress_key(&e_key);
                tp_info_pid_t *tp_p = bpf_map_lookup_elem(&outgoing_trace_map, &e_key);
                if (tp_p && tp_p->pid == pid_from_pid_tgid(bpf_get_current_pid_tgid())) {
                    tp_p->written = 1;
                }
            }
            goto done;
        }

        const u64 offset_pos =
            go_offset_of(ot, (go_offset){.v = _grpc_transport_buf_writer_offset_pos});
        s64 offset = -1;
        if (offset_pos == (u64)-1 ||
            bpf_probe_read_user(&offset, sizeof(offset), (void *)(w_ptr + offset_pos)) != 0) {
            goto done;
        }

        bpf_dbg_printk("Found initial data offset: %d", offset);

        // The offset will be 0 on first connection through the stream and 9 on subsequent.
        // If we read some very large offset, we don't do anything since it might be a situation
        // we can't handle
        if (offset >= 0 && offset < MAX_W_PTR_OFFSET) {
            go_h2_framer_func_invocation_t f_info = {
                .tp = invocation->tp,
                .framer_ptr = (u64)framer,
                .frame_offset = offset,
                .s_port = conn_info ? conn_info->s_port : 0,
                .d_port = conn_info ? conn_info->d_port : 0,
                .stream_id = (u32)stream_id,
                .frame_type = k_h2_frame_headers,
            };

            bpf_map_update_elem(&grpc_framer_invocation_map, &g_key, &f_info, BPF_ANY);
        } else {
            bpf_dbg_printk("Offset too large, ignoring...");
        }
    }

done:
    bpf_map_delete_elem(&ongoing_streams, &key);
    return 0;
}

static __always_inline int on_grpcFramerWriteContinuation(struct pt_regs *ctx) {
    if (!g_bpf_header_propagation || !g_bpf_probe_write_user_enabled) {
        return 0;
    }

    go_addr_key_t g_key = {};
    go_addr_key_from_id(&g_key, GOROUTINE_PTR(ctx));
    go_h2_framer_func_invocation_t *f_info =
        bpf_map_lookup_elem(&grpc_framer_invocation_map, &g_key);
    const u8 result = prepare_go_h2_continuation(
        ctx, f_info, _grpc_transport_buf_writer_offset_pos, MAX_W_PTR_OFFSET);
    if (result == k_go_h2_continuation_invalid) {
        bpf_map_delete_elem(&grpc_framer_invocation_map, &g_key);
    }
    return 0;
}

static __always_inline int on_grpcFramerWriteHeadersReturns(struct pt_regs *ctx) {
    if (!g_bpf_header_propagation || !g_bpf_probe_write_user_enabled) {
        return 0;
    }

    bpf_dbg_printk("=== uprobe/grpcFramerWriteHeaders_returns ===");

    void *goroutine_addr = GOROUTINE_PTR(ctx);
    off_table_t *ot = get_offsets_table(ctx);
    go_addr_key_t g_key = {};
    go_addr_key_from_id(&g_key, goroutine_addr);

    go_h2_framer_func_invocation_t *f_info =
        bpf_map_lookup_elem(&grpc_framer_invocation_map, &g_key);

    if (f_info && f_info->awaiting_continuation) {
        return 0;
    }

    if (f_info) {
        const u64 framer_w_pos = go_offset_of(ot, (go_offset){.v = _framer_w_pos});
        if (framer_w_pos == (u64)-1) {
            goto done_framer;
        }

        void *w_ptr = 0;
        if (bpf_probe_read_user(
                &w_ptr, sizeof(w_ptr), (void *)(f_info->framer_ptr + framer_w_pos + 8)) != 0) {
            goto done_framer;
        }

        if (w_ptr) {
            void *buf_arr = 0;
            s64 n = -1;
            s64 cap = -1;
            const u64 buf_pos =
                go_offset_of(ot, (go_offset){.v = _grpc_transport_buf_writer_buf_pos});
            const u64 buf_handle_pos =
                go_offset_of(ot, (go_offset){.v = _grpc_transport_buf_writer_buf_handle_pos});
            const u64 n_pos =
                go_offset_of(ot, (go_offset){.v = _grpc_transport_buf_writer_offset_pos});
            if (n_pos == (u64)-1) {
                goto done_framer;
            }

            const unsigned char *buf_slice = NULL;
            if (buf_handle_pos != (u64)-1) {
                // grpc-go 1.84 stores a pointer to the buffer slice header.
                if (bpf_probe_read_user(&buf_slice,
                                        sizeof(buf_slice),
                                        (unsigned char *)w_ptr + buf_handle_pos) != 0 ||
                    !buf_slice) {
                    goto done_framer;
                }
            } else if (buf_pos != (u64)-1) {
                buf_slice = (unsigned char *)w_ptr + buf_pos;
            } else {
                goto done_framer;
            }

            long read_err = bpf_probe_read_user(&buf_arr, sizeof(buf_arr), buf_slice);
            read_err |= bpf_probe_read_user(&n, sizeof(n), (void *)(w_ptr + n_pos));
            read_err |= bpf_probe_read_user(&cap, sizeof(cap), buf_slice + 2 * sizeof(void *));
            if (read_err) {
                goto done_framer;
            }

            const u8 result = append_go_h2_traceparent(w_ptr,
                                                       n_pos,
                                                       buf_arr,
                                                       f_info->frame_offset,
                                                       n,
                                                       cap,
                                                       f_info->stream_id,
                                                       f_info->frame_type,
                                                       &f_info->tp);

            if (result == k_go_h2_user_write_deferred) {
                f_info->awaiting_continuation = true;
                return 0;
            }

            // A committed result suppresses socket fallback. An uncertain result must also
            // suppress it: another mutation could turn a recoverable direct-write fault into
            // a duplicate or a second partially published field.
            if ((result == k_go_h2_user_write_committed ||
                 result == k_go_h2_user_write_uncertain) &&
                (f_info->s_port || f_info->d_port)) {
                egress_key_t e_key = {
                    .d_port = f_info->d_port,
                    .s_port = f_info->s_port,
                    .stream_id = f_info->stream_id,
                };
                sort_egress_key(&e_key);
                tp_info_pid_t *tp_p = bpf_map_lookup_elem(&outgoing_trace_map, &e_key);
                if (tp_p) {
                    tp_p->written = 1;
                }
            }
        }
    }

done_framer:
    bpf_map_delete_elem(&grpc_framer_invocation_map, &g_key);
    return 0;
}

SEC("uprobe/grpcFramerWriteHeaders_returns")
int GUARDED_PROG(obi_uprobe_grpcFramerWriteHeaders_returns, struct pt_regs *, ctx) {
    return on_grpcFramerWriteHeadersReturns(ctx);
}

// The returned header slice reaches the loopy writer unchanged, and this runs once per stream
SEC("uprobe/http2Client_createHeaderFields_returns")
int GUARDED_PROG(obi_uprobe_grpc_http2Client_createHeaderFields_returns, struct pt_regs *, ctx) {
    if (!g_bpf_header_propagation) {
        return 0;
    }
    void *goroutine_addr = GOROUTINE_PTR(ctx);
    go_addr_key_t g_key = {};
    go_addr_key_from_id(&g_key, goroutine_addr);

    transport_new_client_invocation_t *wrapper =
        bpf_map_lookup_elem(&transport_new_client_invocations, &g_key);
    if (!wrapper) {
        return 0;
    }

    void *fields = (void *)GO_PARAM1(ctx); // []hpack.HeaderField backing array
    if (!fields) {
        return 0;
    }
    go_addr_key_t fields_key = {};
    go_addr_key_from_id(&fields_key, fields);
    pending_h2_invocation_t pending = {
        .inv = wrapper->inv,
        .request_key = g_key,
        .conn_ptr = wrapper->s_key.conn.addr,
    };
    cleanup_grpc_pending_ref(&g_key);
    bpf_map_update_elem(&pending_h2_invocations, &fields_key, &pending, BPF_ANY);
    bpf_map_update_elem(&grpc_pending_header_by_request, &g_key, &fields_key.addr, BPF_ANY);
    bpf_dbg_printk("createHeaderFields: stashed fields=%llx, conn=%llx", fields, pending.conn_ptr);
    return 0;
}

static __always_inline void publish_grpc_stream(const pending_h2_invocation_t *pending,
                                                u32 stream_id) {
    grpc_stream_key_t key = {
        .conn =
            {
                .pid = pending->request_key.pid,
                .addr = pending->conn_ptr,
            },
        .stream_id = stream_id,
    };
    bpf_map_update_elem(&ongoing_streams, &key, &pending->inv, BPF_ANY);

    grpc_connection_t *grpc_conn = bpf_map_lookup_elem(&grpc_conn_ptr_to_conn, &key.conn);
    const connection_info_t *conn_info = grpc_conn ? &grpc_conn->conn : NULL;
    if (!conn_info || grpc_conn->pid != (u32)key.conn.pid ||
        !valid_trace(pending->inv.tp.trace_id)) {
        return;
    }

    tp_info_pid_t tp_p = {
        .tp = pending->inv.tp,
        .valid = 1,
        .written = 0,
        .pid = (u32)key.conn.pid,
        .req_type = k_event_type_http_client,
    };
    egress_key_t e_key = {
        .d_port = conn_info->d_port,
        .s_port = conn_info->s_port,
        .stream_id = stream_id,
    };
    sort_egress_key(&e_key);
    bpf_map_update_elem(&outgoing_trace_map, &e_key, &tp_p, BPF_ANY);

    pid_connection_info_t p_conn = {.conn = *conn_info, .pid = tp_p.pid};
    sort_connection_info(&p_conn.conn);
    mark_go_grpc_client_conn(&p_conn);
}

static __always_inline void consume_grpc_pending_header(const go_addr_key_t *header_key,
                                                        const go_addr_key_t *request_key) {
    bpf_map_delete_elem(&pending_h2_invocations, header_key);
    u64 *tracked_header = bpf_map_lookup_elem(&grpc_pending_header_by_request, request_key);
    if (tracked_header && *tracked_header == header_key->addr) {
        bpf_map_delete_elem(&grpc_pending_header_by_request, request_key);
    }
}

static __always_inline void observe_grpc_client_headers(const pending_h2_invocation_t *pending,
                                                        u32 stream_id,
                                                        const go_slice_t *fields,
                                                        void *writer_goroutine) {
    go_addr_key_t conn_key = {
        .pid = pending->request_key.pid,
        .addr = pending->conn_ptr,
    };
    grpc_h2_header_observation_t observation = {
        .stream =
            {
                .pid = pending->request_key.pid,
                .stream_id = stream_id,
            },
        .request_key = pending->request_key,
    };

    grpc_connection_t *grpc_conn = bpf_map_lookup_elem(&grpc_conn_ptr_to_conn, &conn_key);
    if (grpc_conn && grpc_conn->pid == pid_from_pid_tgid(bpf_get_current_pid_tgid())) {
        observation.stream.socket_cookie = grpc_conn->socket_cookie;
    }

    go_addr_key_t writer_key = {};
    go_addr_key_from_id(&writer_key, writer_goroutine);
    bpf_map_update_elem(&grpc_h2_header_observations, &writer_key, &observation, BPF_ANY);

    if (grpc_client_headers_are_app_owned(fields)) {
        mark_grpc_app_owned_write(&writer_key, &observation);
        replace_grpc_h2_owned_stream(&observation);
    }
}

// loopyWriter side: streamID is now known; publish ongoing_streams.
// Signature: (l *loopyWriter) originateStream(str *outStream, hdr *headerFrame)
// PARAM1=l, PARAM2=str, PARAM3=hdr. outStream.id is uint32 at offset 0.
SEC("uprobe/loopyWriter_originateStream")
int GUARDED_PROG(obi_uprobe_grpc_loopyWriter_originateStream, struct pt_regs *, ctx) {
    if (!g_bpf_header_propagation) {
        return 0;
    }
    void *str = (void *)GO_PARAM2(ctx);
    void *hdr = (void *)GO_PARAM3(ctx);
    if (!str || !hdr) {
        return 0;
    }
    grpc_client_headers_t header_frame = {};
    if (bpf_probe_read_user(&header_frame, sizeof(header_frame), hdr) != 0 ||
        !header_frame.fields.array) {
        return 0;
    }
    go_addr_key_t fields_key = {};
    go_addr_key_from_id(&fields_key, header_frame.fields.array);
    pending_h2_invocation_t *pending_ptr =
        bpf_map_lookup_elem(&pending_h2_invocations, &fields_key);
    if (!pending_ptr) {
        return 0;
    }
    const pending_h2_invocation_t pending = *pending_ptr;

    u32 stream_id = 0;
    bpf_probe_read_user(&stream_id, sizeof(stream_id), str); // outStream.id at offset 0
    if (stream_id == 0) {
        return 0;
    }

    publish_grpc_stream(&pending, stream_id);
    consume_grpc_pending_header(&fields_key, &pending.request_key);
    observe_grpc_client_headers(&pending, stream_id, &header_frame.fields, GOROUTINE_PTR(ctx));

    bpf_dbg_printk("originateStream: published ongoing_streams[conn=%llx, stream=%u]",
                   pending.conn_ptr,
                   stream_id);

    return 0;
}

SEC("uprobe/loopyWriter_clientHeaderHandler")
int GUARDED_PROG(obi_uprobe_grpc_loopyWriter_clientHeaderHandler, struct pt_regs *, ctx) {
    if (!g_bpf_header_propagation) {
        return 0;
    }

    void *hdr = (void *)GO_PARAM2(ctx);
    if (!hdr) {
        return 0;
    }

    grpc_client_headers_t client_headers = {};
    if (bpf_probe_read_user(&client_headers, sizeof(client_headers), hdr) != 0 ||
        client_headers.stream_id == 0 || !client_headers.fields.array) {
        return 0;
    }

    go_addr_key_t fields_key = {};
    go_addr_key_from_id(&fields_key, client_headers.fields.array);
    pending_h2_invocation_t *pending_ptr =
        bpf_map_lookup_elem(&pending_h2_invocations, &fields_key);
    if (!pending_ptr) {
        return 0;
    }
    const pending_h2_invocation_t pending = *pending_ptr;

    const u32 stream_id = client_headers.stream_id;

    publish_grpc_stream(&pending, stream_id);
    consume_grpc_pending_header(&fields_key, &pending.request_key);
    observe_grpc_client_headers(&pending, stream_id, &client_headers.fields, GOROUTINE_PTR(ctx));
    return 0;
}

SEC("uprobe/loopyWriter_clientHeaderHandler_returns")
int GUARDED_PROG(obi_uprobe_grpc_loopyWriter_clientHeaderHandler_returns, struct pt_regs *, ctx) {
    go_addr_key_t writer_key = {};
    go_addr_key_from_id(&writer_key, GOROUTINE_PTR(ctx));
    grpc_h2_header_observation_t *observation =
        bpf_map_lookup_elem(&grpc_h2_header_observations, &writer_key);
    if (observation) {
        go_addr_key_t *owned_writer =
            bpf_map_lookup_elem(&grpc_owned_writer_by_request, &observation->request_key);
        if (owned_writer && owned_writer->pid == writer_key.pid &&
            owned_writer->addr == writer_key.addr) {
            bpf_map_delete_elem(&grpc_owned_writer_by_request, &observation->request_key);
        }
    }
    bpf_map_delete_elem(&grpc_h2_header_observations, &writer_key);
    bpf_map_delete_elem(&grpc_app_owned_writes, &writer_key);
    return 0;
}
