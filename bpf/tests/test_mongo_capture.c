// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#include <assert.h>
#include <stddef.h>
#include <string.h>

#include <bpfcore/bpf_helpers.h>
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
#include <common/globals.h>
#pragma GCC diagnostic pop
#include <common/connection_info.h>

// Model the capture budgets rewritten by the loader without modifying const data.
#define postgres_max_captured_bytes postgres_capture_budget_default
#define tcp_max_captured_bytes tcp_capture_budget_default
#include <common/large_buffers.h>
#undef postgres_max_captured_bytes
#undef tcp_max_captured_bytes
static u32 postgres_max_captured_bytes;
static u32 tcp_max_captured_bytes;

static long read_bytes(void *dst, unsigned int size, const void *src) {
    memcpy(dst, src, size);
    return 0;
}

static void *reserve_event(void *map, unsigned long long size, unsigned long long flags);
static void submit_event(void *data, unsigned long long flags);
static void delete_client_trace_info(pid_connection_info_t *pid_conn) {
}

#define bpf_probe_read read_bytes
#define bpf_ringbuf_reserve reserve_event
#define bpf_ringbuf_submit submit_event
#include <generictracer/tcp_capture.h>

static enum protocol_type cached_protocol;
static bool cache_present;
static tcp_multiplex_record_t operations;
static bool operations_present;
static tcp_multiplex_record_t emitted;
static tcp_multiplex_cont_t continuation;
static unsigned int continuation_count;
static unsigned char wire_request[2 * k_iovec_max_len];
static u32 wire_request_len;
static union {
    max_align_t alignment;
    unsigned char bytes[k_large_buf_max_size];
} large_scratch;

static void *lookup(void *map, const void *key) {
    if (map == &protocol_cache) {
        return cache_present ? &cached_protocol : NULL;
    }
    if (map == &tcp_multiplex_records) {
        return operations_present ? &operations : NULL;
    }
    if (map == &tcp_large_buffers_storage) {
        return large_scratch.bytes;
    }
    return NULL;
}

static long update(void *map, const void *key, const void *value, unsigned long long flags) {
    if (map == &protocol_cache) {
        cached_protocol = *(const enum protocol_type *)value;
        cache_present = true;
    } else if (map == &tcp_multiplex_records) {
        operations = *(const tcp_multiplex_record_t *)value;
        operations_present = true;
    }
    return 0;
}

static long remove_entry(void *map, const void *key) {
    if (map == &protocol_cache) {
        cache_present = false;
    } else if (map == &tcp_multiplex_records) {
        operations_present = false;
    }
    return 0;
}

static long output(void *map, void *data, unsigned long long size, unsigned long long flags) {
    const u8 type = *(const u8 *)data;
    if (type == k_event_type_tcp_multiplex) {
        assert(size <= sizeof(emitted));
        memcpy(&emitted, data, size);
    } else if (type == k_event_type_tcp_large_buffer) {
        const tcp_large_buffer_t *buffer = data;
        if (buffer->kind == k_large_buf_layer_wire && buffer->packet_type == PACKET_TYPE_REQUEST) {
            if (buffer->action == k_large_buf_action_init) {
                wire_request_len = 0;
            }
            assert(wire_request_len + buffer->len <= sizeof(wire_request));
            memcpy(wire_request + wire_request_len, buffer->buf, buffer->len);
            wire_request_len += buffer->len;
        }
    }
    return 0;
}

static void *reserve_event(void *map, unsigned long long size, unsigned long long flags) {
    assert(size == sizeof(continuation));
    return &continuation;
}

static void submit_event(void *data, unsigned long long flags) {
    assert(data == &continuation);
    continuation_count++;
}

static void check_split(u32 split, bool large_buffers) {
    unsigned char request[81] = {81, 0, 0, 0, 10, 0, 0, 0, 0, 0, 0, 0, 0xd4, 7, 0, 0};
    unsigned char reply[36] = {36, 0, 0, 0, 11, 0, 0, 0, 10, 0, 0, 0, 1, 0, 0, 0};
    cache_present = false;
    operations_present = false;
    continuation_count = wire_request_len = 0;
    memset(&emitted, 0, sizeof(emitted));
    postgres_max_captured_bytes = tcp_max_captured_bytes = large_buffers ? sizeof(request) : 0;

    call_protocol_args_t args = {
        .u_buf = (u64)request,
        .bytes_len = split,
        .full_len = split,
        .direction = TCP_SEND,
    };
    is_postgres(&args.pid_conn.conn, request, split, &args.protocol_type);
    if (split == 13) {
        assert(args.protocol_type == k_protocol_type_postgres);
        assert(cache_present);
    }
    tcp_req_t req = {
        .flags = k_event_type_tcp_request,
        .protocol_type = args.protocol_type,
        .direction = TCP_SEND,
        .start_monotime_ns = 100,
        .len = split,
        .req_len = split,
    };
    memcpy(req.buf, request, split);
    tcp_capture_first(&req, &args);

    args.u_buf = (u64)(request + split);
    args.bytes_len = args.full_len = sizeof(request) - split;
    bpf_ktime_ns_value = 110;
    tcp_capture_append(&req, &args);
    assert(req.mongo_legacy);
    assert(req.protocol_type == k_protocol_type_unknown);
    assert(args.protocol_type == k_protocol_type_unknown);
    assert(!cache_present);
    assert(req.flags == k_event_type_tcp_multiplex);
    assert(!memcmp(req.buf, request, sizeof(request)));
    if (large_buffers) {
        assert(req.lb_req_bytes == sizeof(request));
        assert(wire_request_len == sizeof(request));
        assert(!memcmp(wire_request, request, sizeof(request)));
    }

    args.direction = TCP_RECV;
    args.u_buf = (u64)reply;
    args.bytes_len = args.full_len = 13;
    bpf_ktime_ns_value = 120;
    tcp_capture_response(&req, &args);
    assert(emitted.tcp.flags == k_event_type_tcp_multiplex);
    assert(emitted.tcp.protocol_type == k_protocol_type_unknown);
    assert(emitted.tcp.resp_len == args.bytes_len);

    args.u_buf = (u64)(reply + args.bytes_len);
    args.bytes_len = args.full_len = sizeof(reply) - args.bytes_len;
    bpf_ktime_ns_value = 130;
    tcp_capture_response(&req, &args);
    assert(continuation_count == 1);
    assert(continuation.len == args.bytes_len);
    assert(!memcmp(continuation.buf, reply + 13, continuation.len));
}

static void check_large_receive(bool continuation_record) {
    unsigned char request[81] = {81, 0, 0, 0, 10, 0, 0, 0, 0, 0, 0, 0, 0xd4, 7, 0, 0};
    unsigned char captured[k_iovec_max_len] = {};
    const u32 received_len = 2 * sizeof(captured);
    pid_connection_info_t pid_conn = {};
    cache_present = operations_present = false;
    continuation_count = 0;
    postgres_max_captured_bytes = tcp_max_captured_bytes = 0;
    memset(&emitted, 0, sizeof(emitted));

    call_protocol_args_t args = {
        .pid_conn = pid_conn,
        .u_buf = (u64)request,
        .bytes_len = sizeof(request),
        .full_len = sizeof(request),
        .direction = TCP_SEND,
    };
    tcp_req_t req = {
        .flags = k_event_type_tcp_request,
        .direction = TCP_SEND,
        .mongo_legacy = true,
        .start_monotime_ns = 100,
        .len = sizeof(request),
        .req_len = sizeof(request),
    };
    memcpy(req.buf, request, sizeof(request));
    tcp_capture_first(&req, &args);
    if (continuation_record) {
        assert(emit_tcp_request(&req, 0));
        req.end_monotime_ns = 110;
    }

    args.u_buf = (u64)captured;
    args.bytes_len = sizeof(captured);
    args.full_len = received_len;
    args.direction = TCP_RECV;
    bpf_ktime_ns_value = 200;
    tcp_capture_response(&req, &args);
    if (continuation_record) {
        assert(continuation_count == 1);
        assert(continuation.len == received_len);
    } else {
        assert(emitted.header.response_len == received_len);
        assert(emitted.tcp.resp_len == sizeof(req.rbuf));
    }
}

static void check_large_header_continuation(bool large_buffers) {
    unsigned char request[2 * k_iovec_max_len] = {
        0, 0x40, 0, 0, 10, 0, 0, 0, 0, 0, 0, 0, 0xd4, 7, 0, 0};
    const u32 opening_len = 8;
    cache_present = operations_present = false;
    wire_request_len = 0;
    postgres_max_captured_bytes = tcp_max_captured_bytes = large_buffers ? sizeof(request) : 0;
    call_protocol_args_t args = {
        .u_buf = (u64)request,
        .bytes_len = opening_len,
        .full_len = opening_len,
        .direction = TCP_SEND,
    };
    tcp_req_t req = {
        .flags = k_event_type_tcp_request,
        .direction = TCP_SEND,
        .start_monotime_ns = 100,
        .len = opening_len,
        .req_len = opening_len,
    };
    memcpy(req.buf, request, opening_len);
    tcp_capture_first(&req, &args);
    assert(!operations_present);

    args.u_buf = (u64)(request + opening_len);
    args.bytes_len = k_iovec_max_len;
    args.full_len = sizeof(request) - opening_len;
    bpf_ktime_ns_value = 110;
    tcp_capture_append(&req, &args);
    assert(req.mongo_legacy);
    assert(req.req_len == sizeof(request));
    assert(req.len == opening_len + k_iovec_max_len);
    assert(operations.header.count == 1);
    assert(operations.operations[0].inline_offset == opening_len);
    assert(operations.operations[0].len == sizeof(request) - opening_len);
    if (large_buffers) {
        assert(wire_request_len == opening_len + k_iovec_max_len);
        assert(!memcmp(wire_request, request, wire_request_len));
    }
}

static void check_uncaptured_send(void) {
    operations_present = false;
    tcp_max_captured_bytes = 0;
    call_protocol_args_t args = {
        .full_len = k_iovec_max_len,
        .direction = TCP_SEND,
        .tcp_previous_record_ts = 90,
    };
    tcp_req_t req = {
        .flags = k_event_type_tcp_request,
        .direction = TCP_SEND,
        .mongo_legacy = true,
        .start_monotime_ns = 100,
        .req_len = args.full_len,
    };
    tcp_capture_first(&req, &args);
    assert(req.flags == k_event_type_tcp_multiplex);
    assert(operations.header.count == 1);
    assert(operations.header.previous_record == args.tcp_previous_record_ts);
    assert(operations.operations[0].len == args.full_len);
    assert(operations.operations[0].inline_len == 0);
    assert(operations.operations[0].large_len == 0);
    assert(emit_tcp_request(&req, 0));
    assert(emitted.operations[0].len == args.full_len);

    operations_present = false;
    req.flags = k_event_type_tcp_request;
    req.mongo_legacy = false;
    tcp_capture_first(&req, &args);
    assert(req.flags == k_event_type_tcp_request);
    assert(!operations_present);
}

int main(void) {
    bpf_map_lookup_elem_hook = lookup;
    bpf_map_update_elem_hook = update;
    bpf_map_delete_elem_hook = remove_entry;
    bpf_ringbuf_output_hook = output;
    check_uncaptured_send();
    check_large_header_continuation(false);
    check_large_header_continuation(true);
    check_large_receive(false);
    check_large_receive(true);
    for (u32 split = 1; split < k_mongo_wire_header_len; ++split) {
        check_split(split, false);
        check_split(split, true);
    }
    return 0;
}
