// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#include <assert.h>
#include <string.h>

#include <bpfcore/bpf_helpers.h>
#include <common/large_buffers.h>

static u32 limit;

static long read_bytes(void *dst, u32 len, const void *src) {
    memcpy(dst, src, len);
    return 0;
}

#define bpf_probe_read read_bytes
#define kafka_max_captured_bytes limit
#define tcp_max_captured_bytes limit
#define delete_client_trace_info(conn) ((void)0)
#include <generictracer/tcp_capture.h>

// One connection. Exercise the production classifier and capture paths with host BPF helpers.
static kafka_correlation_data_t metadata;
static bool pending;
static unsigned char captured[512];
static u32 captured_len;
static u32 records;
static tcp_req_t last_record;

static void *lookup(void *map, const void *key) {
    static _Alignas(tcp_large_buffer_t) unsigned char scratch[k_large_buf_max_size];
    if (map == &tcp_large_buffers_storage) {
        return scratch;
    }
    return map == &kafka_ongoing_requests && pending ? &metadata : NULL;
}

static long update(void *map, const void *key, const void *value, unsigned long long flags) {
    if (map == &kafka_ongoing_requests) {
        metadata = *(const kafka_correlation_data_t *)value;
        pending = true;
    }
    return 0;
}

static long delete_entry(void *map, const void *key) {
    if (map == &kafka_ongoing_requests) {
        pending = false;
    }
    return 0;
}

static long output(void *map, void *data, unsigned long long size, unsigned long long flags) {
    if (*(u8 *)data == k_event_type_tcp_request) {
        last_record = *(const tcp_req_t *)data;
        records++;
        return 0;
    }
    const tcp_large_buffer_t *chunk = data;
    assert(chunk->type == k_event_type_tcp_large_buffer);
    assert(chunk->action == (captured_len ? k_large_buf_action_append : k_large_buf_action_init));
    assert(captured_len + chunk->len <= sizeof(captured));
    memcpy(captured + captured_len, chunk->buf, chunk->len);
    captured_len += chunk->len;
    return 0;
}

static void reset(u32 cap) {
    limit = cap;
    captured_len = 0;
    records = 0;
    pending = false;
}

static void request_metadata(u8 id) {
    const unsigned char request[] = {0, 0, 0, 11, 0, 3, 0, 13, 0, 0, 0, id, 0, 0, 0};
    connection_info_t conn = {};
    enum protocol_type protocol = k_protocol_type_unknown;
    assert(is_kafka(&conn, request, sizeof(request), &protocol, TCP_SEND));
    assert(pending && metadata.correlation_id == id);
}

static void receive(tcp_req_t *req, const unsigned char *bytes, u32 len) {
    call_protocol_args_t args = {.protocol_type = k_protocol_type_kafka,
                                 .direction = TCP_RECV,
                                 .u_buf = (u64)bytes,
                                 .bytes_len = len};
    tcp_capture_response(req, &args);
}

static tcp_req_t fetch(void) {
    tcp_req_t req = {.flags = k_event_type_tcp_request,
                     .direction = TCP_SEND,
                     .protocol_type = k_protocol_type_kafka};
    return req;
}

enum metadata_state { k_no_metadata, k_pending, k_partial_reply, k_evicted };

static void test_split_fetch(enum protocol_type protocol, enum metadata_state state, u32 cap) {
    reset(cap);
    unsigned char request[400] = {0, 0, 1, 140, 0, 1, 0, 13, 0, 0, 0, 59};
    enum { split = 100 };
    memset(request + split, 0xab, sizeof(request) - split);
    tcp_req_t req = fetch();
    req.protocol_type = protocol;
    req.len = req.req_len = split;
    memcpy(req.buf, request, split);
    call_protocol_args_t args = {.protocol_type = protocol,
                                 .direction = TCP_SEND,
                                 .u_buf = (u64)request,
                                 .bytes_len = split};
    if (state != k_no_metadata) {
        request_metadata(58);
    }
    tcp_capture_first(&req, &args);
    assert(!req.resp_len);

    const unsigned char header[] = {0, 0, 2, 0, 0, 0, 0, 58};
    const bool with_reply = state == k_partial_reply || state == k_evicted;
    if (with_reply) {
        receive(&req, header, sizeof(header));
        assert(req.lb_res_bytes == sizeof(header) && !records);
        if (state == k_evicted) {
            pending = false;
        }
    }
    args.u_buf += split;
    args.bytes_len = sizeof(request) - split;
    tcp_capture_append(&req, &args);
    assert(req.req_len == sizeof(request));
    assert(memcmp(req.buf, request, sizeof(req.buf)) == 0);
    if (with_reply) {
        // An active Kafka capture accounts for the second write in lb_res_bytes.
        assert(req.lb_res_bytes == sizeof(header) + args.bytes_len);
        assert(captured_len == req.lb_res_bytes);
        assert(memcmp(captured + sizeof(header), request + split, args.bytes_len) == 0);
    } else if (protocol == k_protocol_type_unknown) {
        assert(req.lb_req_bytes == sizeof(request) && captured_len == sizeof(request));
        assert(memcmp(captured, request, sizeof(request)) == 0);
    } else {
        assert(!req.resp_len && !req.lb_res_bytes && !captured_len);
        assert(pending == (state == k_pending));
    }
}

static void test_capture_started_before_kafka_detection(void) {
    reset(sizeof(captured));
    tcp_req_t req = fetch();
    req.protocol_type = k_protocol_type_unknown;
    const unsigned char reply[] = {0, 0, 0, 10, 0, 0, 0, 58, 1, 2, 3, 4, 5, 6};
    call_protocol_args_t args = {.protocol_type = k_protocol_type_unknown,
                                 .direction = TCP_RECV,
                                 .u_buf = (u64)reply,
                                 .bytes_len = 8};
    tcp_capture_response(&req, &args);
    assert(req.lb_res_bytes == 8 && !req.protocol_flag_2);
    receive(&req, reply + 8, sizeof(reply) - 8);
    assert(records == 1 && req.lb_res_bytes == sizeof(reply));
    assert(captured_len == sizeof(reply) && memcmp(captured, reply, sizeof(reply)) == 0);
}

static void test_no_capture_budget(void) {
    const unsigned char size[] = {0, 0, 0, 10};
    for (u32 cap = 0; cap <= sizeof(size); cap++) {
        reset(cap);
        tcp_req_t req = fetch();
        req.lb_res_bytes = cap;
        receive(&req, size, sizeof(size));
        assert(records == 1 && !captured_len && req.lb_res_bytes == cap);
    }
}

static void test_large_response(void) {
    const unsigned char reply[] = {0, 0, 0, 10, 0, 0, 0, 58, 1, 2, 3, 4, 5, 6};
    for (u32 cap = 1; cap <= sizeof(reply) + 1; cap++) {
        reset(cap);
        request_metadata(58);
        tcp_req_t req = fetch();
        receive(&req, reply, 8);
        assert(records == (cap <= 8));
        receive(&req, reply + 8, sizeof(reply) - 8);
        assert(records == 1 && !pending);
        assert(req.lb_res_bytes == min(cap, sizeof(reply)));
        assert(captured_len == req.lb_res_bytes && memcmp(captured, reply, captured_len) == 0);
        assert(req.protocol_flag_2 == 13 && req.protocol_flag_1 == 58);
    }
}

static void test_inline_response(u32 chunk_size) {
    reset(0);
    request_metadata(0);
    tcp_req_t req = fetch();
    unsigned char reply[160] = {0, 0, 0, 156};
    for (u32 i = sizeof(struct kafka_response_hdr); i < sizeof(reply); i++) {
        reply[i] = (unsigned char)i;
    }
    for (u32 off = 0; off < sizeof(reply); off += chunk_size) {
        const u32 len = min(chunk_size, sizeof(reply) - off);
        receive(&req, reply + off, len);
        assert(records == (off + len >= sizeof(req.rbuf)));
        assert(req.resp_len == min(off + len, sizeof(req.rbuf)));
    }
    assert(records == 1 && !captured_len && !pending);
    assert(req.protocol_flag_2 == 13 && req.protocol_flag_1 == 0);
    assert(req.resp_len == sizeof(req.rbuf));
    assert(memcmp(req.rbuf, reply, sizeof(req.rbuf)) == 0);
}

static void test_unrelated_response(u32 cap) {
    reset(cap);
    request_metadata(58);
    tcp_req_t req = fetch();
    unsigned char reply[] = {0, 0, 0, 5, 0, 0, 0, 57, 1};
    receive(&req, reply, sizeof(reply));
    assert(records == 1 && pending && !captured_len);
    assert(!req.protocol_flag_2 && !req.lb_res_bytes);

    req = fetch();
    reply[7] = 58;
    receive(&req, reply, sizeof(reply));
    assert(records == 2 && !pending && req.protocol_flag_1 == 58);
    assert(req.resp_len == sizeof(reply) && memcmp(req.rbuf, reply, sizeof(reply)) == 0);
}

static void test_matched_header_survives_eviction(u32 cap) {
    reset(cap);
    request_metadata(58);
    tcp_req_t req = fetch();
    const unsigned char reply[] = {0, 0, 0, 10, 0, 0, 0, 58, 1, 2, 3, 4, 5, 6};
    const u32 header = sizeof(struct kafka_response_hdr);
    receive(&req, reply, header);
    assert(!records);
    pending = false;
    receive(&req, reply + header, sizeof(reply) - header);
    assert(records == 1 && last_record.protocol_flag_1 == 58 && last_record.protocol_flag_2 == 13);
    assert(memcmp(cap ? captured : last_record.rbuf, reply, sizeof(reply)) == 0);
}

static void test_pipelined_metadata(u32 cap) {
    reset(cap);
    tcp_req_t req = fetch();
    call_protocol_args_t args = {.protocol_type = k_protocol_type_kafka, .direction = TCP_SEND};
    unsigned char request[] = {0, 0, 0, 11, 0, 1, 0, 13, 0, 0, 0, 56, 0, 0, 0};
    args.u_buf = (u64)request;
    args.bytes_len = sizeof(request);
    req.len = req.req_len = sizeof(request);
    memcpy(req.buf, request, sizeof(request));
    tcp_capture_first(&req, &args);

    request[11] = 57;
    tcp_capture_append(&req, &args);
    request[5] = k_kafka_api_key_metadata;
    request[11] = 58;
    assert(is_kafka(&args.pid_conn.conn, request, sizeof(request), &args.protocol_type, TCP_SEND));
    tcp_capture_append(&req, &args);

    unsigned char reply[] = {0, 0, 0, 10, 0, 0, 0, 56, 1, 2, 3, 4, 5, 6};
    receive(&req, reply, sizeof(reply));
    assert(records == 1 && req.end_monotime_ns && !last_record.protocol_flag_2);
    assert(last_record.req_len == 3 * sizeof(request) && last_record.buf[11] == 56);
    reply[7] = 57;
    receive(&req, reply, sizeof(reply));
    assert(records == 1 && pending && !captured_len);

    // No intervening write. The Metadata header and body arrive in separate reads.
    reply[7] = 58;
    const u32 header = sizeof(struct kafka_response_hdr);
    receive(&req, reply, header);
    assert(records == 1);
    receive(&req, reply + header, sizeof(reply) - header);
    assert(records == 2 && !pending && req.end_monotime_ns);
    assert(last_record.protocol_type == k_protocol_type_kafka);
    assert(last_record.protocol_flag_1 == 58 && last_record.protocol_flag_2 == 13);
    assert(!last_record.len && !last_record.req_len && !last_record.lb_req_bytes);
    assert(last_record.has_large_buffers == (cap != 0));
    assert((cap ? captured_len : last_record.resp_len) == sizeof(reply));
    assert(memcmp(cap ? captured : last_record.rbuf, reply, sizeof(reply)) == 0);

    receive(&req, reply, sizeof(reply));
    assert(records == 2 && captured_len == (cap ? sizeof(reply) : 0));
}

int main(void) {
    bpf_map_lookup_elem_hook = lookup;
    bpf_map_update_elem_hook = update;
    bpf_map_delete_elem_hook = delete_entry;
    bpf_ringbuf_output_hook = output;
    bpf_ktime_ns_value = 1;
    test_split_fetch(k_protocol_type_unknown, k_no_metadata, sizeof(captured));
    test_split_fetch(k_protocol_type_kafka, k_no_metadata, sizeof(captured));
    test_split_fetch(k_protocol_type_kafka, k_pending, 0);
    test_split_fetch(k_protocol_type_kafka, k_pending, sizeof(captured));
    test_split_fetch(k_protocol_type_kafka, k_partial_reply, sizeof(captured));
    test_split_fetch(k_protocol_type_kafka, k_evicted, sizeof(captured));
    test_capture_started_before_kafka_detection();
    test_no_capture_budget();
    test_large_response();
    for (u32 size = 1; size <= k_tcp_res_len; size++) {
        test_inline_response(size);
    }
    test_unrelated_response(0);
    test_unrelated_response(sizeof(captured));
    test_matched_header_survives_eviction(0);
    test_matched_header_survives_eviction(sizeof(captured));
    test_pipelined_metadata(0);
    test_pipelined_metadata(sizeof(captured));
    return 0;
}
