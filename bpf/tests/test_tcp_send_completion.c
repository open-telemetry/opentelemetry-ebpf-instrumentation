// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#include <assert.h>
#include <errno.h>
#include <string.h>
#include <bpfcore/bpf_helpers.h>
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
#include <common/globals.h>
#pragma GCC diagnostic pop
#include <common/common.h>

static enum protocol_type cached_protocol;
static enum protocol_type protocol_type_for_conn_info(const pid_connection_info_t *info) {
    return cached_protocol;
}

static long read_bytes(void *dst, unsigned int len, const void *src) {
    memcpy(dst, src, len);
    return 0;
}
#define bpf_probe_read_kernel read_bytes
#include <generictracer/tcp_send.h>

static tcp_send_snapshot_t scratch;
static tcp_send_snapshot_t pending[2];
static bool present[2];
static bool bpf_send_active[2];
static u64 bpf_send_started[2];
static tcp_req_t request_state;
static bool request_present;
static unsigned int cleared_messages;

static void *lookup(void *map, const void *key) {
    if (map == &tcp_send_snapshot_storage) {
        return &scratch;
    }
    if (map == &pending_tcp_sends) {
        const u64 id = *(const u64 *)key;
        assert(id < 2);
        return present[id] ? &pending[id] : NULL;
    }
    if (map == &active_tcp_bpf_sends) {
        const u64 id = *(const u64 *)key;
        assert(id < 2);
        return bpf_send_active[id] ? &bpf_send_started[id] : NULL;
    }
    if (map == &ongoing_tcp_req) {
        return request_present ? &request_state : NULL;
    }
    return NULL;
}

static long update(void *map, const void *key, const void *value, unsigned long long flags) {
    assert(map == &pending_tcp_sends);
    const u64 id = *(const u64 *)key;
    assert(id < 2);
    pending[id] = *(const tcp_send_snapshot_t *)value;
    present[id] = true;
    return 0;
}

static long remove_entry(void *map, const void *key) {
    if (map == &msg_buffers) {
        const egress_key_t *message = key;
        assert(message->s_port == 12345 && message->d_port == 27017);
        cleared_messages++;
        return 0;
    }
    assert(map == &pending_tcp_sends);
    const u64 id = *(const u64 *)key;
    assert(id < 2);
    present[id] = false;
    return 0;
}

int main(void) {
    bpf_map_lookup_elem_hook = lookup;
    bpf_map_update_elem_hook = update;
    bpf_map_delete_elem_hook = remove_entry;
    unsigned char wire[2 * k_iovec_max_len];
    memset(wire, 'x', sizeof(wire));
    const unsigned char header[k_mongo_wire_header_len] = {
        0, 0x40, 0, 0, 10, 0, 0, 0, 0, 0, 0, 0, 0xd4, 7, 0, 0};
    memcpy(wire, header, sizeof(header));
    const send_args_t args = {
        .p_conn.conn = {.s_port = 27017, .d_port = 12345}, .sock_ptr = 123, .orig_dport = 27017};
    assert(tcp_send_needs_completion(&args.p_conn, wire, sizeof(wire)));
    assert(tcp_send_needs_completion(&args.p_conn, wire, 8));
    cached_protocol = k_protocol_type_http;
    assert(!tcp_send_needs_completion(&args.p_conn, wire, 8));
    request_present = true;
    request_state.direction = TCP_SEND;
    request_state.len = 8;
    assert(tcp_send_needs_completion(&args.p_conn, wire + 8, sizeof(wire) - 8));
    request_state.mongo_legacy = true;
    assert(tcp_send_needs_completion(&args.p_conn, wire + sizeof(header), 8));
    wire[12] = k_mongo_op_msg & 0xff;
    assert(!tcp_send_needs_completion(&args.p_conn, wire, sizeof(wire)));
    wire[12] = k_mongo_op_query & 0xff;

    const int failures[] = {-EAGAIN, -EPIPE, 0};
    for (u32 i = 0; i < sizeof(failures) / sizeof(failures[0]); ++i) {
        tcp_stage_send(0, &args, wire, sizeof(wire), bpf_ktime_ns_value);
        assert(tcp_complete_send(0, failures[i]) == NULL);
        assert(!present[0]);
    }

    bpf_ktime_ns_value = 100;
    tcp_stage_send(0, &args, wire, sizeof(wire), bpf_ktime_ns_value);
    const u32 accepted = sizeof(header) + 1;
    tcp_send_snapshot_t *completed = tcp_complete_send(0, accepted);
    assert(completed && !present[0]);
    assert(completed->captured_len == accepted);
    assert(completed->sent_len == accepted);
    assert(completed->observed == 100);
    assert(!memcmp(completed->buf, wire, accepted));

    // Retry the unsent suffix; staging on another thread must not replace it.
    tcp_stage_send(0, &args, wire + accepted, sizeof(wire) - accepted, bpf_ktime_ns_value);
    bpf_ktime_ns_value = 200;
    tcp_stage_send(1, &args, wire, sizeof(wire), bpf_ktime_ns_value);
    completed = tcp_complete_send(0, sizeof(wire) - accepted);
    assert(completed && completed->captured_len == k_iovec_max_len);
    assert(completed->sent_len == sizeof(wire) - accepted);
    assert(completed->observed == 100);
    assert(!memcmp(completed->buf, wire + accepted, completed->captured_len));
    assert(present[1]);
    completed = tcp_complete_send(1, sizeof(wire));
    assert(completed && completed->sent_len == sizeof(wire));
    assert(completed->observed == 200);
    assert(!present[1]);
    assert(cleared_messages == sizeof(failures) / sizeof(failures[0]) + 3);

    // No paired entry means the backup must publish directly.
    assert(!tcp_stage_bpf_send(0, &args, wire, sizeof(wire)));
    assert(!present[0]);
    bpf_send_active[0] = true;
    bpf_send_started[0] = 300;
    bpf_ktime_ns_value = 400;
    assert(!tcp_stage_bpf_send(1, &args, wire, sizeof(wire)));

    // The entry couldn't read the buffer; stage its sk_msg prefix at the backup.
    tcp_stage_send(0, &args, NULL, 0, bpf_send_started[0]);
    assert(present[0] && pending[0].captured_len == 0);
    assert(tcp_stage_bpf_send(0, &args, wire, sizeof(wire)));
    assert(present[0]);
    completed = tcp_complete_send(0, accepted);
    assert(completed && completed->captured_len == accepted);
    assert(completed->sent_len == accepted);
    assert(completed->observed == bpf_send_started[0]);
    assert(!memcmp(completed->buf, wire, accepted));
    assert(!present[0]);
    for (u32 i = 0; i < sizeof(failures) / sizeof(failures[0]); ++i) {
        assert(tcp_stage_bpf_send(0, &args, wire, sizeof(wire)));
        assert(tcp_complete_send(0, failures[i]) == NULL);
        assert(!present[0]);
    }

    // A retry covered by apply_bytes can complete without a new backup prefix.
    tcp_stage_send(0, &args, NULL, 0, bpf_send_started[0]);
    completed = tcp_complete_send(0, accepted);
    assert(completed && completed->captured_len == 0);
    assert(completed->sent_len == accepted);
    assert(completed->observed == bpf_send_started[0]);
    assert(!present[0]);

    request_present = false;
    cached_protocol = k_protocol_type_http;
    const unsigned char http[] = "GET / HTTP/1.1\r\n";
    assert(!tcp_stage_bpf_send(0, &args, http, sizeof(http)));
    return 0;
}
