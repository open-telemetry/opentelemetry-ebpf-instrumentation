// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// The Go uprobes see every read and write of an HTTP connection. Each message must reach the
// ring buffer only up to http_max_captured_bytes, however many reads or writes carry it.
//
// Run from repo root:
//   make -C bpf/tests bpf_go_large_buffer_cap && bpf/tests/bpf_go_large_buffer_cap

#include <assert.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>
#include <common/large_buffers.h>

static inline u32 bpf_get_prandom_u32(void) {
    return 0;
}

static inline long bpf_loop(u32 nr_loops, void *cb, void *ctx, u64 flags) {
    return 0;
}

struct pt_regs {
    u64 bx;
};

struct super_block {
    u32 s_dev;
};

struct inode {
    unsigned long i_ino;
    struct super_block *i_sb;
};

struct mm_struct {
    struct file *exe_file;
};

struct uprobe_task {
    unsigned long vaddr;
};

struct trace_uprobe {
    struct inode *inode;
};

struct uprobe_dispatch_data {
    struct trace_uprobe *tu;
};

static long read_bytes(void *dst, u32 len, const void *src) {
    memcpy(dst, src, len);
    return 0;
}

enum { k_limit = 2048, k_h2_stream_id = 7 };

static u32 limit = k_limit;

#define GO_PARAM2(x) ((void *)(x)->bx)
#define bpf_probe_read read_bytes
#define bpf_probe_read_user read_bytes
#define http_max_captured_bytes limit
#include <gotracer/go_large_buffer.h>

typedef struct direction_stats {
    u32 events;
    u32 inits;
    u32 bytes; // since the last init
} direction_stats_t;

static go_large_buffer_req_t state;
static bool has_state;
static bool http2_conn;
static bool ringbuf_full;
static direction_stats_t stats[2];

static const char k_request[] = "POST /v1/items HTTP/1.1\r\nHost: test\r\n\r\n";
static const char k_response[] = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
static char body[2 * k_large_buf_per_emit_max];

enum { k_request_len = sizeof(k_request) - 1, k_response_len = sizeof(k_response) - 1 };

static void *lookup(void *map, const void *key) {
    static _Alignas(tcp_large_buffer_t) unsigned char scratch[k_large_buf_max_size];
    if (map == &tcp_large_buffers_storage) {
        return scratch;
    }
    if (map == &go_http2_client_connections) {
        return http2_conn ? &http2_conn : NULL;
    }
    return map == &ongoing_large_buffers && has_state ? &state : NULL;
}

static long update(void *map, const void *key, const void *value, unsigned long long flags) {
    if (map == &ongoing_large_buffers) {
        state = *(const go_large_buffer_req_t *)value;
        has_state = true;
    }
    return 0;
}

static long output(void *rb, void *data, unsigned long long size, unsigned long long flags) {
    if (ringbuf_full) {
        return -1;
    }

    const tcp_large_buffer_t *chunk = data;
    direction_stats_t *s = &stats[chunk->direction];

    if (chunk->action == k_large_buf_action_init) {
        s->inits++;
        s->bytes = 0;
    }
    s->events++;
    s->bytes += chunk->len;
    return 0;
}

static void reset(void) {
    memset(&state, 0, sizeof(state));
    memset(stats, 0, sizeof(stats));
    memset(body, 'x', sizeof(body));
    has_state = false;
    http2_conn = false;
    ringbuf_full = false;
    limit = k_limit;
}

static void ship(const char *buf, u32 len, u8 direction) {
    go_addr_key_t g_key = {};
    connection_info_t conn = {.s_port = 8080, .d_port = 40000};

    if (!http_large_buffer_skip(len)) {
        send_http_large_buffers_if_needed(&g_key, &conn, (void *)buf, len, direction);
    }
}

static void streamed_response_stops_at_the_limit(void) {
    reset();
    ship(k_request, k_request_len, TCP_RECV);
    ship(k_response, k_response_len, TCP_SEND);
    for (int i = 0; i < 100; i++) {
        ship(body, 1000, TCP_SEND);
    }

    assert(stats[TCP_RECV].bytes == k_request_len);
    assert(stats[TCP_SEND].bytes == k_limit);
    // headers, two whole writes and the part of the third that fits
    assert(stats[TCP_SEND].events == 4);

    // the next message on the connection has its own total
    ship(k_response, k_response_len, TCP_SEND);
    ship(body, 1000, TCP_SEND);
    assert(stats[TCP_SEND].bytes == k_response_len + 1000);
}

static void oversized_message_start_is_cut(void) {
    static char flush[2 * k_limit];

    reset();
    memset(flush, 'x', sizeof(flush));
    memcpy(flush, k_request, k_request_len);
    ship(flush, sizeof(flush), TCP_RECV);
    assert(stats[TCP_RECV].inits == 1);
    assert(stats[TCP_RECV].bytes == k_limit);
    assert(has_state);

    memcpy(flush, k_response, k_response_len);
    ship(flush, sizeof(flush), TCP_SEND);
    ship(body, 10, TCP_SEND);
    assert(stats[TCP_SEND].inits == 1);
    assert(stats[TCP_SEND].bytes == k_limit);
}

static void oversized_body_is_cut(void) {
    reset();
    ship(k_request, k_request_len, TCP_RECV);
    ship(body, sizeof(body), TCP_RECV);
    assert(stats[TCP_RECV].inits == 1);
    assert(stats[TCP_RECV].bytes == k_limit);
}

// one probe sends at most k_large_buf_per_emit_max, the rest must not use up the limit
static void unsent_bytes_do_not_count(void) {
    reset();
    limit = k_large_buf_max_http_captured_bytes;
    ship(k_request, k_request_len, TCP_RECV);
    ship(body, sizeof(body), TCP_RECV);
    assert(stats[TCP_RECV].bytes == k_request_len + k_large_buf_per_emit_max);

    for (int i = 0; i < 10; i++) {
        ship(body, sizeof(body), TCP_RECV);
    }
    assert(stats[TCP_RECV].bytes == limit);
}

static void ship_lost(const char *buf, u32 len, u8 direction) {
    ringbuf_full = true;
    ship(buf, len, direction);
    ringbuf_full = false;
}

static void lost_chunks_do_not_count(void) {
    reset();
    ship_lost(k_request, k_request_len, TCP_RECV);
    for (int i = 0; i < 10; i++) {
        ship(body, 1000, TCP_RECV);
    }
    assert(stats[TCP_RECV].bytes == k_limit);

    ship(k_response, k_response_len, TCP_SEND);
    ship_lost(body, 1000, TCP_SEND);
    for (int i = 0; i < 10; i++) {
        ship(body, 1000, TCP_SEND);
    }
    assert(stats[TCP_SEND].bytes == k_limit);
}

// net/http's background read takes one byte into its own buffer, neither part looks like HTTP
static void request_with_a_missed_start_has_its_own_total(void) {
    static const char first_byte[MIN_HTTP2_SIZE] = {'P'};

    reset();
    ship(k_request, k_request_len, TCP_RECV);
    ship(body, sizeof(body), TCP_RECV);
    ship(k_response, k_response_len, TCP_SEND);

    const u32 before = stats[TCP_RECV].bytes;
    ship(first_byte, 1, TCP_RECV);
    ship(k_request + 1, k_request_len - 1, TCP_RECV);
    assert(stats[TCP_RECV].inits == 1);
    assert(stats[TCP_RECV].bytes == before + k_request_len);
}

static void http2_drops_oversized_chunks(void) {
    reset();
    http2_conn = true;
    has_state = true;
    state.event_type = k_lb_event_type_client;
    body[k_h2_frame_stream_id_offset + 3] = k_h2_stream_id;

    ship(body, k_limit, TCP_RECV);
    assert(stats[TCP_RECV].events == 0);

    for (int i = 0; i < 100; i++) {
        ship(body, 1000, TCP_RECV);
    }
    assert(stats[TCP_RECV].bytes == k_limit);
}

int main(void) {
    bpf_map_lookup_elem_hook = lookup;
    bpf_map_update_elem_hook = update;
    bpf_ringbuf_output_hook = output;

    streamed_response_stops_at_the_limit();
    oversized_message_start_is_cut();
    oversized_body_is_cut();
    unsent_bytes_do_not_count();
    lost_chunks_do_not_count();
    request_with_a_missed_start_has_its_own_total();
    http2_drops_oversized_chunks();

    printf("OK: %s\n", __FILE__);
    return 0;
}
