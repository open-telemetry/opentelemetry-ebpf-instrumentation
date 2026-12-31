// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#include <assert.h>
#include <stdio.h>
#include <string.h>

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_core_read.h>
#include <bpfcore/bpf_helpers.h>

static struct pid test_dummy_pid;
#undef BPF_CORE_READ
#define BPF_CORE_READ(src, ...)                                                                    \
    ({                                                                                             \
        __typeof__(___bpf_apply(___bpf_arrow, ___bpf_narg(__VA_ARGS__))(src,                       \
                                                                        ##__VA_ARGS__)) __r = {};  \
        (void)(src);                                                                               \
        _Generic((__r), struct pid *: &test_dummy_pid, default: (__r));                            \
    })

#ifndef LIBBPF_PIN_BY_NAME
#define LIBBPF_PIN_BY_NAME 1
#endif

static inline u32 bpf_get_prandom_u32(void) {
    return 0;
}
static inline long bpf_loop(u32 n, void *cb, void *ctx, u64 flags) {
    (void)n;
    (void)cb;
    (void)ctx;
    (void)flags;
    return 0;
}

static inline long zero_probe_read_kernel(void *dst, unsigned int sz, const void *src) {
    (void)src;
    memset(dst, 0, sz);
    return 0;
}
#define bpf_probe_read_kernel zero_probe_read_kernel
volatile const u64 max_transaction_time = 5000000000ULL;
volatile const u32 high_request_volume = 0;
#define OBI_TEST_REAL_TRACE_LIFECYCLE 1
#define OBI_TEST_REAL_TRACE_PARENT 1
#include <maps/job_contexts.h>
#include <maps/ongoing_http2_connections.h>
#define g_job_traces_enabled true
#include <common/trace_lifecycle.h>
#include <common/trace_parent.h>
static void (*before_add)(void *);
#define __sync_fetch_and_add(ptr, value)                                                           \
    ({                                                                                             \
        if (before_add)                                                                            \
            before_add(ptr);                                                                       \
        __sync_fetch_and_add(ptr, value);                                                          \
    })
#include <generictracer/http_server_trace.h>
#undef __sync_fetch_and_add
#include <generictracer/tcp_trace_cleanup.h>

enum {
    k_max_entries = 16,
    k_max_key = 128,
    k_max_val = 1024,
};

typedef struct test_entry {
    int used;
    _Alignas(8) unsigned char key[k_max_key];
    _Alignas(8) unsigned char val[k_max_val];
} test_entry_t;

typedef struct test_map {
    void *map;
    size_t key_size;
    size_t val_size;
    test_entry_t entries[k_max_entries];
} test_map_t;

static test_map_t test_maps[16];
static int num_test_maps;

static void register_map(void *map, size_t key_size, size_t val_size) {
    assert(num_test_maps < (int)(sizeof(test_maps) / sizeof(test_maps[0])));
    assert(key_size <= k_max_key && val_size <= k_max_val);
    test_map_t *m = &test_maps[num_test_maps++];
    memset(m, 0, sizeof(*m));
    m->map = map;
    m->key_size = key_size;
    m->val_size = val_size;
}

static test_map_t *find_map(void *map) {
    for (int i = 0; i < num_test_maps; i++) {
        if (test_maps[i].map == map) {
            return &test_maps[i];
        }
    }
    return NULL;
}

static void *mock_lookup(void *map, const void *key) {
    test_map_t *m = find_map(map);
    if (!m) {
        return NULL;
    }
    for (int i = 0; i < k_max_entries; i++) {
        if (m->entries[i].used && memcmp(m->entries[i].key, key, m->key_size) == 0) {
            return m->entries[i].val;
        }
    }
    return NULL;
}

static long mock_update(void *map, const void *key, const void *val, unsigned long long flags) {
    test_map_t *m = find_map(map);
    if (!m) {
        return 0;
    }
    int free_idx = -1;
    for (int i = 0; i < k_max_entries; i++) {
        if (m->entries[i].used && memcmp(m->entries[i].key, key, m->key_size) == 0) {
            if (flags == BPF_NOEXIST) {
                return -1;
            }
            memcpy(m->entries[i].val, val, m->val_size);
            return 0;
        }
        if (!m->entries[i].used && free_idx < 0) {
            free_idx = i;
        }
    }
    assert(free_idx >= 0);
    m->entries[free_idx].used = 1;
    memcpy(m->entries[free_idx].key, key, m->key_size);
    memcpy(m->entries[free_idx].val, val, m->val_size);
    return 0;
}

static long mock_delete(void *map, const void *key) {
    test_map_t *m = find_map(map);
    if (!m) {
        return 0;
    }
    for (int i = 0; i < k_max_entries; i++) {
        if (m->entries[i].used && memcmp(m->entries[i].key, key, m->key_size) == 0) {
            m->entries[i].used = 0;
            return 0;
        }
    }
    return -1;
}

static void reset_maps(void) {
    num_test_maps = 0;
    register_map(
        &ongoing_http2_connections, sizeof(pid_connection_info_t), sizeof(http2_conn_info_data_t));
    register_map(&http2_claim_slots, sizeof(http2_claim_slot_t), sizeof(u32));
    register_map(&http2_close_tokens, sizeof(u64), sizeof(u32));
    register_map(&http2_server_claims, sizeof(u64), sizeof(http2_server_claims_t));
    register_map(&http2_server_claims_init_storage, sizeof(u32), sizeof(http2_server_claims_t));
    mock_update(&http2_server_claims_init_storage, &(u32){0}, &(http2_server_claims_t){0}, BPF_ANY);
    register_map(&server_traces, sizeof(trace_key_t), sizeof(tp_info_pid_t));
    register_map(&http1_server_claims, sizeof(server_trace_span_key_t), sizeof(u8));
    register_map(&server_trace_spans, sizeof(server_trace_span_key_t), sizeof(trace_key_t));
    register_map(&trace_map, sizeof(trace_map_key_t), sizeof(tp_info_pid_t));
    register_map(&traces_ctx_v1, sizeof(u64), sizeof(obi_ctx_info_t));
    register_map(&ongoing_tcp_req, sizeof(pid_connection_info_t), sizeof(tcp_req_t));
    register_map(&java_tasks, sizeof(pid_key_t), sizeof(pid_key_t));
    register_map(&job_contexts, sizeof(pid_key_t), sizeof(job_context_t));
    register_map(&clone_map, sizeof(pid_key_t), sizeof(pid_key_t));
    register_map(
        &cp_support_connect_info, sizeof(pid_connection_info_t), sizeof(cp_support_data_t));
    bpf_map_lookup_elem_hook = mock_lookup;
    bpf_map_update_elem_hook = mock_update;
    bpf_map_delete_elem_hook = mock_delete;
    g_traces_ctx_v1_enabled = true;
    bpf_current_pid_tgid_value = ((u64)4242 << 32) | 4242;
}

static tp_info_pid_t make_tp(u8 tag, u8 req_type, u64 ts) {
    tp_info_pid_t tp = {0};
    memset(tp.tp.trace_id, tag, TRACE_ID_SIZE_BYTES);
    memset(tp.tp.span_id, (u8)(tag + 0x80), SPAN_ID_SIZE_BYTES);
    tp.tp.ts = ts;
    tp.tp.flags = 1;
    tp.pid = 4242;
    tp.valid = 1;
    tp.req_type = req_type;
    return tp;
}

static http_info_t make_http_info(const tp_info_pid_t *tp) {
    http_info_t info = {0};
    info.type = k_event_type_http_request;
    info.tp = tp->tp;
    info.start_monotime_ns = tp->tp.ts;
    return info;
}

static void test_sticky_conflict_and_out_of_order_drain(void) {
    reset_maps();
    connection_info_t conn = {.s_port = 40001, .d_port = 8080};
    trace_key_t t_key = {0};
    const u64 pid_tgid = bpf_current_pid_tgid_value;

    tp_info_pid_t r1 = make_tp(0x11, k_event_type_http_request, 1000);
    tp_info_pid_t r2 = make_tp(0x22, k_event_type_http_request, 1010);
    tp_info_pid_t r3 = make_tp(0x33, k_event_type_http_request, 1020);
    tp_info_pid_t r4 = make_tp(0x44, k_event_type_http_request, 1030);
    tp_info_pid_t r5 = make_tp(0x55, k_event_type_http_request, 1040);

    server_or_client_trace(
        k_event_type_http_request, &conn, k_lw_thread_none, &r1, 0, 8080, 0, BPF_ANY);
    tp_info_pid_t *st = mock_lookup(&server_traces, &t_key);
    assert(st && st->valid == 1 && st->in_flight == 1);
    assert(mock_lookup(&traces_ctx_v1, &pid_tgid) != NULL);

    // 2nd overlapping request invalidates and sets in_flight=2, clearing obi_ctx.
    server_or_client_trace(
        k_event_type_http_request, &conn, k_lw_thread_none, &r2, 0, 8080, 0, BPF_ANY);
    st = mock_lookup(&server_traces, &t_key);
    assert(st && st->valid == 0 && st->in_flight == 2);
    assert(mock_lookup(&traces_ctx_v1, &pid_tgid) == NULL);

    // 3rd overlapping request keeps conflict sticky (no overwrite) and bumps in_flight=3.
    server_or_client_trace(
        k_event_type_http_request, &conn, k_lw_thread_none, &r3, 0, 8080, 0, BPF_ANY);
    st = mock_lookup(&server_traces, &t_key);
    assert(st && st->valid == 0 && st->in_flight == 3);
    assert(st->tp.trace_id[0] == 0x11);

    // R1 responds first: in_flight drops to 2, slot remains invalid; delayed close must not delete.
    http_info_t h1 = make_http_info(&r1);
    mark_http_server_thread_trace_response_sent(&h1);
    st = mock_lookup(&server_traces, &t_key);
    assert(st && st->valid == 0 && st->in_flight == 2);
    cleanup_http_server_thread_trace_for_key(&h1, &t_key);
    st = mock_lookup(&server_traces, &t_key);
    assert(st && st->valid == 0 && st->in_flight == 2);

    // R4 arrives while R2 and R3 are still open: conflict stays sticky, in_flight=3.
    server_or_client_trace(
        k_event_type_http_request, &conn, k_lw_thread_none, &r4, 0, 8080, 0, BPF_ANY);
    st = mock_lookup(&server_traces, &t_key);
    assert(st && st->valid == 0 && st->in_flight == 3);

    // R2 aborts without response (keep_responded=false): in_flight=2.
    http_info_t h2 = make_http_info(&r2);
    release_http_server_thread_trace(&h2, false);
    st = mock_lookup(&server_traces, &t_key);
    assert(st && st->valid == 0 && st->in_flight == 2);

    // R3 and R4 finish: conflict drains to valid=0, in_flight=0 cleanly.
    http_info_t h3 = make_http_info(&r3);
    http_info_t h4 = make_http_info(&r4);
    mark_http_server_thread_trace_response_sent(&h3);
    st = mock_lookup(&server_traces, &t_key);
    assert(st && st->valid == 0 && st->in_flight == 1);
    mark_http_server_thread_trace_response_sent(&h4);
    st = mock_lookup(&server_traces, &t_key);
    assert(st && st->valid == 0 && st->in_flight == 0);

    // Sequential R5 installs cleanly and recovers correlation.
    server_or_client_trace(
        k_event_type_http_request, &conn, k_lw_thread_none, &r5, 0, 8080, 0, BPF_ANY);
    st = mock_lookup(&server_traces, &t_key);
    assert(st && st->valid == 1 && st->in_flight == 1 && st->tp.trace_id[0] == 0x55);
}

static void test_rolling_window_drain_and_recovery(void) {
    reset_maps();
    const u64 s = 1000000000ULL;
    connection_info_t conn = {.s_port = 40003, .d_port = 8080};
    trace_key_t t_key = {0};

    tp_info_pid_t a = make_tp(0x01, k_event_type_http_request, 1 * s);
    tp_info_pid_t b = make_tp(0x02, k_event_type_http_request, 4 * s);
    tp_info_pid_t c = make_tp(0x03, k_event_type_http_request, 7 * s);
    tp_info_pid_t d = make_tp(0x04, k_event_type_http_request, 8 * s);

    server_or_client_trace(
        k_event_type_http_request, &conn, k_lw_thread_none, &a, 0, 8080, 0, BPF_ANY);
    server_or_client_trace(
        k_event_type_http_request, &conn, k_lw_thread_none, &b, 0, 8080, 0, BPF_ANY);
    server_or_client_trace(
        k_event_type_http_request, &conn, k_lw_thread_none, &c, 0, 8080, 0, BPF_ANY);
    tp_info_pid_t *st = mock_lookup(&server_traces, &t_key);
    assert(st && st->valid == 0 && st->in_flight == 3);

    // Total span (7s - 1s = 6s > 5s max_transaction_time), yet all 3 belong to this generation.
    release_server_thread_trace_by_key(&t_key, &a.tp, true);
    release_server_thread_trace_by_key(&t_key, &b.tp, true);
    release_server_thread_trace_by_key(&t_key, &c.tp, true);
    st = mock_lookup(&server_traces, &t_key);
    assert(st && st->valid == 0 && st->in_flight == 0);

    // Next sequential request recovers cleanly.
    server_or_client_trace(
        k_event_type_http_request, &conn, k_lw_thread_none, &d, 0, 8080, 0, BPF_ANY);
    st = mock_lookup(&server_traces, &t_key);
    assert(st && st->valid == 1 && st->in_flight == 1 && st->tp.trace_id[0] == 0x04);
}

static void test_in_flight_saturation_and_duplicate_release(void) {
    reset_maps();
    const u64 s = 1000000000ULL;
    connection_info_t conn = {.s_port = 40004, .d_port = 8080};
    trace_key_t t_key = {0};

    tp_info_pid_t a = make_tp(0x01, k_event_type_http_request, 1 * s);
    tp_info_pid_t b = make_tp(0x02, k_event_type_http_request, 2 * s);
    tp_info_pid_t c = make_tp(0x03, k_event_type_http_request, 3 * s);
    tp_info_pid_t d = make_tp(0x04, k_event_type_http_request, 4 * s);

    server_or_client_trace(
        k_event_type_http_request, &conn, k_lw_thread_none, &a, 0, 8080, 0, BPF_ANY);
    server_or_client_trace(
        k_event_type_http_request, &conn, k_lw_thread_none, &b, 0, 8080, 0, BPF_ANY);
    tp_info_pid_t *st = mock_lookup(&server_traces, &t_key);
    assert(st);
    st->in_flight = 0xffffffffU;

    // Must saturate at UINT32_MAX without wrapping to 0.
    server_or_client_trace(
        k_event_type_http_request, &conn, k_lw_thread_none, &c, 0, 8080, 0, BPF_ANY);
    st = mock_lookup(&server_traces, &t_key);
    assert(st && st->valid == 0 && st->in_flight == 0xffffffffU);
    assert(st->last_ts == 2 * s);
    server_trace_span_key_t c_span_key = {0};
    server_trace_span_key_init(&c_span_key, t_key.p_key.pid, t_key.p_key.ns, &c.tp);
    assert(mock_lookup(&server_trace_spans, &c_span_key) == NULL);

    // Continuous sequential traffic within max_transaction_time must not refresh
    // last_ts on a saturated slot, so the slot still expires once max_transaction_time
    // has elapsed since the original last_ts (2s).
    tp_info_pid_t e = make_tp(0x05, k_event_type_http_request, 6 * s);
    tp_info_pid_t f = make_tp(0x06, k_event_type_http_request, 8 * s);
    server_or_client_trace(
        k_event_type_http_request, &conn, k_lw_thread_none, &d, 0, 8080, 0, BPF_ANY);
    server_or_client_trace(
        k_event_type_http_request, &conn, k_lw_thread_none, &e, 0, 8080, 0, BPF_ANY);
    st = mock_lookup(&server_traces, &t_key);
    assert(st && st->valid == 0 && st->in_flight == 0xffffffffU && st->last_ts == 2 * s);

    // 8s - 2s = 6s > 5s max_transaction_time (despite only 2s since request e):
    // must expire cleanly and restore correlation.
    server_or_client_trace(
        k_event_type_http_request, &conn, k_lw_thread_none, &f, 0, 8080, 0, BPF_ANY);
    st = mock_lookup(&server_traces, &t_key);
    assert(st && st->valid == 1 && st->in_flight == 1 && st->tp.trace_id[0] == 0x06);

    // Duplicate releases of the same request must not over-decrement in_flight.
    reset_maps();
    server_or_client_trace(
        k_event_type_http_request, &conn, k_lw_thread_none, &a, 0, 8080, 0, BPF_ANY);
    server_or_client_trace(
        k_event_type_http_request, &conn, k_lw_thread_none, &b, 0, 8080, 0, BPF_ANY);
    release_server_thread_trace_by_key(&t_key, &a.tp, true);
    release_server_thread_trace_by_key(&t_key, &a.tp, true);
    st = mock_lookup(&server_traces, &t_key);
    assert(st && st->valid == 0 && st->in_flight == 1);

    release_server_thread_trace_by_key(&t_key, &b.tp, true);
    release_server_thread_trace_by_key(&t_key, &b.tp, true);
    st = mock_lookup(&server_traces, &t_key);
    assert(st && st->valid == 0 && st->in_flight == 0);
}

static long forbid_server_traces_delete(void *map, const void *key) {
    assert(map != &server_traces);
    return mock_delete(map, key);
}

static void test_zero_boundary_has_no_delete_race(void) {
    reset_maps();
    connection_info_t conn = {.s_port = 40005, .d_port = 8080};
    trace_key_t t_key = {0};

    tp_info_pid_t a = make_tp(0x01, k_event_type_http_request, 1000);
    tp_info_pid_t b = make_tp(0x02, k_event_type_http_request, 1010);
    tp_info_pid_t c = make_tp(0x03, k_event_type_http_request, 1020);

    server_or_client_trace(
        k_event_type_http_request, &conn, k_lw_thread_none, &a, 0, 8080, 0, BPF_ANY);
    server_or_client_trace(
        k_event_type_http_request, &conn, k_lw_thread_none, &b, 0, 8080, 0, BPF_ANY);
    release_server_thread_trace_by_key(&t_key, &a.tp, true);

    // Draining 1 -> 0 must never call bpf_map_delete_elem on server_traces, so a
    // concurrent replacement on another CPU cannot be deleted at the zero boundary.
    bpf_map_delete_elem_hook = forbid_server_traces_delete;
    release_server_thread_trace_by_key(&t_key, &b.tp, true);
    bpf_map_delete_elem_hook = mock_delete;

    server_or_client_trace(
        k_event_type_http_request, &conn, k_lw_thread_none, &c, 0, 8080, 0, BPF_ANY);
    tp_info_pid_t *st = mock_lookup(&server_traces, &t_key);
    assert(st && st->valid == 1 && st->in_flight == 1 && st->tp.trace_id[0] == 0x03);
}

static void test_stale_conflict_expires_and_ancient_zombie_ignored(void) {
    reset_maps();
    connection_info_t conn = {.s_port = 40002, .d_port = 8080};
    trace_key_t t_key = {0};

    tp_info_pid_t r1 = make_tp(0x11, k_event_type_http_request, 1000);
    tp_info_pid_t r2 = make_tp(0x22, k_event_type_http_request, 1010);
    server_or_client_trace(
        k_event_type_http_request, &conn, k_lw_thread_none, &r1, 0, 8080, 0, BPF_ANY);
    server_or_client_trace(
        k_event_type_http_request, &conn, k_lw_thread_none, &r2, 0, 8080, 0, BPF_ANY);

    // R1 hangs past max_transaction_time; R3 arrives after expiry and replaces the stale slot.
    const u64 later = 1010 + max_transaction_time + 100;
    tp_info_pid_t r3 = make_tp(0x33, k_event_type_http_request, later);
    tp_info_pid_t r4 = make_tp(0x44, k_event_type_http_request, later + 10);
    server_or_client_trace(
        k_event_type_http_request, &conn, k_lw_thread_none, &r3, 0, 8080, 0, BPF_ANY);
    tp_info_pid_t *st = mock_lookup(&server_traces, &t_key);
    assert(st && st->valid == 1 && st->in_flight == 1 && st->tp.trace_id[0] == 0x33);

    // R4 creates a new conflict (in_flight=2).
    server_or_client_trace(
        k_event_type_http_request, &conn, k_lw_thread_none, &r4, 0, 8080, 0, BPF_ANY);
    st = mock_lookup(&server_traces, &t_key);
    assert(st && st->valid == 0 && st->in_flight == 2);

    // Ancient zombie R1 finally closes: must NOT decrement R3/R4's in_flight count.
    http_info_t h1 = make_http_info(&r1);
    release_http_server_thread_trace(&h1, false);
    st = mock_lookup(&server_traces, &t_key);
    assert(st && st->valid == 0 && st->in_flight == 2);
}

static void test_raw_tcp_preserves_active_http_trace(void) {
    reset_maps();
    connection_info_t conn1 = {.s_port = 40010, .d_port = 8080};
    connection_info_t conn2 = {.s_port = 40011, .d_port = 8080};
    trace_key_t t_key = {0};

    tp_info_pid_t http1 = make_tp(0x11, k_event_type_http_request, 1000);
    tp_info_pid_t tls_handshake = make_tp(0xaa, k_event_type_tcp_request, 1005);

    server_or_client_trace(
        k_event_type_http_request, &conn1, k_lw_thread_none, &http1, 0, 8080, 0, BPF_ANY);
    // Raw TCP/TLS handshake arriving while HTTP is active must not overwrite server_traces.
    server_or_client_trace(
        k_event_type_http_request, &conn2, k_lw_thread_none, &tls_handshake, 0, 8080, 0, BPF_ANY);

    tp_info_pid_t *st = mock_lookup(&server_traces, &t_key);
    assert(st && st->valid == 1 && st->in_flight == 1 && st->req_type == k_event_type_http_request);
    assert(st->tp.trace_id[0] == 0x11);
}

static void test_owner_checked_tcp_trace_cleanup(void) {
    reset_maps();
    pid_connection_info_t p_conn1 = {.conn = {.s_port = 40020, .d_port = 8443}, .pid = 4242};
    pid_connection_info_t p_conn2 = {.conn = {.s_port = 40021, .d_port = 8443}, .pid = 4242};
    trace_key_t t_key = {0};
    const u64 pid_tgid = bpf_current_pid_tgid_value;

    // Conn1 has an active HTTP request in server_traces, trace_map, and obi_ctx.
    tp_info_pid_t http1 = make_tp(0x11, k_event_type_http_request, 1000);
    set_trace_info_for_connection(&p_conn1.conn, TRACE_TYPE_SERVER, &http1);
    server_or_client_trace(
        k_event_type_http_request, &p_conn1.conn, k_lw_thread_none, &http1, 0, 8443, 0, BPF_ANY);

    // Conn2 had an earlier TLS handshake recorded in ongoing_tcp_req with a different trace/span.
    tp_info_pid_t tls2 = make_tp(0xaa, k_event_type_tcp_request, 900);
    tcp_req_t tcp2 = {0};
    tcp2.direction = TCP_RECV;
    tcp2.tp = tls2.tp;
    mock_update(&ongoing_tcp_req, &p_conn2, &tcp2, BPF_ANY);
    set_trace_info_for_connection(&p_conn2.conn, TRACE_TYPE_SERVER, &tls2);

    // Cleanup for conn2's TLS handshake must delete conn2's trace_map entry,
    // while preserving conn1's HTTP trace in server_traces and obi_ctx.
    cleanup_tcp_trace_info_if_needed(&p_conn2);
    assert(trace_info_for_connection(&p_conn2.conn, TRACE_TYPE_SERVER) == NULL);
    tp_info_pid_t *st = mock_lookup(&server_traces, &t_key);
    assert(st && st->valid == 1 && st->tp.trace_id[0] == 0x11);
    assert(mock_lookup(&traces_ctx_v1, &pid_tgid) != NULL);

    // Conversely, when server_traces DOES belong to a TCP handshake, cleanup deletes it.
    reset_maps();
    tp_info_pid_t tls1 = make_tp(0xbb, k_event_type_tcp_request, 950);
    tcp_req_t tcp1 = {0};
    tcp1.direction = TCP_RECV;
    tcp1.tp = tls1.tp;
    mock_update(&ongoing_tcp_req, &p_conn1, &tcp1, BPF_ANY);
    set_trace_info_for_connection(&p_conn1.conn, TRACE_TYPE_SERVER, &tls1);
    server_or_client_trace(
        k_event_type_http_request, &p_conn1.conn, k_lw_thread_none, &tls1, 0, 8443, 0, BPF_ANY);
    assert(mock_lookup(&server_traces, &t_key) != NULL);
    assert(mock_lookup(&traces_ctx_v1, &pid_tgid) != NULL);

    cleanup_tcp_trace_info_if_needed(&p_conn1);
    assert(trace_info_for_connection(&p_conn1.conn, TRACE_TYPE_SERVER) == NULL);
    assert(mock_lookup(&server_traces, &t_key) == NULL);
    assert(mock_lookup(&traces_ctx_v1, &pid_tgid) == NULL);

    // Cross-thread TCP cleanup must preserve a newer HTTP connection trace and the
    // obi_ctx of both threads: only the owner can tell whether its own is current.
    reset_maps();
    tp_info_pid_t tcp_orig = make_tp(0x01, k_event_type_tcp_request, 1000);
    tp_info_pid_t http_new = make_tp(0x02, k_event_type_http_request, 1010);
    server_or_client_trace(
        k_event_type_http_request, &p_conn1.conn, k_lw_thread_none, &tcp_orig, 0, 8443, 0, BPF_ANY);
    set_trace_info_for_connection(&p_conn1.conn, TRACE_TYPE_SERVER, &http_new);
    const u64 owner = bpf_current_pid_tgid_value;
    const u64 cleaner = owner + 1;
    bpf_current_pid_tgid_value = cleaner;
    obi_ctx__set(cleaner, &http_new.tp);

    delete_server_trace(&p_conn1, &t_key, &tcp_orig.tp);
    assert(trace_info_matches_owner(trace_info_for_connection(&p_conn1.conn, TRACE_TYPE_SERVER),
                                    &http_new.tp));
    assert(mock_lookup(&server_traces, &t_key) == NULL);
    assert(mock_lookup(&traces_ctx_v1, &cleaner) != NULL);
    assert(obi_ctx_matches_owner(obi_ctx__get(owner), &tcp_orig.tp));
}

static void assert_all_fallbacks_resolve(const trace_key_t *worker_key,
                                         const trace_key_t *parent_key,
                                         const tp_info_pid_t *parent_tp,
                                         bool expect_inherited) {
    const pid_connection_info_t client_conn = {
        .conn = {.s_port = 40100, .d_port = 8080},
        .pid = 4242,
    };

    // 1. Direct find_parent_java_trace (used by java_tls.c)
    mock_update(&java_tasks, &worker_key->p_key, &parent_key->p_key, BPF_ANY);
    trace_key_t k = *worker_key;
    tp_info_pid_t *direct_java = find_parent_java_trace(&k, NULL);
    if (expect_inherited) {
        assert(direct_java && direct_java->valid && direct_java->tp.trace_id[0] == 0xaa);
    } else {
        assert(direct_java && !direct_java->valid);
    }

    // 2. find_parent_trace -> java_tasks
    k = *worker_key;
    tp_info_pid_t *found = find_parent_trace(
        &client_conn, bpf_current_pid_tgid_value, k_lw_thread_none, &k, 8080, NULL, NULL);
    if (expect_inherited) {
        assert(found && found->valid && found->tp.trace_id[0] == 0xaa);
    } else {
        assert(found && !found->valid);
    }
    mock_delete(&java_tasks, &worker_key->p_key);

    // 3. find_parent_trace -> job_contexts
    job_context_t jc = {0};
    jc.tp = *parent_tp;
    mock_update(&job_contexts, &worker_key->p_key, &jc, BPF_ANY);
    k = *worker_key;
    found = find_parent_trace(
        &client_conn, bpf_current_pid_tgid_value, k_lw_thread_none, &k, 8080, NULL, NULL);
    if (expect_inherited) {
        assert(found && found->valid && found->tp.trace_id[0] == 0xaa);
    } else {
        assert(found && !found->valid);
    }
    mock_delete(&job_contexts, &worker_key->p_key);

    // 4. find_parent_trace -> clone_map
    mock_update(&clone_map, &worker_key->p_key, &parent_key->p_key, BPF_ANY);
    k = *worker_key;
    found = find_parent_trace(
        &client_conn, bpf_current_pid_tgid_value, k_lw_thread_none, &k, 8080, NULL, NULL);
    if (expect_inherited) {
        assert(found && found->valid && found->tp.trace_id[0] == 0xaa);
    } else {
        assert(found && !found->valid);
    }
    mock_delete(&clone_map, &worker_key->p_key);

    // 5. find_parent_trace -> cp_support_connect_info
    cp_support_data_t cp = {.t_key = *parent_key, .ts = parent_tp->tp.ts};
    mock_update(&cp_support_connect_info, &client_conn, &cp, BPF_ANY);
    k = *worker_key;
    found = find_parent_trace(
        &client_conn, bpf_current_pid_tgid_value, k_lw_thread_none, &k, 8080, NULL, NULL);
    if (expect_inherited) {
        assert(found && found->valid && found->tp.trace_id[0] == 0xaa);
    } else {
        assert(found && !found->valid);
    }
    mock_delete(&cp_support_connect_info, &client_conn);
}

static void test_tombstone_does_not_shadow_fallbacks_but_active_conflict_does(void) {
    connection_info_t conn = {.s_port = 40030, .d_port = 8080};
    trace_key_t worker_key = {0};
    trace_key_t parent_key = {.p_key = {.tid = 9999, .pid = 4242, .ns = 0}};
    tp_info_pid_t parent_tp = make_tp(0xaa, k_event_type_http_request, 1000);

    // (A) Normal HTTP close leaves {valid=0, in_flight=0}: fallbacks must inherit parent.
    reset_maps();
    mock_update(&server_traces, &parent_key, &parent_tp, BPF_ANY);
    tp_info_pid_t r1 = make_tp(0x11, k_event_type_http_request, 1000);
    server_or_client_trace(
        k_event_type_http_request, &conn, k_lw_thread_none, &r1, 0, 8080, 0, BPF_ANY);
    http_info_t h1 = make_http_info(&r1);
    mark_http_server_thread_trace_response_sent(&h1);
    h1.delayed = 1;
    cleanup_http_server_thread_trace_for_key(&h1, &worker_key);
    tp_info_pid_t *st = mock_lookup(&server_traces, &worker_key);
    assert(st && st->valid == 0 && st->in_flight == 0);
    assert_all_fallbacks_resolve(&worker_key, &parent_key, &parent_tp, true);

    // (B) Aborted request (keep_responded=false) leaves {valid=0, in_flight=0}: fallbacks work.
    reset_maps();
    mock_update(&server_traces, &parent_key, &parent_tp, BPF_ANY);
    server_or_client_trace(
        k_event_type_http_request, &conn, k_lw_thread_none, &r1, 0, 8080, 0, BPF_ANY);
    release_http_server_thread_trace(&h1, false);
    st = mock_lookup(&server_traces, &worker_key);
    assert(st && st->valid == 0 && st->in_flight == 0);
    assert_all_fallbacks_resolve(&worker_key, &parent_key, &parent_tp, true);

    // (C) Active conflict ({valid=0, in_flight=2}) MUST shadow all fallbacks, then once
    // drained to {valid=0, in_flight=0} all fallbacks MUST inherit parent again.
    reset_maps();
    mock_update(&server_traces, &parent_key, &parent_tp, BPF_ANY);
    tp_info_pid_t r2 = make_tp(0x22, k_event_type_http_request, 1010);
    http_info_t h2 = make_http_info(&r2);
    server_or_client_trace(
        k_event_type_http_request, &conn, k_lw_thread_none, &r1, 0, 8080, 0, BPF_ANY);
    server_or_client_trace(
        k_event_type_http_request, &conn, k_lw_thread_none, &r2, 0, 8080, 0, BPF_ANY);
    st = mock_lookup(&server_traces, &worker_key);
    assert(st && st->valid == 0 && st->in_flight == 2);
    assert_all_fallbacks_resolve(&worker_key, &parent_key, &parent_tp, false);

    mark_http_server_thread_trace_response_sent(&h1);
    mark_http_server_thread_trace_response_sent(&h2);
    st = mock_lookup(&server_traces, &worker_key);
    assert(st && st->valid == 0 && st->in_flight == 0);
    assert_all_fallbacks_resolve(&worker_key, &parent_key, &parent_tp, true);
}

static long fail_span_delete_hook(void *map, const void *key) {
    if (map == &server_trace_spans) {
        return -1;
    }
    return mock_delete(map, key);
}

static void test_unclaimed_single_request_release_never_underflows(void) {
    connection_info_t conn = {.s_port = 40040, .d_port = 8080};
    trace_key_t t_key = {0};
    const u64 pid_tgid = bpf_current_pid_tgid_value;

    // (A) Concurrent single-request release: an unclaimed loser observing cur==1
    // must never decrement in_flight; winner decrements 1->0 once, and a late
    // post-drain unclaimed release keeps in_flight==0.
    reset_maps();
    tp_info_pid_t r1 = make_tp(0x11, k_event_type_http_request, 1000);
    server_or_client_trace(
        k_event_type_http_request, &conn, k_lw_thread_none, &r1, 0, 8080, 0, BPF_ANY);
    tp_info_pid_t *st = mock_lookup(&server_traces, &t_key);
    assert(st && st->valid == 1 && st->in_flight == 1);

    release_server_thread_trace_slot(st, &r1.tp, false, false, false);
    assert(st->valid == 1 && st->response_sent == 1 && st->in_flight == 1);
    release_server_thread_trace_slot(st, &r1.tp, true, false, false);
    assert(st->valid == 1 && st->response_sent == 1 && st->in_flight == 1);

    http_info_t h1 = make_http_info(&r1);
    mark_http_server_thread_trace_response_sent(&h1);
    assert(st->valid == 1 && st->response_sent == 1 && st->in_flight == 0);

    // Late duplicate release after drain (cur==0, claimed=false) never underflows.
    release_http_server_thread_trace(&h1, false);
    assert(st->valid == 0 && st->in_flight == 0);

    // (B) HTTP/2 concurrent release: saved_key != NULL with lost delete returns
    // early without modifying server_traces; saved_key == NULL fallback with cur==1
    // never decrements in_flight.
    reset_maps();
    server_or_client_trace(
        k_event_type_http_request, &conn, k_lw_thread_none, &r1, 0, 8080, 0, BPF_ANY);
    st = mock_lookup(&server_traces, &t_key);
    assert(st && st->valid == 1 && st->response_sent == 0 && st->in_flight == 1);

    pid_info_t pid_info = {0};
    bpf_map_delete_elem_hook = fail_span_delete_hook;
    release_http2_server_thread_trace(
        &(pid_connection_info_t){.pid = 7}, 0, &pid_info, &r1.tp, false);
    bpf_map_delete_elem_hook = mock_delete;
    assert(st->valid == 1 && st->response_sent == 0 && st->in_flight == 1);

    // Winner claims and drains 1->0; losing fallback (saved_key==NULL) stays at 0.
    release_http2_server_thread_trace(
        &(pid_connection_info_t){.pid = 7}, 0, &pid_info, &r1.tp, true);
    assert(st->valid == 1 && st->response_sent == 1 && st->in_flight == 0);
    release_http2_server_thread_trace(
        &(pid_connection_info_t){.pid = 7}, 0, &pid_info, &r1.tp, false);
    assert(st->valid == 0 && st->in_flight == 0);

    // (C) Rare server_trace_spans LRU eviction on a valid single request: release
    // marks response_sent=1 without decrementing, cleanup_http_server_thread_trace_for_key
    // does not turn it into a {valid=0, in_flight=1} conflict, and the next
    // sequential request overwrites cleanly.
    reset_maps();
    server_or_client_trace(
        k_event_type_http_request, &conn, k_lw_thread_none, &r1, 0, 8080, 0, BPF_ANY);
    server_trace_span_key_t span_key = {0};
    server_trace_span_key_init(&span_key, t_key.p_key.pid, t_key.p_key.ns, &r1.tp);
    assert(mock_delete(&server_trace_spans, &span_key) == 0);

    release_http_server_thread_trace(&h1, false);
    st = mock_lookup(&server_traces, &t_key);
    assert(st && st->valid == 1 && st->response_sent == 1 && st->in_flight == 1);
    assert(mock_lookup(&traces_ctx_v1, &pid_tgid) == NULL);

    cleanup_http_server_thread_trace_for_key(&h1, &t_key);
    assert(st->valid == 1 && st->response_sent == 1 && st->in_flight == 1);

    tp_info_pid_t r2 = make_tp(0x22, k_event_type_http_request, 1010);
    server_or_client_trace(
        k_event_type_http_request, &conn, k_lw_thread_none, &r2, 0, 8080, 0, BPF_ANY);
    st = mock_lookup(&server_traces, &t_key);
    assert(st && st->valid == 1 && st->response_sent == 0 && st->in_flight == 1 &&
           st->tp.trace_id[0] == 0x22);
}

static void claim_server_request(tp_info_pid_t *tp) {
    connection_info_t conn = {.s_port = 40020, .d_port = 8080};
    server_or_client_trace(
        k_event_type_http_request, &conn, k_lw_thread_none, tp, 0, 8080, 0, BPF_ANY);
}

static tp_info_pid_t make_same_trace_tp(const tp_info_pid_t *first, u8 span, u64 ts) {
    tp_info_pid_t tp = make_tp(span, k_event_type_http_request, ts);
    memcpy(tp.tp.trace_id, first->tp.trace_id, TRACE_ID_SIZE_BYTES);
    tp.tp.parent_id[0] = span + 1;
    return tp;
}

// Concurrent streams of one trace on one thread share a parent. The newest one
// wins, and the entry stays live until the last of them responds.
static void test_overlapping_requests_of_one_trace_keep_a_parent(bool newest_first) {
    reset_maps();
    trace_key_t t_key = {0};
    tp_info_pid_t a = make_tp(0x11, k_event_type_http_request, 1000);
    tp_info_pid_t b = make_same_trace_tp(&a, 0x22, 1010);
    claim_server_request(&a);
    claim_server_request(&b);

    tp_info_pid_t *st = mock_lookup(&server_traces, &t_key);
    assert(st && st->valid && st->in_flight == 2 && !st->response_sent);
    assert(trace_info_matches_owner(st, &b.tp));
    assert(st->tp.parent_id[0] == 0x23);
    assert(obi_ctx_matches_owner(obi_ctx__get(bpf_get_current_pid_tgid()), &b.tp));

    release_server_thread_trace_by_key(&t_key, newest_first ? &b.tp : &a.tp, true);
    assert(st->valid && st->in_flight == 1 && !st->response_sent);

    release_server_thread_trace_by_key(&t_key, newest_first ? &a.tp : &b.tp, true);
    assert(st->valid && st->in_flight == 0 && st->response_sent);
}

// A different trace still conflicts with the requests that share one, even after
// the newest of them responded.
static void test_other_trace_conflicts_with_shared_trace(void) {
    reset_maps();
    trace_key_t t_key = {0};
    tp_info_pid_t a = make_tp(0x11, k_event_type_http_request, 1000);
    tp_info_pid_t b = make_same_trace_tp(&a, 0x22, 1010);
    tp_info_pid_t c = make_tp(0x33, k_event_type_http_request, 1020);
    claim_server_request(&a);
    claim_server_request(&b);
    release_server_thread_trace_by_key(&t_key, &b.tp, true);
    claim_server_request(&c);

    tp_info_pid_t *st = mock_lookup(&server_traces, &t_key);
    assert(st && !st->valid && st->in_flight == 2);

    // The first request is older than the parent it was replaced by, and still counts.
    release_server_thread_trace_by_key(&t_key, &a.tp, true);
    assert(!st->valid && st->in_flight == 1);
    release_server_thread_trace_by_key(&t_key, &c.tp, true);
    assert(!st->valid && st->in_flight == 0);
}

static void open_http2_connection(pid_connection_info_t *pid_conn, u64 conn_id) {
    http2_conn_info_data_t conn = {.id = conn_id};
    mock_update(&ongoing_http2_connections, pid_conn, &conn, BPF_ANY);
}

static void claim_http2_stream(u64 conn_id, tp_info_pid_t *tp) {
    const pid_info_t pid = {0};
    connection_info_t conn = {.s_port = 40020, .d_port = 8080};
    server_or_client_trace(
        k_event_type_http_request, &conn, k_lw_thread_none, tp, 0, 8080, 1, BPF_ANY);
    track_http2_server_claim(&(pid_connection_info_t){.pid = 7}, conn_id, &pid, &tp->tp);
}

static void assert_thread_recovers(u64 ts) {
    trace_key_t t_key = {0};
    for (int i = 0; i < 12; i++) {
        tp_info_pid_t next = make_tp(0x60 + i, k_event_type_http_request, ts + i);
        claim_server_request(&next);
        tp_info_pid_t *st = mock_lookup(&server_traces, &t_key);
        assert(st && st->valid && st->in_flight == 1 && trace_info_matches_owner(st, &next.tp));
        release_server_thread_trace_by_key(&t_key, &next.tp, true);
        assert(st->in_flight == 0);
    }
}

// Streams still open when their connection closes give their claims back once.
static void test_http2_close_releases_open_streams(void) {
    reset_maps();
    const pid_info_t pid = {0};
    trace_key_t t_key = {0};
    pid_connection_info_t pid_conn = {.pid = 7};
    tp_info_pid_t a = make_tp(0x11, k_event_type_http_request, 1000);
    tp_info_pid_t b = make_tp(0x22, k_event_type_http_request, 1010);
    tp_info_pid_t c = make_tp(0x33, k_event_type_http_request, 1020);
    tp_info_pid_t other = make_tp(0x44, k_event_type_http_request, 1030);

    open_http2_connection(&pid_conn, 17);
    claim_http2_stream(17, &a);
    claim_http2_stream(17, &b);
    claim_http2_stream(17, &c);
    claim_server_request(&other);
    release_http2_server_thread_trace(&pid_conn, 17, &pid, &b.tp, true);
    tp_info_pid_t *st = mock_lookup(&server_traces, &t_key);
    assert(st && !st->valid && st->in_flight == 3);

    close_http2_connection(&pid_conn);
    assert(!mock_lookup(&ongoing_http2_connections, &pid_conn));
    assert(!st->valid && st->in_flight == 1);

    // A new connection reuses the address. Late events of the old one change nothing.
    open_http2_connection(&pid_conn, 18);
    release_http2_server_thread_trace(&pid_conn, 17, &pid, &a.tp, true);
    release_http2_server_thread_trace(&pid_conn, 17, &pid, &c.tp, false);
    assert(!st->valid && st->in_flight == 1);

    release_server_thread_trace_by_key(&t_key, &other.tp, true);
    assert(st->in_flight == 0);
    assert_thread_recovers(1040);
}

static pid_connection_info_t closing_conn;

static long close_during_release(void *map, const void *key) {
    if (map == &server_trace_spans) {
        bpf_map_delete_elem_hook = mock_delete;
        close_http2_connection(&closing_conn);
        trace_key_t t_key = {0};
        tp_info_pid_t *st = mock_lookup(&server_traces, &t_key);
        assert(st && st->in_flight == 2);
    }
    return mock_delete(map, key);
}

// Close after the responder has observed an open connection. One stream
// belongs to the responder, the other must be drained by the deferred close.
static void test_http2_close_during_release(bool response) {
    reset_maps();
    const pid_info_t pid = {0};
    trace_key_t t_key = {0};
    closing_conn = (pid_connection_info_t){.pid = 7};
    tp_info_pid_t a = make_tp(0x11, k_event_type_http_request, 1000);
    tp_info_pid_t b = make_tp(0x22, k_event_type_http_request, 1010);
    open_http2_connection(&closing_conn, 17);
    claim_http2_stream(17, &a);
    claim_http2_stream(17, &b);
    bpf_map_delete_elem_hook = close_during_release;
    release_http2_server_thread_trace(&closing_conn, 17, &pid, &a.tp, response);
    assert(!mock_lookup(&ongoing_http2_connections, &closing_conn));
    tp_info_pid_t *st = mock_lookup(&server_traces, &t_key);
    assert(st && st->in_flight == 0);
    release_http2_server_thread_trace(&closing_conn, 17, &pid, &b.tp, false);
    assert(st->in_flight == 0);
    assert_thread_recovers(1020);
}

static void test_http2_close_retires_lone_stream(void) {
    reset_maps();
    trace_key_t t_key = {0};
    pid_connection_info_t pid_conn = {.pid = 7};
    tp_info_pid_t a = make_tp(0x11, k_event_type_http_request, 1000);
    open_http2_connection(&pid_conn, 17);
    claim_http2_stream(17, &a);
    close_http2_connection(&pid_conn);

    tp_info_pid_t *st = mock_lookup(&server_traces, &t_key);
    assert(st && !st->valid && st->in_flight == 0);
    assert(!obi_ctx__get(bpf_get_current_pid_tgid()));
    assert_thread_recovers(1010);
}

// Closing must not touch an entry installed after the claims expired.
static void test_http2_close_ignores_replaced_entry(void) {
    reset_maps();
    trace_key_t t_key = {0};
    pid_connection_info_t pid_conn = {.pid = 7};
    tp_info_pid_t a = make_tp(0x11, k_event_type_http_request, 1000);
    tp_info_pid_t later = make_tp(0x22, k_event_type_http_request, 1000 + 6000000000ULL);
    open_http2_connection(&pid_conn, 17);
    claim_http2_stream(17, &a);
    claim_server_request(&later);
    close_http2_connection(&pid_conn);

    tp_info_pid_t *st = mock_lookup(&server_traces, &t_key);
    assert(st && st->valid && st->in_flight == 1 && trace_info_matches_owner(st, &later.tp));
}

static u64 publishing_owner;
static long publish_before_delete(void *map, const void *key) {
    if (map == &traces_ctx_v1 && *(const u64 *)key == publishing_owner) {
        tp_info_pid_t client = make_tp(0x77, k_event_type_http_client, 1010);
        obi_ctx__set(publishing_owner, &client.tp);
    }
    return mock_delete(map, key);
}

// The owner publishes a client context while another thread releases its request.
static void test_release_from_other_thread_keeps_owner_context(bool tcp) {
    reset_maps();
    const u64 owner = bpf_current_pid_tgid_value;
    publishing_owner = owner;
    pid_connection_info_t pid_conn = {0};
    trace_key_t t_key = {0};
    tp_info_pid_t a =
        make_tp(0x11, tcp ? k_event_type_tcp_request : k_event_type_http_request, 1000);
    claim_server_request(&a);

    bpf_current_pid_tgid_value++;
    bpf_map_delete_elem_hook = publish_before_delete;
    if (tcp) {
        delete_server_trace(&pid_conn, &t_key, &a.tp);
    } else {
        release_server_thread_trace_by_key(&t_key, &a.tp, true);
    }
    bpf_map_delete_elem_hook = mock_delete;
    bpf_current_pid_tgid_value = owner;
    assert(obi_ctx__get(owner));
}

static void test_late_traceparent_preserves_client_context(void) {
    reset_maps();
    const u64 owner = bpf_current_pid_tgid_value;
    tp_info_pid_t request = make_tp(0x11, k_event_type_http_request, 1000);
    tp_info_pid_t client = make_tp(0x22, k_event_type_http_client, 1010);
    claim_server_request(&request);
    const obi_ctx_info_t before = *obi_ctx__get(owner);
    request.tp.trace_id[0] = 0x33;

    // A publishes a client span after B has captured the original request.
    bpf_current_pid_tgid_value++;
    obi_ctx__set(owner, &client.tp);
    correct_http1_context(&before, &request.tp);
    assert(obi_ctx_matches_owner(obi_ctx__get(owner), &client.tp));
    assert(!obi_ctx__get(bpf_current_pid_tgid_value));

    bpf_current_pid_tgid_value = owner;
    correct_http1_context(&before, &request.tp);
    assert(obi_ctx_matches_owner(obi_ctx__get(owner), &client.tp));
    mock_update(&traces_ctx_v1, &owner, &before, BPF_ANY);
    correct_http1_context(&before, &request.tp);
    assert(obi_ctx_matches_owner(obi_ctx__get(owner), &request.tp));
}

static void test_shared_trace_missing_token(bool duplicate) {
    reset_maps();
    trace_key_t key = {0};
    const pid_info_t pid = {0};
    tp_info_pid_t a = make_tp(0x11, k_event_type_http_request, 1000);
    tp_info_pid_t b = make_same_trace_tp(&a, 0x22, 1000);
    tp_info_pid_t c = make_tp(0x33, k_event_type_http_request, 1020);
    closing_conn = (pid_connection_info_t){.pid = 7};
    open_http2_connection(&closing_conn, 17);
    claim_http2_stream(17, &a);
    claim_http2_stream(17, &b);
    if (duplicate) {
        release_http2_server_thread_trace(&closing_conn, 17, &pid, &b.tp, true);
    } else {
        server_trace_span_key_t token = {0};
        server_trace_span_key_init(&token, 0, 0, &b.tp);
        assert(mock_delete(&server_trace_spans, &token) == 0);
    }
    release_http2_server_thread_trace(&closing_conn, 17, &pid, &b.tp, false);
    tp_info_pid_t *st = mock_lookup(&server_traces, &key);
    assert(st && st->valid && !st->response_sent && st->in_flight == (duplicate ? 1 : 2));
    claim_server_request(&c);
    assert(!st->valid && st->in_flight == (duplicate ? 2 : 3));
    release_server_thread_trace_by_key(&key, &c.tp, true);
    release_http2_server_thread_trace(&closing_conn, 17, &pid, &a.tp, true);
    assert(st->in_flight == (duplicate ? 0 : 1));
    close_http2_connection(&closing_conn);
    assert(st->in_flight == 0);
}

static tp_info_pid_t arriving;
static void *admit_during_release(void *map, const void *key) {
    if (map == &traces_ctx_v1) {
        bpf_map_lookup_elem_hook = mock_lookup;
        claim_server_request(&arriving);
    }
    return mock_lookup(map, key);
}

static void test_arrival_during_final_release(bool response) {
    reset_maps();
    trace_key_t key = {0};
    tp_info_pid_t a = make_tp(0x11, k_event_type_http_request, 1000);
    arriving = make_same_trace_tp(&a, 0x22, 1010);
    claim_server_request(&a);
    bpf_map_lookup_elem_hook = admit_during_release;
    release_server_thread_trace_by_key(&key, &a.tp, response);
    tp_info_pid_t *st = mock_lookup(&server_traces, &key);
    assert(st && st->valid && !st->response_sent && st->in_flight == 1);
    assert(trace_info_matches_owner(st, &arriving.tp));
    release_server_thread_trace_by_key(&key, &arriving.tp, true);
    assert(st->in_flight == 0 && st->response_sent);
}

static void test_arrival_before_final_flags(void) {
    reset_maps();
    trace_key_t key = {0};
    tp_info_pid_t a = make_tp(0x11, k_event_type_http_request, 1000);
    tp_info_pid_t b = make_same_trace_tp(&a, 0x22, 1010);
    claim_server_request(&a);
    claim_server_request(&b);
    tp_info_pid_t *st = mock_lookup(&server_traces, &key);
    // Both decrements are visible before either responder publishes its flags.
    st->in_flight = 0;
    assert_thread_recovers(1020);
}

static void test_close_before_first_registration(void) {
    reset_maps();
    trace_key_t key = {0};
    const pid_info_t pid = {0};
    pid_connection_info_t conn = {.pid = 7};
    tp_info_pid_t a = make_tp(0x11, k_event_type_http_request, 1000);
    tp_info_pid_t b = make_tp(0x22, k_event_type_http_request, 1010);
    open_http2_connection(&conn, 17);
    claim_server_request(&a);
    claim_server_request(&b);
    close_http2_connection(&conn);
    open_http2_connection(&conn, 18);
    track_http2_server_claim(&conn, 17, &pid, &b.tp);
    tp_info_pid_t *st = mock_lookup(&server_traces, &key);
    assert(st && !st->valid && st->in_flight == 1);
    release_http2_server_thread_trace(&conn, 17, &pid, &b.tp, false);
    assert(st->in_flight == 1);
    release_server_thread_trace_by_key(&key, &a.tp, true);
    assert_thread_recovers(1020);
}

static void test_http1_shared_token_eviction(bool newest, bool lost_first, void *map) {
    reset_maps();
    trace_key_t key = {0};
    tp_info_pid_t a = make_tp(0x11, k_event_type_http_request, 1000);
    tp_info_pid_t b = make_same_trace_tp(&a, 0x22, 1000);
    claim_server_request(&a);
    claim_server_request(&b);
    server_trace_span_key_t token = {0};
    server_trace_span_key_init(&token, 0, 0, newest ? &b.tp : &a.tp);
    assert(mock_delete(map, &token) == 0);

    http_info_t first = make_http_info(newest == lost_first ? &b : &a);
    http_info_t last = make_http_info(newest == lost_first ? &a : &b);
    mark_http_server_thread_trace_response_sent(&first);
    release_http_server_thread_trace(&first, false);
    tp_info_pid_t *st = mock_lookup(&server_traces, &key);
    assert(st && st->valid && st->in_flight == 1 && !st->response_sent);
    mark_http_server_thread_trace_response_sent(&last);
    assert(st->in_flight == 0 && st->response_sent);
    assert_thread_recovers(1020);
}

static http_info_t duplicate_request;

static long duplicate_after_token_delete(void *map, const void *key) {
    const long result = mock_delete(map, key);
    if (map == &http1_server_claims) {
        bpf_map_delete_elem_hook = mock_delete;
        mark_http_server_thread_trace_response_sent(&duplicate_request);
    }
    return result;
}

static void test_http1_concurrent_release(void) {
    reset_maps();
    trace_key_t key = {0};
    tp_info_pid_t a = make_tp(0x11, k_event_type_http_request, 1000);
    tp_info_pid_t b = make_same_trace_tp(&a, 0x22, 1010);
    claim_server_request(&a);
    claim_server_request(&b);
    duplicate_request = make_http_info(&b);
    bpf_map_delete_elem_hook = duplicate_after_token_delete;
    release_http_server_thread_trace(&duplicate_request, false);
    tp_info_pid_t *st = mock_lookup(&server_traces, &key);
    assert(st && st->valid && st->in_flight == 1 && !st->response_sent);
    release_server_thread_trace_by_key(&key, &a.tp, true);
    assert(st->in_flight == 0 && st->response_sent);
}

static void test_http2_claims_eviction(bool close_first, bool response) {
    reset_maps();
    const pid_info_t pid = {0};
    trace_key_t key = {0};
    const u64 id = 17;
    pid_connection_info_t conn = {.pid = 7};
    tp_info_pid_t a = make_tp(0x11, k_event_type_http_request, 1000);
    tp_info_pid_t b = make_same_trace_tp(&a, 0x22, 1010);
    open_http2_connection(&conn, id);
    claim_server_request(&a);
    claim_http2_stream(id, &b);
    if (close_first) {
        close_http2_connection(&conn);
        open_http2_connection(&conn, 18);
    }
    assert(mock_delete(&http2_server_claims, &id) == 0);
    release_http2_server_thread_trace(&conn, id, &pid, &b.tp, response);
    tp_info_pid_t *st = mock_lookup(&server_traces, &key);
    assert(st && st->valid && st->in_flight == 1 && !st->response_sent);
    release_server_thread_trace_by_key(&key, &a.tp, true);
    assert(st->in_flight == 0 && st->response_sent);
    assert_thread_recovers(1020);
}

// Pause the first registration between publishing its key and incrementing
// its count. A second thread must choose a different slot even at count zero.
static void register_second_thread(void *ptr) {
    const u64 id = 17;
    http2_server_claims_t *claims = mock_lookup(&http2_server_claims, &id);
    if (!claims || ptr != &claims->threads[0].count) {
        return;
    }
    before_add = NULL;
    assert(claims->threads[0].count == 0 && claims->releasing == 1);
    const pid_info_t pid = {0};
    const trace_key_t second = {.p_key.tid = 2};
    tp_info_pid_t b = make_tp(0x22, k_event_type_http_request, 1010);
    b.in_flight = 1;
    server_trace_span_key_t span = {0};
    server_trace_span_key_init(&span, pid.user_pid, pid.ns, &b.tp);
    mock_update(&server_trace_spans, &span, &second, BPF_ANY);
    mock_update(&server_traces, &second, &b, BPF_ANY);
    track_http2_server_claim(&(pid_connection_info_t){.pid = 7}, id, &pid, &b.tp);
}

static void test_http2_concurrent_registration_then_close(void) {
    reset_maps();
    pid_connection_info_t conn = {.pid = 7};
    const trace_key_t first = {0};
    const trace_key_t second = {.p_key.tid = 2};
    tp_info_pid_t a = make_tp(0x11, k_event_type_http_request, 1000);
    open_http2_connection(&conn, 17);
    before_add = register_second_thread;
    claim_http2_stream(17, &a);
    assert(!before_add);
    tp_info_pid_t *one = mock_lookup(&server_traces, &first);
    tp_info_pid_t *two = mock_lookup(&server_traces, &second);
    assert(one && two && one->in_flight == 1 && two->in_flight == 1);
    close_http2_connection(&conn);
    assert(one->in_flight == 0 && !one->valid);
    assert(two->in_flight == 0 && !two->valid);
}

int main(void) {
    test_http2_concurrent_registration_then_close();
    test_http1_shared_token_eviction(true, false, &server_trace_spans);
    test_http2_claims_eviction(true, true);
    test_http1_shared_token_eviction(false, true, &server_trace_spans);
    test_http1_shared_token_eviction(false, false, &server_trace_spans);
    test_http1_shared_token_eviction(true, true, &server_trace_spans);
    test_http2_claims_eviction(true, false);
    test_http2_claims_eviction(false, true);
    test_http2_claims_eviction(false, false);
    test_http1_shared_token_eviction(true, true, &http1_server_claims);
    test_http1_concurrent_release();
    test_shared_trace_missing_token(false);
    test_shared_trace_missing_token(true);
    test_arrival_during_final_release(false);
    test_arrival_during_final_release(true);
    test_arrival_before_final_flags();
    test_close_before_first_registration();
    test_late_traceparent_preserves_client_context();
    test_sticky_conflict_and_out_of_order_drain();
    test_rolling_window_drain_and_recovery();
    test_in_flight_saturation_and_duplicate_release();
    test_zero_boundary_has_no_delete_race();
    test_stale_conflict_expires_and_ancient_zombie_ignored();
    test_raw_tcp_preserves_active_http_trace();
    test_owner_checked_tcp_trace_cleanup();
    test_tombstone_does_not_shadow_fallbacks_but_active_conflict_does();
    test_unclaimed_single_request_release_never_underflows();
    test_overlapping_requests_of_one_trace_keep_a_parent(false);
    test_overlapping_requests_of_one_trace_keep_a_parent(true);
    test_other_trace_conflicts_with_shared_trace();
    test_http2_close_releases_open_streams();
    test_http2_close_during_release(true);
    test_http2_close_during_release(false);
    test_http2_close_retires_lone_stream();
    test_http2_close_ignores_replaced_entry();
    test_release_from_other_thread_keeps_owner_context(false);
    test_release_from_other_thread_keeps_owner_context(true);
    printf("PASS: test_server_trace_lifecycle\n");
    return 0;
}
