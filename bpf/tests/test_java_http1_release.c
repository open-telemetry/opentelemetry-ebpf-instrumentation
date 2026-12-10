// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#include <assert.h>
#include <stdio.h>
#include <string.h>

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

static inline u32 bpf_get_prandom_u32(void) {
    return 0;
}

static inline long bpf_loop(u32 n, void *cb, void *ctx, u64 flags) {
    return 0;
}

static long read_user(void *dst, unsigned int size, const void *src) {
    memcpy(dst, src, size);
    return 0;
}

#define bpf_probe_read_user read_user
#include <generictracer/java_http1_reserve.h>

enum adoption_step { no_adoption, at_slot_lookup, at_scratch_lookup };
static enum adoption_step adoption;
static java_http1_request_t slot;
static http_info_t info;
static unsigned char scratch[TRACE_BUF_SIZE];
static unsigned int retirements;

static long delete_connection(void *map, const void *key) {
    assert(map == &java_http1_connections);
    retirements++;
    return 0;
}

static void adopt(void) {
    info.java_http1_request_id = 1;
    assert(java_http1_request_retire(&slot.data.conn, &slot, 1));
    adoption = no_adoption;
}

static void *lookup(void *map, const void *key) {
    if (map == &ongoing_http) {
        return &info;
    }
    if (map == &java_http1_requests) {
        if (adoption == at_slot_lookup) {
            adopt();
        }
        return &slot;
    }
    if (map == &tp_char_buf_storage) {
        if (adoption == at_scratch_lookup) {
            adopt();
        }
        return scratch;
    }
    return NULL;
}

static void reset(enum adoption_step step) {
    adoption = step;
    retirements = 0;
    slot = (java_http1_request_t){.state = 1, .data.conn.pid = 42};
    slot.data.tp.tp.trace_id[0] = 0x11;
    slot.data.tp.tp.span_id[0] = 0x22;
    info = (http_info_t){.type = k_event_type_http_client, .start_monotime_ns = 1};
}

int main(void) {
    g_bpf_java_http1_enabled = true;
    bpf_map_lookup_elem_hook = lookup;
    bpf_map_delete_elem_hook = delete_connection;

    for (enum adoption_step step = no_adoption; step <= at_scratch_lookup; step++) {
        reset(step);
        unsigned char traceparent[TP_MAX_VAL_LENGTH];
        make_tp_string(traceparent, &slot.data.tp.tp);
        java_http1_request_release(&slot.data.conn, 1, traceparent);
        assert(retirements == 1);
        assert(slot.state == 0);
        assert(info.java_http1_request_id == 0);
        assert(still_reading(&info));
    }

    reset(no_adoption);
    slot.state = 2;
    info.java_http1_request_id = 2;
    java_http1_request_release(&slot.data.conn, 1, NULL);
    assert(slot.state == 2);
    assert(info.java_http1_request_id == 2);
    assert(retirements == 0);
    puts("Java HTTP/1 release clears concurrent adoption and preserves newer owners");
    return 0;
}
