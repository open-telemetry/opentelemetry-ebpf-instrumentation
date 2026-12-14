// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

#include <common/pin_internal.h>
#include <common/tracing.h>

#include <generictracer/maps/java_http1_requests.h>

#include <maps/ongoing_http.h>
#include <maps/tp_char_buf_mem.h>

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, u32);
    __type(value, u64);
    __uint(max_entries, 1);
    __uint(pinning, OBI_PIN_INTERNAL);
} java_http1_sequence SEC(".maps");

static __always_inline u64 java_http1_next_id(void) {
    const u32 zero = 0;
    u64 *sequence = bpf_map_lookup_elem(&java_http1_sequence, &zero);
    if (!sequence) {
        return 0;
    }
    // Bounded contention skips injection. Saturation never wraps to a live ID.
    for (u8 attempt = 0; attempt < k_java_http1_reserve_attempts; ++attempt) {
        const u64 previous = *(volatile u64 *)sequence;
        if (previous >= (1ULL << k_java_http1_owned_bit) - 1) {
            return 0;
        }
        if (__sync_val_compare_and_swap(sequence, previous, previous + 1) == previous) {
            return previous + 1;
        }
    }
    return 0;
}

static __always_inline u64 java_http1_request_reserve(const java_http1_request_data_t *data) {
    if (!g_bpf_java_http1_enabled || !java_http1_max_requests) {
        return 0;
    }
    for (u8 attempt = 0; attempt < k_java_http1_reserve_attempts; ++attempt) {
        const u64 id = java_http1_next_id();
        if (!id) {
            return 0;
        }
        const u32 index = id % java_http1_max_requests;
        java_http1_request_t *slot = bpf_map_lookup_elem(&java_http1_requests, &index);
        const u64 owned = id | (1ULL << k_java_http1_owned_bit);
        if (!slot || __sync_val_compare_and_swap(&slot->state, 0, owned) != 0) {
            continue;
        }
        slot->data = *data;
        if (bpf_map_update_elem(&java_http1_connections, &data->conn, &id, BPF_NOEXIST) != 0) {
            __sync_val_compare_and_swap(&slot->state, owned, 0);
            return 0;
        }
        // Publish complete immutable data before acknowledging the reservation.
        __sync_val_compare_and_swap(&slot->state, owned, id);
        return id;
    }
    return 0;
}

static __always_inline void java_http1_request_release(const pid_connection_info_t *conn,
                                                       u64 request_id,
                                                       const unsigned char *traceparent) {
    java_http1_request_t *request = java_http1_request_lookup(conn, request_id);
    unsigned char *scratch = tp_char_buf_mem();
    if (request && scratch) {
        unsigned char *reserved_traceparent = scratch;
        unsigned char *released_traceparent = scratch + TP_MAX_VAL_LENGTH;
        if (bpf_probe_read_user(released_traceparent, TP_MAX_VAL_LENGTH, traceparent) == 0) {
            make_tp_string(reserved_traceparent, &request->data.tp.tp);
            if (bpf_memcmp(reserved_traceparent, released_traceparent, TP_MAX_VAL_LENGTH) == 0) {
                java_http1_request_retire(conn, request, request_id);
            }
        }
    }
    // Adoption publishes before retirement. Clear afterward, even if adoption
    // consumed the reservation before lookup, so release cannot miss its owner ID.
    http_info_t *info = bpf_map_lookup_elem(&ongoing_http, conn);
    if (info && request_id) {
        __sync_val_compare_and_swap(&info->java_http1_request_id, request_id, 0);
    }
}
