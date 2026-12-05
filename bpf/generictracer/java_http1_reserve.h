// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

#include <common/pin_internal.h>

#include <generictracer/maps/java_http1_requests.h>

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
