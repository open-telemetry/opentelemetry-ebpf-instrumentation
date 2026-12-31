// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/utils.h>

#include <common/connection_info.h>
#include <common/cp_support_data.h>
#include <common/map_sizing.h>
#include <common/pin_internal.h>

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, pid_connection_info_t); // key: conn_info
    __type(value, cp_support_data_t);   // value: tracekey to lookup in server_traces
    __uint(max_entries, MAX_CONCURRENT_SHARED_REQUESTS);
    __uint(pinning, OBI_PIN_INTERNAL);
} cp_support_connect_info SEC(".maps");

// Whether this is the first request of a client connection whose connect was seen
static __always_inline bool cp_support_first_request(const pid_connection_info_t *p_conn) {
    cp_support_data_t *cp_support = bpf_map_lookup_elem(&cp_support_connect_info, p_conn);
    if (!cp_support || !cp_support->real_client || cp_support->requested) {
        return false;
    }

    cp_support->requested = 1;
    return true;
}
