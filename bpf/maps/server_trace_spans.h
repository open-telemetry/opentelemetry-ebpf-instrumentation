// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

#include <common/map_sizing.h>
#include <common/pin_internal.h>
#include <common/tp_info.h>
#include <common/trace_key.h>

typedef struct server_trace_span_key {
    u32 pid;
    u32 ns;
    unsigned char span_id[SPAN_ID_SIZE_BYTES];
} server_trace_span_key_t;

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, server_trace_span_key_t);
    __type(value, trace_key_t);
    __uint(max_entries, MAX_CONCURRENT_SHARED_REQUESTS);
    __uint(pinning, OBI_PIN_INTERNAL);
} server_trace_spans SEC(".maps");

// HTTP/1 already carries the thread key on the request. Keep its release
// rights independent of the span index, which also holds HTTP/2 streams
// left behind by connection close.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, server_trace_span_key_t);
    __type(value, u8);
    __uint(max_entries, MAX_CONCURRENT_SHARED_REQUESTS);
    __uint(pinning, OBI_PIN_INTERNAL);
} http1_server_claims SEC(".maps");
