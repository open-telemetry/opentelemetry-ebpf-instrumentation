// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

#include <common/map_sizing.h>
#include <common/pin_internal.h>
#include <common/trace_key.h>

enum { k_http2_claim_threads = 4 };

typedef struct http2_thread_claims {
    trace_key_t t_key;
    u64 first_ts; // start of the server_traces entry these claims belong to
    u32 count;
    u8 _pad[4];
} http2_thread_claims_t;

typedef struct http2_server_claims {
    http2_thread_claims_t threads[k_http2_claim_threads];
    u32 closed;
    u32 releasing;
} http2_server_claims_t;

// Unfinished server streams per connection id, so that closing the connection
// can release what its streams still hold in server_traces.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, u64);
    __type(value, http2_server_claims_t);
    __uint(max_entries, MAX_CONCURRENT_REQUESTS);
    __uint(pinning, OBI_PIN_INTERNAL);
} http2_server_claims SEC(".maps");

// Close and the last concurrent responder can both see releasing == 0.
// Only the one that deletes this short-lived token drains the connection.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, u64);
    __type(value, u32);
    __uint(max_entries, MAX_CONCURRENT_REQUESTS);
    __uint(pinning, OBI_PIN_INTERNAL);
} http2_close_tokens SEC(".maps");

// A reservation must survive until the writer publishes the count, so use
// a non-evicting hash. Only registrations in progress hold entries.
typedef struct http2_claim_slot {
    u64 conn_id;
    u64 index;
} http2_claim_slot_t;

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, http2_claim_slot_t);
    __type(value, u32);
    __uint(max_entries, MAX_CONCURRENT_REQUESTS);
    __uint(pinning, OBI_PIN_INTERNAL);
} http2_claim_slots SEC(".maps");
