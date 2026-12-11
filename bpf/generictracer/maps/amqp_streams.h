// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

#include <common/amqp_defs.h>
#include <common/connection_info.h>
#include <common/map_sizing.h>
#include <common/pin_internal.h>
#include <common/protocol_defs.h>

enum {
    // only connections with a method frame cut across reads or writes hold one
    k_amqp_max_cut_methods = 1024,
};

// Reads and writes of a connection are walked separately.
typedef struct amqp_stream_key {
    pid_connection_info_t p_conn;
    u8 direction;
    u8 _pad[3];
} amqp_stream_key_t;

typedef struct amqp_stream {
    u32 skip; // Remaining payload bytes plus the frame-end octet.
    // a method frame cut by the read or write: its bytes are in amqp_cut_methods
    u16 method_len;
    u16 method_target;
    u16 method_channel;
    unsigned char header[k_amqp_frame_header_len];
    u8 header_len;
    // the frame boundaries are unknown, so the walk scans for a frame it can trust
    u8 lost;
    u8 _pad[1];
} amqp_stream_t;

typedef struct amqp_cut_method {
    unsigned char bytes[k_amqp_method_copy_len];
} amqp_cut_method_t;

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, amqp_stream_key_t);
    __type(value, amqp_stream_t);
    __uint(max_entries, MAX_CONCURRENT_REQUESTS);
    __uint(pinning, OBI_PIN_INTERNAL);
} amqp_streams SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, amqp_stream_key_t);
    __type(value, amqp_cut_method_t);
    __uint(max_entries, k_amqp_max_cut_methods);
    __uint(pinning, OBI_PIN_INTERNAL);
} amqp_cut_methods SEC(".maps");

static __always_inline void amqp_streams_forget(const pid_connection_info_t *p_conn) {
    amqp_stream_key_t key = {.p_conn = *p_conn, .direction = TCP_RECV};
    bpf_map_delete_elem(&amqp_streams, &key);
    key.direction = TCP_SEND;
    bpf_map_delete_elem(&amqp_streams, &key);
}
