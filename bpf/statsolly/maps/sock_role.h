// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

#include <statsolly/types.h>

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, struct sock *);
    __type(value, u8);
    __uint(max_entries, 1 << 16);
} sock_role SEC(".maps");

// true only when the metric selects network.tcp.handshake.role: otherwise no exporter reads it
volatile const bool stats_tcp_rtt_role_enabled = false;
volatile const bool stats_tcp_failed_connection_role_enabled = false;
volatile const bool stats_tcp_io_role_enabled = false;
volatile const bool stats_tcp_retransmit_role_enabled = false;

static __always_inline enum tcp_handshake_role stored_handshake_role(struct sock *sk) {
    const u8 *role_ptr = bpf_map_lookup_elem(&sock_role, &sk);
    return role_ptr ? *role_ptr : k_role_unknown;
}
