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

// bit 1 << stat_type is set when that metric selects network.tcp.handshake.role or
// filter.stats filters on it
volatile const u8 stats_role_flags = 0;

static __always_inline bool stats_role_enabled(const enum stat_type type) {
    return stats_role_flags & (1 << type);
}

static __always_inline enum tcp_handshake_role stored_handshake_role(struct sock *sk,
                                                                     const enum stat_type type) {
    if (!stats_role_enabled(type)) {
        return k_role_unknown;
    }

    const u8 *role_ptr = bpf_map_lookup_elem(&sock_role, &sk);
    return role_ptr ? *role_ptr : k_role_unknown;
}
