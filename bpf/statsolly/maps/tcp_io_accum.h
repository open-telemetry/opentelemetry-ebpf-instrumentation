// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0
//go:build obi_bpf_ignore
#pragma once
#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

#include <common/connection_info.h>

#include <statsolly/types.h>

// Running totals, read by userspace every sweep interval and flushed when the socket is destroyed
// or disconnected.
typedef struct tcp_io_accum {
    u64 transmit_bytes;
    u64 receive_bytes;
    u64 start_ns;  // tells a new socket at a reused address apart
    u64 cgroup_id; // of the task that made the first send or receive
    connection_info_t conn;
    u32 pid; // that task's pid in OBI's pid namespace, 0 when outside it
    enum tcp_handshake_role role;
    u8 _pad[7];
} tcp_io_accum_t;

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 1 << 14);
    __type(key, struct sock *);
    __type(value, tcp_io_accum_t);
} tcp_io_accum SEC(".maps");
