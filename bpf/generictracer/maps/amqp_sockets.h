// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

#include <common/map_sizing.h>
#include <common/pin_internal.h>

// The sockets of AMQP 0-9-1 connections. A one-byte read can be part of an AMQP
// frame, but resolving the connection of every one-byte read to find out costs
// other protocols more than this lookup by socket.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, u64); // struct sock *
    __type(value, u8);
    __uint(max_entries, MAX_CONCURRENT_REQUESTS);
    __uint(pinning, OBI_PIN_INTERNAL);
} amqp_sockets SEC(".maps");

static __always_inline void amqp_socket_track(u64 sock_ptr) {
    if (!sock_ptr) {
        return;
    }
    const u8 tracked = 1;
    bpf_map_update_elem(&amqp_sockets, &sock_ptr, &tracked, BPF_ANY);
}

static __always_inline bool amqp_socket_tracked(u64 sock_ptr) {
    return bpf_map_lookup_elem(&amqp_sockets, &sock_ptr) != NULL;
}

static __always_inline void amqp_socket_forget(u64 sock_ptr) {
    bpf_map_delete_elem(&amqp_sockets, &sock_ptr);
}
