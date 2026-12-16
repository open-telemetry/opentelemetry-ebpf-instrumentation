// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

#include <common/executable.h>
#include <common/map_sizing.h>
#include <common/pin_internal.h>
#include <common/tp_info.h>

#include <maps/rust_tasks.h>

typedef struct rust_hyper_offsets {
    u32 sender_pointer;
    u32 receiver_pointer;
    u32 send_position;
    u32 receive_position;
    u32 unbounded_receiver_pointer;
    u32 channel_receiver_pointer;
    u32 list_sender;
    u32 list_receive_position;
} rust_hyper_offsets_t;

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, executable_key_t);
    __type(value, rust_hyper_offsets_t);
    __uint(max_entries, k_max_rust_processes);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __uint(pinning, OBI_PIN_INTERNAL);
} rust_hyper_offsets SEC(".maps");

typedef struct rust_hyper_key {
    rust_task_key_t channel;
    u64 sequence;
} rust_hyper_key_t;

typedef struct rust_hyper_call {
    rust_hyper_key_t key;
    u64 counter;
    u32 depth;
    u8 registered_channel;
    u8 _pad[3];
} rust_hyper_call_t;

// HTTP Sender registers a channel
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, rust_task_key_t);
    __type(value, u8);
    __uint(max_entries, MAX_CONCURRENT_REQUESTS);
    __uint(pinning, OBI_PIN_INTERNAL);
} rust_hyper_channels SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, u64); // PID_TID
    __type(value, rust_hyper_call_t);
    __uint(max_entries, MAX_CONCURRENT_REQUESTS);
    __uint(pinning, OBI_PIN_INTERNAL);
} rust_hyper_sends SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, u64); // PID_TID
    __type(value, rust_hyper_call_t);
    __uint(max_entries, MAX_CONCURRENT_REQUESTS);
    __uint(pinning, OBI_PIN_INTERNAL);
} rust_hyper_receives SEC(".maps");

// This map carries the caller trace context across Hyper request queues,
// from the task that sends a request to the connection task that later picks it up.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, rust_hyper_key_t);
    __type(value, tp_info_pid_t);
    __uint(max_entries, MAX_CONCURRENT_REQUESTS);
    __uint(pinning, OBI_PIN_INTERNAL);
} rust_channel_context SEC(".maps");
