// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

#include <common/http_types.h>
#include <common/map_sizing.h>
#include <common/pin_internal.h>
#include <common/tp_info.h>

enum { k_rust_poll_depth = 8 };

// Per-process maps hold one entry per instrumented Rust process on the node. They are
// not LRU: when one is full, a new process is left without Rust instrumentation.
enum { k_max_rust_processes = 1 << 10 };

typedef struct rust_task_key {
    u64 addr;
    u32 pid;
    u32 _pad;
} rust_task_key_t;

typedef struct rust_thread_state {
    u64 tasks[k_rust_poll_depth];
    u32 depth;
    u32 spawn_depth;
    // Set at the thread's first task poll. Spawning alone also creates this state, but
    // only a polling thread can run unrelated requests in turn.
    u8 polled_task;
    u8 hyper_handoff;
    u16 hyper_write_depth;
    u32 hyper_write_task_depth;
} rust_thread_state_t;

typedef struct rust_capabilities {
    u8 task_context;
    u8 client_context;
    u8 tokio_runtime;
} rust_capabilities_t;

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, u32);
    __type(value, rust_capabilities_t);
    __uint(max_entries, k_max_rust_processes);
    __uint(pinning, OBI_PIN_INTERNAL);
} rust_capabilities SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, u64);
    __type(value, rust_thread_state_t);
    __uint(max_entries, MAX_CONCURRENT_REQUESTS);
    __uint(pinning, OBI_PIN_INTERNAL);
} rust_threads SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, rust_task_key_t);
    __type(value, tp_info_pid_t);
    __uint(max_entries, MAX_CONCURRENT_SHARED_REQUESTS);
    __uint(pinning, OBI_PIN_INTERNAL);
} rust_task_context SEC(".maps");

typedef struct rust_server_span_key {
    unsigned char span_id[SPAN_ID_SIZE_BYTES];
    u32 pid;
    u32 _pad;
} rust_server_span_key_t;

// Server spans of task-tracked processes whose response has not started yet, or
// whose HTTP/2 stream has not ended.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, rust_server_span_key_t);
    __type(value, u8);
    __uint(max_entries, MAX_CONCURRENT_SHARED_REQUESTS);
    __uint(pinning, OBI_PIN_INTERNAL);
} rust_live_spans SEC(".maps");

// HTTP/2 streams whose response started before the stream ended, with their live
// server span.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, http2_conn_stream_t);
    __type(value, rust_server_span_key_t);
    __uint(max_entries, MAX_CONCURRENT_SHARED_REQUESTS);
    __uint(pinning, OBI_PIN_INTERNAL);
} rust_h2_streams SEC(".maps");
