// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

#include <common/pin_internal.h>
#include <common/tp_info.h>

typedef struct dotnet_activity_key {
    u64 generation;
    u64 guid[2];
    u32 pid;
    u32 _pad;
} dotnet_activity_key_t;

typedef struct dotnet_thread_activity {
    u64 generation;
    u64 guid[2];
} dotnet_thread_activity_t;

// The tracing loader expands these maps only when .NET tracing is enabled.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, u32);
    __type(value, u64);
    __uint(max_entries, 1);
    __uint(pinning, OBI_PIN_INTERNAL);
} dotnet_processes SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, u64);
    __type(value, dotnet_thread_activity_t);
    __uint(max_entries, 1);
    __uint(pinning, OBI_PIN_INTERNAL);
} dotnet_threads SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, dotnet_activity_key_t);
    __type(value, tp_info_pid_t);
    __uint(max_entries, 1);
    __uint(pinning, OBI_PIN_INTERNAL);
} dotnet_contexts SEC(".maps");
