// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

#include <common/pin_internal.h>

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, u32);
    __type(value, u64);
    __uint(max_entries, 1);
    __uint(pinning, OBI_PIN_INTERNAL);
} python_task_generation SEC(".maps");

static __always_inline u64 allocate_python_task_generation(void) {
    const u32 key = 0;
    u64 *counter = (u64 *)bpf_map_lookup_elem(&python_task_generation, &key);
    if (!counter) {
        return 0;
    }

    __sync_fetch_and_add(counter, 1);
    return *counter;
}
