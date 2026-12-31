// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

#include <common/pin_internal.h>
#include <common/python_exception_state.h>

#include <pid/maps/map_sizing.h>

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, u32); // OBI-visible PID
    __type(value, python_exception_proc_t);
    __uint(max_entries, k_max_concurrent_pids);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __uint(pinning, OBI_PIN_INTERNAL);
} python_exception_procs SEC(".maps");
