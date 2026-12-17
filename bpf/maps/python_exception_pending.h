// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

#include <common/pin_internal.h>
#include <common/python_exception_state.h>

enum { k_python_exception_pending_max = 512 };

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, python_exception_key_t);
    __type(value, python_exception_pending_t);
    __uint(max_entries, k_python_exception_pending_max);
    __uint(pinning, OBI_PIN_INTERNAL);
} python_exception_pending SEC(".maps");
