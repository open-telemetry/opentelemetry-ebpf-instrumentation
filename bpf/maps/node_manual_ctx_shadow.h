// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

#include <common/pin_internal.h>

#include <shared/obi_ctx.h>

// Saved request context and active Node.js span context for each thread.
// Keep the base for pop and manual-span parenting, and the active context for
// consumer parenting even if network capture updates traces_ctx_v1.
// fdextractor.js clears this state on callback switches; spancontext.js
// reapplies the current scope afterwards.
typedef struct node_manual_ctx {
    obi_ctx_info_t base;
    obi_ctx_info_t active;
    bool root_trace;
} node_manual_ctx_t;

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, u64); // pid_tgid
    __type(value, node_manual_ctx_t);
    __uint(max_entries, 1 << 14); // sized with traces_ctx_v1, whose entries it shadows
    __uint(pinning, OBI_PIN_INTERNAL);
} node_manual_ctx_shadow SEC(".maps");
