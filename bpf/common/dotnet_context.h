// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

#include <common/tp_info.h>

#if defined(OBI_DOTNET_CONTEXT) || defined(OBI_DOTNET_HEADERS)

#include <maps/dotnet_processes.h>
#include <pid/pid.h>

volatile const bool g_bpf_dotnet_enabled = false;

static __always_inline bool dotnet_process_active(u64 id) {
    if (!g_bpf_dotnet_enabled) {
        return false;
    }
    const u32 pid = obi_pid(id);
    return bpf_map_lookup_elem(&dotnet_processes, &pid) != NULL;
}

static __always_inline bool dotnet_http_active(void) {
    return dotnet_process_active(bpf_get_current_pid_tgid());
}

#else

static __always_inline bool dotnet_http_active(void) {
    return false;
}

#endif

#ifdef OBI_DOTNET_CONTEXT

#include <bpfcore/bpf_builtins.h>
#include <maps/dotnet_context.h>
#include <maps/tp_info_mem.h>
#include <pid/valid_pid.h>
#include <shared/obi_ctx.h>

static __always_inline bool dotnet_context_active(u64 id) {
    return dotnet_process_active(id);
}

static __always_inline const tp_info_pid_t *dotnet_thread_context(u64 id) {
    const u32 pid = valid_pid(id);
    const u64 *generation = bpf_map_lookup_elem(&dotnet_processes, &pid);
    const dotnet_thread_activity_t *thread = bpf_map_lookup_elem(&dotnet_threads, &id);
    if (!generation || !thread || thread->generation != *generation) {
        return NULL;
    }
    dotnet_activity_key_t key = {.generation = *generation, .pid = pid};
    __builtin_memcpy(key.guid, thread->guid, sizeof(key.guid));
    return bpf_map_lookup_elem(&dotnet_contexts, &key);
}

// Keep thread-keyed log enrichment in step with CLR execution-context switches.
static __always_inline void dotnet_sync_trace_context(u64 id) {
    const tp_info_pid_t *context = dotnet_thread_context(id);
    if (context) {
        obi_ctx__set(id, &context->tp);
    } else {
        obi_ctx__del(id);
    }
}

static __always_inline tp_info_pid_t *
dotnet_parent_trace(u64 id, const tp_info_t *wire, u64 request_ts) {
    const tp_info_pid_t *context = dotnet_thread_context(id);
    if (!context ||
        (wire && bpf_memcmp(wire->trace_id, context->tp.trace_id, sizeof(wire->trace_id)))) {
        return NULL;
    }
    tp_info_pid_t *parent = tp_info_backup_mem();
    if (!parent) {
        return NULL;
    }
    *parent = *context;
    // CLR context remains authoritative beyond the generic transaction window.
    parent->tp.ts = request_ts;
    return parent;
}

#else

static __always_inline bool dotnet_context_active(u64 id) {
    (void)id;
    return false;
}

static __always_inline tp_info_pid_t *
dotnet_parent_trace(u64 id, const tp_info_t *wire, u64 request_ts) {
    (void)id;
    (void)wire;
    (void)request_ts;
    return NULL;
}

#endif
