// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#include <stdio.h>
#include <string.h>

#define LIBBPF_PIN_BY_NAME 1
#define OBI_DOTNET_CONTEXT 1
#include <common/dotnet_context.h>

static const u64 thread_id = (42ULL << 32) | 43;
static u64 generation = 7;
static bool active = true;
static dotnet_thread_activity_t thread;
static tp_info_pid_t contexts[2];
static obi_ctx_info_t published;
static bool has_published;
static unsigned int failures;

static void *lookup(void *map, const void *key) {
    if (map == &dotnet_processes) {
        return active && *(const u32 *)key == 42 ? &generation : NULL;
    }
    if (map == &dotnet_threads) {
        return *(const u64 *)key == thread_id ? &thread : NULL;
    }
    if (map == &dotnet_contexts) {
        const dotnet_activity_key_t *activity = key;
        if (activity->generation == generation && activity->pid == 42 && activity->guid[0] >= 1 &&
            activity->guid[0] <= 2 && !activity->guid[1]) {
            return &contexts[activity->guid[0] - 1];
        }
    }
    return NULL;
}

static long update(void *map, const void *key, const void *value, unsigned long long flags) {
    (void)flags;
    if (map == &traces_ctx_v1 && *(const u64 *)key == thread_id) {
        memcpy(&published, value, sizeof(published));
        has_published = true;
    }
    return 0;
}

static long delete(void *map, const void *key) {
    if (map == &traces_ctx_v1 && *(const u64 *)key == thread_id) {
        has_published = false;
    }
    return 0;
}

static void check(bool condition, const char *message) {
    if (!condition) {
        fprintf(stderr, "FAIL: %s\n", message);
        failures++;
    }
}

int main(void) {
    bpf_map_lookup_elem_hook = lookup;
    bpf_map_update_elem_hook = update;
    bpf_map_delete_elem_hook = delete;
    g_traces_ctx_v1_enabled = true;
    contexts[0].tp.trace_id[0] = 1;
    contexts[0].tp.span_id[0] = 11;
    contexts[1].tp.trace_id[0] = 2;
    contexts[1].tp.span_id[0] = 22;
    thread.generation = generation;

    thread.guid[0] = 1;
    dotnet_sync_trace_context(thread_id);
    check(has_published && published.trace_id[0] == 1 && published.span_id[0] == 11,
          "publish current CLR Activity");
    thread.guid[0] = 2;
    dotnet_sync_trace_context(thread_id);
    check(has_published && published.trace_id[0] == 2 && published.span_id[0] == 22,
          "replace context when the thread switches requests");
    thread.guid[0] = 1;
    dotnet_sync_trace_context(thread_id);
    check(has_published && published.span_id[0] == 11, "restore a previous Activity");
    thread.guid[0] = 0;
    dotnet_sync_trace_context(thread_id);
    check(!has_published, "clear context when execution context is suppressed");
    thread.guid[0] = 1;
    dotnet_sync_trace_context(thread_id);
    thread.guid[0] = 3;
    dotnet_sync_trace_context(thread_id);
    check(!has_published, "unknown Activities cannot reuse the previous context");
    thread.guid[0] = 1;
    dotnet_sync_trace_context(thread_id);
    generation++;
    dotnet_sync_trace_context(thread_id);
    check(!has_published, "a new collection generation cannot reuse old context");
    thread.generation = generation;
    dotnet_sync_trace_context(thread_id);
    active = false;
    dotnet_sync_trace_context(thread_id);
    check(!has_published, "inactive processes cannot reuse old context");
    active = true;
    g_traces_ctx_v1_enabled = false;
    dotnet_sync_trace_context(thread_id);
    check(!has_published, "disabled context sharing stays disabled");
    return failures ? 1 : 0;
}
