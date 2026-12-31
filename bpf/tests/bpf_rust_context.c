// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#include <assert.h>
#include <stdio.h>
#include <string.h>

#include <common/rust_task.h>

enum { k_entries = 32 };

typedef struct entry {
    void *map;
    rust_task_key_t key;
    tp_info_pid_t value;
} entry_t;

static entry_t entries[k_entries];
static bool enabled = true;
static rust_capabilities_t capabilities = {
    .task_context = 1, .client_context = 1, .tokio_runtime = 1};
static rust_thread_state_t threads[4];
static const u64 ids[] = {1ULL << 32 | 1, 1ULL << 32 | 2, 2ULL << 32 | 3, 1ULL << 32 | 4};
// A thread of the first process with no Rust state at all.
static const u64 untracked = 1ULL << 32 | 5;
// The request the current thread is serving, as server capture keys it by thread.
static bool serving = false;
static tp_info_pid_t server_span = {.tp = {.trace_id = {7}}, .valid = 1};
static rust_server_span_key_t live_spans[k_entries];
static bool live_used[k_entries];
// One HTTP/2 stream slot is enough: rust_h2_streams has its own key and value types.
static http2_conn_stream_t h2_stream;
static rust_server_span_key_t h2_stream_span;
static bool h2_stream_used = false;

static rust_server_span_key_t *live_span(const void *key) {
    for (u32 i = 0; i < k_entries; i++) {
        if (live_used[i] && memcmp(&live_spans[i], key, sizeof(live_spans[i])) == 0) {
            return &live_spans[i];
        }
    }
    return NULL;
}

static void *lookup(void *map, const void *key) {
    if (map == &rust_live_spans) {
        return live_span(key);
    }
    if (map == &rust_h2_streams) {
        if (h2_stream_used && memcmp(&h2_stream, key, sizeof(h2_stream)) == 0) {
            return &h2_stream_span;
        }
        return NULL;
    }
    if (map == &rust_capabilities) {
        return enabled ? &capabilities : NULL;
    }
    if (map == &server_traces) {
        return serving ? &server_span : NULL;
    }
    if (map == &rust_threads) {
        for (u32 i = 0; i < sizeof(ids) / sizeof(ids[0]); i++) {
            if (*(const u64 *)key == ids[i]) {
                return &threads[i];
            }
        }
        return NULL;
    }
    for (u32 i = 0; i < k_entries; i++) {
        if (entries[i].map == map && memcmp(&entries[i].key, key, sizeof(entries[i].key)) == 0) {
            return &entries[i].value;
        }
    }
    return NULL;
}

static long store(void *map, const void *key, const void *value, unsigned long long flags) {
    (void)flags;
    if (map == &rust_live_spans) {
        if (live_span(key)) {
            return 0;
        }
        for (u32 i = 0; i < k_entries; i++) {
            if (!live_used[i]) {
                live_used[i] = true;
                memcpy(&live_spans[i], key, sizeof(live_spans[i]));
                return 0;
            }
        }
        assert(false);
        return -1;
    }
    if (map == &rust_h2_streams) {
        h2_stream_used = true;
        memcpy(&h2_stream, key, sizeof(h2_stream));
        memcpy(&h2_stream_span, value, sizeof(h2_stream_span));
        return 0;
    }
    void *existing = lookup(map, key);
    const u32 size = sizeof(tp_info_pid_t);
    if (existing) {
        memcpy(existing, value, size);
        return 0;
    }
    for (u32 i = 0; i < k_entries; i++) {
        if (!entries[i].map) {
            entries[i].map = map;
            entries[i].key = *(const rust_task_key_t *)key;
            memcpy(&entries[i].value, value, size);
            return 0;
        }
    }
    assert(false);
    return -1;
}

static long erase(void *map, const void *key) {
    if (map == &rust_live_spans) {
        rust_server_span_key_t *live = live_span(key);
        if (live) {
            live_used[live - live_spans] = false;
        }
        return 0;
    }
    if (map == &rust_h2_streams) {
        if (lookup(map, key)) {
            h2_stream_used = false;
        }
        return 0;
    }
    for (u32 i = 0; i < k_entries; i++) {
        if (entries[i].map == map && memcmp(&entries[i].key, key, sizeof(entries[i].key)) == 0) {
            entries[i].map = NULL;
        }
    }
    return 0;
}

static void run_task(u32 thread, u64 task) {
    threads[thread] = (rust_thread_state_t){.tasks = {task}, .depth = 1, .polled_task = 1};
}

// trace 0 expects no context: either no entry or a cleared one.
static void expect_context(u32 thread, u8 trace) {
    const tp_info_pid_t *context = rust_current_context(ids[thread]);
    if (!trace) {
        assert(!context || !context->valid);
        return;
    }

    assert(context && context->valid);
    assert(context->tp.trace_id[0] == trace);
}

int main(void) {
    const u32 pid = obi_pid(ids[0]);
    bpf_map_lookup_elem_hook = lookup;
    bpf_map_update_elem_hook = store;
    bpf_map_delete_elem_hook = erase;
    run_task(0, 100);
    const tp_info_pid_t parent = {.tp = {.trace_id = {42}}, .valid = 1};
    rust_set_context(ids[0], &parent);

    const rust_task_key_t child = {.pid = pid, .addr = 200};
    rust_inherit_task_context(ids[0], &child);
    run_task(1, child.addr);
    expect_context(1, 42);
    // The spawned copy may outlive its request; the spawner's own context is unchanged.
    assert(rust_current_context(ids[1])->response_sent == 1);
    assert(rust_current_context(ids[0])->response_sent == 0);

    run_task(0, 300);
    // Replacing a task snapshot clears its old parent; invalid poll depth is rejected.
    rust_set_context(ids[1], &parent);
    rust_inherit_task_context(ids[0], &child);
    assert(!lookup(&rust_task_context, &child) && "a recycled task drops its old parent");
    expect_context(1, 0);
    threads[1].depth = k_rust_poll_depth + 1;
    assert(!rust_current_context(ids[1]));
    enabled = false;
    assert(!rust_current_context(ids[0]));
    assert(!rust_process_instrumented(ids[0]));
    assert(!rust_process_capabilities(pid));
    enabled = true;
    capabilities.task_context = 0;
    capabilities.client_context = 0;
    assert(rust_process_instrumented(ids[0]));
    assert(!rust_current_context(ids[0]));
    // Missing task hooks do not make a Tokio worker thread identify a request.
    assert(rust_process_capabilities(pid)->tokio_runtime);
    capabilities.tokio_runtime = 0;
    assert(!rust_process_capabilities(pid)->tokio_runtime);
    capabilities.tokio_runtime = 1;
    capabilities.task_context = 1;
    capabilities.client_context = 1;
    run_task(2, 100);
    assert(!rust_current_context(ids[2]));
    run_task(1, 100);
    expect_context(1, 42);
    // The poll probes resolve the same context from the worker state they already hold.
    assert(rust_thread_context(ids[1], &threads[1]) == rust_current_context(ids[1]));

    // A plain thread serves one request at a time: a task it spawns inherits that
    // request, marked as possibly ended. Spawning alone leaves the thread plain.
    const rust_task_key_t from_plain = {.pid = pid, .addr = 400};
    serving = true;
    threads[3] = (rust_thread_state_t){.spawn_depth = 1};
    assert(!rust_task_thread(ids[3]));
    assert(rust_task_thread(ids[1]) == &threads[1]);
    rust_inherit_task_context(ids[3], &from_plain);
    run_task(1, from_plain.addr);
    expect_context(1, 7);
    assert(rust_current_context(ids[1])->response_sent == 1);
    assert(server_span.response_sent == 0 && "the thread's own span is unchanged");

    erase(&rust_task_context, &from_plain);
    rust_inherit_task_context(untracked, &from_plain);
    expect_context(1, 7);

    // A polling thread's thread-keyed span may belong to any task it ran.
    threads[3].polled_task = 1;
    rust_inherit_task_context(ids[3], &from_plain);
    assert(!lookup(&rust_task_context, &from_plain));

    serving = false;
    rust_inherit_task_context(untracked, &from_plain);
    assert(!lookup(&rust_task_context, &from_plain));

    // A copy parents calls only while its request has not started the response.
    const tp_info_pid_t request = {.tp = {.trace_id = {50}, .span_id = {5}},
                                   .valid = 1,
                                   .req_type = k_event_type_http_request};
    const rust_server_span_key_t request_live = rust_server_span_key(pid, &request.tp);
    run_task(0, 500);
    rust_set_context(ids[0], &request);
    assert(live_span(&request_live));
    const rust_task_key_t pooled = {.pid = pid, .addr = 600};
    rust_inherit_task_context(ids[0], &pooled);
    run_task(1, pooled.addr);
    rust_expire_copied_context(ids[1], rust_thread_context(ids[1], &threads[1]));
    expect_context(1, 50);

    bpf_current_pid_tgid_value = ids[0];
    rust_end_server_span(&request.tp);
    assert(!live_span(&request_live));
    rust_expire_copied_context(ids[1], rust_thread_context(ids[1], &threads[1]));
    expect_context(1, 0);
    assert(lookup(&rust_task_context, &pooled) && "the dead copy stays, so no fallback runs");
    // The server task's own context is not a copy.
    rust_expire_copied_context(ids[0], rust_thread_context(ids[0], &threads[0]));
    expect_context(0, 50);

    // A task spawned from a dead copy inherits it dead.
    const rust_task_key_t grandchild = {.pid = pid, .addr = 700};
    rust_inherit_task_context(ids[1], &grandchild);
    const tp_info_pid_t *dead = lookup(&rust_task_context, &grandchild);
    assert(dead && !dead->valid);

    // Copies of requests the live map does not track are left alone.
    const tp_info_pid_t tcp_copy = {.tp = {.trace_id = {60}, .span_id = {6}},
                                    .valid = 1,
                                    .response_sent = 1,
                                    .req_type = k_event_type_tcp_request};
    store(&rust_task_context, &pooled, &tcp_copy, 0);
    rust_expire_copied_context(ids[1], rust_thread_context(ids[1], &threads[1]));
    expect_context(1, 60);

    // A plain thread's request is tracked too: the tasks it spawns copy it.
    threads[3] = (rust_thread_state_t){0};
    const tp_info_pid_t plain_request = {.tp = {.trace_id = {70}, .span_id = {7}},
                                         .valid = 1,
                                         .req_type = k_event_type_http_request};
    const rust_server_span_key_t plain_live = rust_server_span_key(pid, &plain_request.tp);
    rust_set_context(ids[3], &plain_request);
    assert(live_span(&plain_live));

    // The pid is part of the key: the same span id ended in another process stays live.
    bpf_current_pid_tgid_value = ids[2];
    rust_end_server_span(&plain_request.tp);
    assert(live_span(&plain_live));

    // A TCP server request is not recorded: no path would end it.
    const tp_info_pid_t tcp_request = {
        .tp = {.span_id = {9}}, .valid = 1, .req_type = k_event_type_tcp_request};
    rust_set_context(ids[3], &tcp_request);
    assert(!live_span(&(rust_server_span_key_t){.span_id = {9}, .pid = pid}));

    // Processes without task tracking neither record nor end server spans.
    enabled = false;
    const tp_info_pid_t untracked_request = {
        .tp = {.span_id = {8}}, .valid = 1, .req_type = k_event_type_http_request};
    rust_set_context(ids[3], &untracked_request);
    assert(!live_span(&(rust_server_span_key_t){.span_id = {8}, .pid = pid}));
    bpf_current_pid_tgid_value = ids[3];
    rust_end_server_span(&plain_request.tp);
    assert(live_span(&plain_live));
    enabled = true;

    // An HTTP/2 response that leaves its stream open keeps the span live for the
    // handler task hyper spawns per stream, until the stream ends.
    const tp_info_pid_t h2_request = {.tp = {.trace_id = {80}, .span_id = {10}},
                                      .valid = 1,
                                      .req_type = k_event_type_http_request};
    const rust_server_span_key_t h2_live = rust_server_span_key(pid, &h2_request.tp);
    const http2_conn_stream_t stream = {.pid_conn = {.pid = pid}, .stream_id = 3};
    run_task(0, 800);
    rust_set_context(ids[0], &h2_request);
    const rust_task_key_t h2_handler = {.pid = pid, .addr = 900};
    rust_inherit_task_context(ids[0], &h2_handler);
    run_task(1, h2_handler.addr);

    bpf_current_pid_tgid_value = ids[0];
    rust_keep_h2_span_live(&stream, &h2_request.tp);
    rust_expire_copied_context(ids[1], rust_thread_context(ids[1], &threads[1]));
    expect_context(1, 80);

    rust_end_h2_stream(&stream);
    assert(!live_span(&h2_live));
    assert(!lookup(&rust_h2_streams, &stream) && "an ended stream is forgotten");
    rust_expire_copied_context(ids[1], rust_thread_context(ids[1], &threads[1]));
    expect_context(1, 0);

    // Processes without task tracking record no stream.
    enabled = false;
    rust_keep_h2_span_live(&stream, &h2_request.tp);
    assert(!lookup(&rust_h2_streams, &stream));
    enabled = true;

    // An inert {valid=0, in_flight=0} server_traces tombstone on a plain thread
    // must be treated as absent: rust_copy_context deletes the destination key
    // instead of copying a tombstone into rust_task_context.
    const rust_task_key_t recycled = {.pid = pid, .addr = 950};
    store(&rust_task_context, &recycled, &parent, 0);
    serving = true;
    server_span = (tp_info_pid_t){.tp = {.trace_id = {91}},
                                  .valid = 0,
                                  .in_flight = 0,
                                  .req_type = k_event_type_http_request};
    rust_inherit_task_context(untracked, &recycled);
    assert(!lookup(&rust_task_context, &recycled));

    // An active conflict {valid=0, in_flight>0} on a plain thread still copies as
    // invalid so the child task cannot fall back to thread lookup.
    server_span = (tp_info_pid_t){.tp = {.trace_id = {92}},
                                  .valid = 0,
                                  .in_flight = 2,
                                  .req_type = k_event_type_http_request};
    rust_inherit_task_context(untracked, &recycled);
    const tp_info_pid_t *conflicted = lookup(&rust_task_context, &recycled);
    assert(conflicted && !conflicted->valid && conflicted->in_flight == 2);
    serving = false;

    printf("OK: %s\n", __FILE__);
    return 0;
}
