// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#include <assert.h>
#include <errno.h>
#include <string.h>

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

struct super_block {
    u32 s_dev;
};

struct inode {
    u64 i_ino;
    struct super_block *i_sb;
};

struct mm_struct {
    struct file *exe_file;
};

static const void *unreadable;

static long read_user(void *dst, unsigned int size, const void *src) {
    if (!src || src == unreadable) {
        return -EFAULT;
    }
    memcpy(dst, src, size);
    return 0;
}

#define bpf_probe_read_user read_user
#include <generictracer/rust_hyper.h>

enum { k_entries = 32 };
enum { k_caller, k_driver, k_workers };

typedef struct entry {
    void *map;
    unsigned char key[sizeof(rust_hyper_key_t)];
    union {
        tp_info_pid_t context;
        rust_hyper_call_t call;
        u8 marker;
    } value;
} entry_t;

static entry_t entries[k_entries];
// The thread that started the caller's thread, and the request it is serving.
static pid_key_t spawning_thread = {.pid = 1, .tid = 7, .ns = 1};
static u8 spawned_thread;
static tp_info_pid_t spawning_server;
static rust_capabilities_t capabilities = {.task_context = 1};
static rust_thread_state_t threads[k_workers];
static const u64 ids[k_workers] = {[k_caller] = 1ULL << 32 | 1, [k_driver] = 1ULL << 32 | 2};

// Stand-ins for user memory: offsets come from these structs, not Rust payloads.
typedef struct queue {
    u64 references;
    u64 sent;
    u64 received;
} queue_t;

static queue_t queue;
static queue_t *handle = &queue;
static const rust_hyper_offsets_t offsets = {
    .send_position = offsetof(queue_t, sent),
    .receive_position = offsetof(queue_t, received),
    .list_sender = offsetof(queue_t, sent),
    .list_receive_position = offsetof(queue_t, received),
};

static size_t key_size(void *map) {
    if (map == &rust_hyper_sends || map == &rust_hyper_receives) {
        return sizeof(u64);
    }
    if (map == &rust_channel_context) {
        return sizeof(rust_hyper_key_t);
    }
    if (map == &rust_live_spans) {
        return sizeof(rust_server_span_key_t);
    }
    assert(map == &rust_task_context || map == &rust_hyper_channels);
    return sizeof(rust_task_key_t);
}

static size_t value_size(void *map) {
    if (map == &rust_hyper_sends || map == &rust_hyper_receives) {
        return sizeof(rust_hyper_call_t);
    }
    if (map == &rust_hyper_channels || map == &rust_live_spans) {
        return sizeof(u8);
    }
    assert(map == &rust_task_context || map == &rust_channel_context);
    return sizeof(tp_info_pid_t);
}

static entry_t *find(void *map, const void *key) {
    for (u32 i = 0; i < k_entries; i++) {
        if (entries[i].map == map && memcmp(entries[i].key, key, key_size(map)) == 0) {
            return &entries[i];
        }
    }
    return NULL;
}

static void *lookup(void *map, const void *key) {
    if (map == &rust_capabilities) {
        return &capabilities;
    }
    if (map == &clone_map) {
        // Every other thread was started by the spawning thread.
        return spawned_thread && memcmp(key, &spawning_thread, sizeof(spawning_thread))
                   ? &spawning_thread
                   : NULL;
    }
    if (map == &server_traces) {
        const trace_key_t *t_key = key;
        return spawning_server.valid &&
                       !memcmp(&t_key->p_key, &spawning_thread, sizeof(spawning_thread))
                   ? &spawning_server
                   : NULL;
    }
    if (map == &rust_threads) {
        for (u32 i = 0; i < k_workers; i++) {
            if (*(const u64 *)key == ids[i]) {
                return &threads[i];
            }
        }
        return NULL;
    }
    entry_t *entry = find(map, key);
    return entry ? &entry->value : NULL;
}

static long store(void *map, const void *key, const void *value, unsigned long long flags) {
    (void)flags;
    entry_t *entry = find(map, key);
    if (!entry) {
        for (u32 i = 0; i < k_entries; i++) {
            if (!entries[i].map) {
                entry = &entries[i];
                break;
            }
        }
    }
    assert(entry);
    entry->map = map;
    memcpy(entry->key, key, key_size(map));
    memcpy(&entry->value, value, value_size(map));
    return 0;
}

static long erase(void *map, const void *key) {
    entry_t *entry = find(map, key);
    if (!entry) {
        return -ENOENT;
    }
    entry->map = NULL;
    return 0;
}

static void set_parent(u32 worker, u8 trace) {
    const tp_info_pid_t parent = {.tp = {.trace_id = {trace}, .span_id = {trace}},
                                  .valid = 1,
                                  .req_type = k_event_type_http_request};
    rust_set_context(ids[worker], &parent);
}

static void expect_parent(u32 worker, u8 trace) {
    const tp_info_pid_t *parent = rust_current_context(ids[worker]);
    if (!trace) {
        assert(!parent || !parent->valid);
        return;
    }
    assert(parent && parent->valid);
    assert(parent->tp.trace_id[0] == trace);
}

static rust_hyper_key_t queue_key(u64 sequence) {
    return (rust_hyper_key_t){.channel = {.pid = obi_pid(ids[k_caller]), .addr = (u64)&queue},
                              .sequence = sequence};
}

static void reset(void) {
    memset(entries, 0, sizeof(entries));
    memset(threads, 0, sizeof(threads));
    queue = (queue_t){};
    unreadable = NULL;
    spawned_thread = 0;
    spawning_server = (tp_info_pid_t){};
    threads[k_caller] = (rust_thread_state_t){.tasks = {100}, .depth = 1, .polled_task = 1};
    threads[k_driver] = (rust_thread_state_t){.tasks = {200}, .depth = 1, .polled_task = 1};
    set_parent(k_caller, 1);
    set_parent(k_driver, 9);
}

static void send_request(void) {
    rust_hyper_send_begin(ids[k_caller], (u64)&handle, &offsets);
    queue.sent++;
    rust_hyper_send_end(ids[k_caller]);
}

static void receive_request(void) {
    rust_hyper_receive_begin(ids[k_driver], (u64)&handle, offsets.receiver_pointer, &offsets);
    queue.received++;
    rust_hyper_receive_end(ids[k_driver]);
}

static void test_rejected_send(void) {
    reset();
    const rust_hyper_key_t first = queue_key(0);
    rust_hyper_send_begin(ids[k_caller], (u64)&handle, &offsets);
    assert(lookup(&rust_channel_context, &first));
    rust_hyper_send_end(ids[k_caller]);
    assert(!lookup(&rust_channel_context, &first));
    assert(!lookup(&rust_hyper_channels, &first.channel));
    assert(!lookup(&rust_hyper_sends, &ids[k_caller]));

    // A rejected later send must preserve the earlier queued request and marker.
    send_request();
    set_parent(k_caller, 2);
    const rust_hyper_key_t second = queue_key(1);
    rust_hyper_send_begin(ids[k_caller], (u64)&handle, &offsets);
    rust_hyper_send_end(ids[k_caller]);
    assert(!lookup(&rust_channel_context, &second));
    assert(lookup(&rust_hyper_channels, &first.channel));
    receive_request();
    expect_parent(k_driver, 1);
    assert(!lookup(&rust_channel_context, &first));
}

static void test_pending_receive(void) {
    reset();
    send_request();
    const rust_hyper_key_t first = queue_key(0);

    rust_hyper_receive_begin(ids[k_driver], (u64)&handle, offsets.receiver_pointer, &offsets);
    rust_hyper_receive_end(ids[k_driver]);
    expect_parent(k_driver, 9);
    assert(lookup(&rust_channel_context, &first));
    assert(!lookup(&rust_hyper_receives, &ids[k_driver]));

    receive_request();
    expect_parent(k_driver, 1);
    assert(!lookup(&rust_channel_context, &first));
}

static void test_counter_read_failure(void) {
    reset();
    const rust_hyper_key_t first = queue_key(0);
    rust_hyper_send_begin(ids[k_caller], (u64)&handle, &offsets);
    unreadable = &queue.sent;
    rust_hyper_send_end(ids[k_caller]);
    assert(!lookup(&rust_channel_context, &first));
    assert(!lookup(&rust_hyper_channels, &first.channel));
    assert(!lookup(&rust_hyper_sends, &ids[k_caller]));

    unreadable = NULL;
    send_request();
    rust_hyper_receive_begin(ids[k_driver], (u64)&handle, offsets.receiver_pointer, &offsets);
    unreadable = &queue.received;
    rust_hyper_receive_end(ids[k_driver]);
    expect_parent(k_driver, 9);
    assert(lookup(&rust_channel_context, &first));
    assert(!lookup(&rust_hyper_receives, &ids[k_driver]));

    unreadable = NULL;
    receive_request();
    expect_parent(k_driver, 1);
}

static void test_first_send_during_receive(void) {
    reset();
    // The first sender can register the channel while the receiver is polling it.
    rust_hyper_receive_begin(ids[k_driver], (u64)&handle, offsets.receiver_pointer, &offsets);
    send_request();
    queue.received++;
    rust_hyper_receive_end(ids[k_driver]);
    expect_parent(k_driver, 1);
}

static void test_nested_calls(void) {
    reset();
    const rust_hyper_key_t first = queue_key(0);
    rust_hyper_send_begin(ids[k_caller], (u64)&handle, &offsets);
    rust_hyper_send_begin(ids[k_caller], (u64)&handle, &offsets);
    rust_hyper_send_end(ids[k_caller]);
    assert(lookup(&rust_channel_context, &first));
    assert(lookup(&rust_hyper_sends, &ids[k_caller]));
    // Only the outer return can roll back a rejected send.
    rust_hyper_send_end(ids[k_caller]);
    assert(!lookup(&rust_channel_context, &first));
    assert(!lookup(&rust_hyper_sends, &ids[k_caller]));

    rust_hyper_send_begin(ids[k_caller], (u64)&handle, &offsets);
    rust_hyper_send_begin(ids[k_caller], (u64)&handle, &offsets);
    queue.sent++;
    rust_hyper_send_end(ids[k_caller]);
    assert(lookup(&rust_hyper_sends, &ids[k_caller]));
    rust_hyper_send_end(ids[k_caller]);
    assert(!lookup(&rust_hyper_sends, &ids[k_caller]));

    rust_hyper_receive_begin(ids[k_driver], (u64)&handle, offsets.receiver_pointer, &offsets);
    rust_hyper_receive_begin(ids[k_driver], (u64)&handle, offsets.receiver_pointer, &offsets);
    queue.received++;
    rust_hyper_receive_end(ids[k_driver]);
    expect_parent(k_driver, 9);
    assert(lookup(&rust_channel_context, &first));
    rust_hyper_receive_end(ids[k_driver]);
    expect_parent(k_driver, 1);
    assert(!lookup(&rust_channel_context, &first));
    assert(!lookup(&rust_hyper_receives, &ids[k_driver]));
}

static void test_filtered_nested_receive(void) {
    reset();
    send_request();
    rust_hyper_receive_begin(ids[k_driver], (u64)&handle, offsets.receiver_pointer, &offsets);
    // A lower receive outside writer dispatch still has a return probe. It must
    // balance its entry without completing the enclosing Hyper receive.
    assert(!rust_hyper_receiving_request(ids[k_driver]));
    queue.received++;
    rust_hyper_receive_end(ids[k_driver]);
    expect_parent(k_driver, 9);
    rust_hyper_receive_end(ids[k_driver]);
    expect_parent(k_driver, 1);
}

static void test_list_receive(void) {
    reset();
    send_request();
    rust_hyper_write_begin(ids[k_driver]);
    rust_hyper_write_begin(ids[k_driver]);
    assert(rust_hyper_receiving_request(ids[k_driver]));
    rust_hyper_list_receive_begin(ids[k_driver], (u64)&queue, (u64)&queue.sent, &offsets);
    rust_hyper_list_receive_begin(ids[k_driver], (u64)&queue, (u64)&queue.sent, &offsets);
    queue.received++;
    rust_hyper_receive_end(ids[k_driver]);
    expect_parent(k_driver, 9);
    rust_hyper_receive_end(ids[k_driver]);
    expect_parent(k_driver, 1);
    rust_hyper_write_end(ids[k_driver]);
    assert(rust_hyper_receiving_request(ids[k_driver]));
    rust_hyper_write_end(ids[k_driver]);
    assert(!rust_hyper_receiving_request(ids[k_driver]));
}

static void test_channel_destruction_and_reuse(void) {
    reset();
    send_request();
    const rust_hyper_key_t first = queue_key(0);
    rust_hyper_drop(ids[k_driver], (u64)&handle, offsets.receiver_pointer);
    assert(!lookup(&rust_hyper_channels, &first.channel));
    // Shutdown drains do not replace the driver's parent with a queued request.
    receive_request();
    expect_parent(k_driver, 9);

    // A rejected send after destruction must not resurrect the HTTP marker.
    rust_hyper_send_begin(ids[k_caller], (u64)&handle, &offsets);
    rust_hyper_send_end(ids[k_caller]);
    assert(!lookup(&rust_hyper_channels, &first.channel));

    // Reuse both the allocation address and sequence number for a new caller.
    queue = (queue_t){};
    set_parent(k_caller, 2);
    send_request();
    receive_request();
    expect_parent(k_driver, 2);
    assert(!lookup(&rust_channel_context, &first));
}

static void test_reuse_without_parent(void) {
    reset();
    send_request();
    rust_hyper_drop(ids[k_driver], (u64)&handle, offsets.receiver_pointer);
    queue = (queue_t){};
    rust_task_key_t caller = {};
    assert(rust_current_task(ids[k_caller], &caller));
    erase(&rust_task_context, &caller);

    send_request();
    receive_request();
    expect_parent(k_driver, 0);
}

static rust_task_key_t clear_caller_context(void) {
    rust_task_key_t caller = {};
    assert(rust_current_task(ids[k_caller], &caller));
    erase(&rust_task_context, &caller);
    return caller;
}

static void serve_on_spawning_thread(u8 trace) {
    spawned_thread = 1;
    spawning_server = (tp_info_pid_t){.tp = {.trace_id = {trace}, .span_id = {trace}},
                                      .valid = 1,
                                      .req_type = k_event_type_http_request};
    const rust_server_span_key_t live =
        rust_server_span_key(obi_pid(ids[k_caller]), &spawning_server.tp);
    const u8 marker = 1;
    store(&rust_live_spans, &live, &marker, 0);
}

static void test_sender_on_thread_spawned_by_request(void) {
    reset();
    clear_caller_context();
    serve_on_spawning_thread(5);

    send_request();
    receive_request();
    expect_parent(k_driver, 5);
}

static void test_sender_ignores_ended_ancestor_request(void) {
    reset();
    clear_caller_context();
    spawned_thread = 1;
    spawning_server = (tp_info_pid_t){.tp = {.trace_id = {5}, .span_id = {5}},
                                      .valid = 1,
                                      .response_sent = 1,
                                      .req_type = k_event_type_http_request};

    send_request();
    receive_request();
    expect_parent(k_driver, 0);
}

static void test_sender_expired_context_skips_ancestor(void) {
    reset();
    rust_task_key_t caller = clear_caller_context();
    const tp_info_pid_t expired = {.tp = {.trace_id = {1}, .span_id = {1}}, .valid = 0};
    store(&rust_task_context, &caller, &expired, 0);
    serve_on_spawning_thread(5);

    send_request();
    receive_request();
    expect_parent(k_driver, 0);
}

static void test_missing_queued_parent(void) {
    reset();
    send_request();
    const rust_hyper_key_t first = queue_key(0);
    // LRU eviction must clear the driver's old parent on a successful receive.
    erase(&rust_channel_context, &first);
    receive_request();
    expect_parent(k_driver, 0);
}

int main(void) {
    bpf_map_lookup_elem_hook = lookup;
    bpf_map_update_elem_hook = store;
    bpf_map_delete_elem_hook = erase;
    test_rejected_send();
    test_pending_receive();
    test_counter_read_failure();
    test_first_send_during_receive();
    test_nested_calls();
    test_filtered_nested_receive();
    test_list_receive();
    test_channel_destruction_and_reuse();
    test_reuse_without_parent();
    test_missing_queued_parent();
    test_sender_on_thread_spawned_by_request();
    test_sender_ignores_ended_ancestor_request();
    test_sender_expired_context_skips_ancestor();
    return 0;
}
