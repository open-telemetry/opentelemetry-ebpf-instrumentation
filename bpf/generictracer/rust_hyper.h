// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <common/rust_task.h>
#include <common/executable.h>

#include <pid/valid_pid.h>

typedef struct rust_hyper_offsets {
    u32 sender_pointer;
    u32 receiver_pointer;
    u32 send_position;
    u32 receive_position;
    u32 unbounded_receiver_pointer;
    u32 channel_receiver_pointer;
    u32 list_sender;
    u32 list_receive_position;
} rust_hyper_offsets_t;

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, executable_key_t);
    __type(value, rust_hyper_offsets_t);
    __uint(max_entries, MAX_CONCURRENT_REQUESTS);
    __uint(pinning, OBI_PIN_INTERNAL);
} rust_hyper_offsets SEC(".maps");

typedef struct rust_hyper_key {
    rust_task_key_t channel;
    u64 sequence;
} rust_hyper_key_t;

typedef struct rust_hyper_call {
    rust_hyper_key_t key;
    u64 counter;
    u32 depth;
    u8 registered_channel;
    u8 _pad[3];
} rust_hyper_call_t;

// HTTP Sender registers a channel
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, rust_task_key_t);
    __type(value, u8);
    __uint(max_entries, MAX_CONCURRENT_REQUESTS);
    __uint(pinning, OBI_PIN_INTERNAL);
} rust_hyper_channels SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, u64); // PID_TID
    __type(value, rust_hyper_call_t);
    __uint(max_entries, MAX_CONCURRENT_REQUESTS);
    __uint(pinning, OBI_PIN_INTERNAL);
} rust_hyper_sends SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, u64); // PID_TID
    __type(value, rust_hyper_call_t);
    __uint(max_entries, MAX_CONCURRENT_REQUESTS);
    __uint(pinning, OBI_PIN_INTERNAL);
} rust_hyper_receives SEC(".maps");

// This map carries the caller trace context across Hyper request queues,
// from the task that sends a request to the connection task that later picks it up.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, rust_hyper_key_t);
    __type(value, tp_info_pid_t);
    __uint(max_entries, MAX_CONCURRENT_REQUESTS);
    __uint(pinning, OBI_PIN_INTERNAL);
} rust_channel_context SEC(".maps");

// Loads the config for the specific executable we are instrumenting
static __always_inline const rust_hyper_offsets_t *rust_hyper_config(u64 id) {
    if (!rust_task_context_enabled(id) || !valid_pid(id)) {
        return NULL;
    }

    executable_key_t executable = {};
    if (!current_executable_key(&executable)) {
        return NULL;
    }

    return bpf_map_lookup_elem(&rust_hyper_offsets, &executable);
}

// These two functions below snapshot the Hyper/Tokio channel queue position when a Rust function starts.
// That snapshot later lets OBI determine whether the call actually sent or received a request,
// without decoding Rust return types or request payloads.
static __always_inline bool rust_hyper_read_position(rust_hyper_call_t *call) {
    const long err =
        bpf_probe_read_user(&call->key.sequence, sizeof(call->key.sequence), (void *)call->counter);

    if (err) {
        bpf_dbg_printk("hyp pos ch=%llx, err=%ld", call->key.channel.addr, err);
        return false;
    }

    call->depth = 1;

    return true;
}

// We handle nested calls because all of the tracking is based on the current pid_tid, otherwise any
// return probes will prematurely finish work we want the outer probe to do. For example:
// poll_recv entry        > snapshot seq=41, depth=1
//   Rx::recv entry       > depth=2   (ignored)
//   Rx::recv return      > depth=1   (ignored)
// poll_recv return       > depth==1: take snapshot, check counter == 42
static __always_inline bool rust_hyper_begin(
    u64 id, u64 self, u32 pointer, u32 position, void *calls, rust_hyper_call_t *call) {
    rust_hyper_call_t *nested = bpf_map_lookup_elem(calls, &id);

    if (nested) {
        nested->depth++;
        return false;
    }

    call->key.channel.pid = obi_pid(id);
    long err = bpf_probe_read_user(
        &call->key.channel.addr, sizeof(call->key.channel.addr), (void *)(self + pointer));

    if (err) {
        bpf_dbg_printk("hyp bgn pointer self=%llx, err=%ld", self, err);
        return false;
    }

    if (!call->key.channel.addr) {
        return false;
    }

    call->counter = call->key.channel.addr + position;

    return rust_hyper_read_position(call);
}

static __always_inline bool
rust_hyper_save_call(u64 id, void *calls, const rust_hyper_call_t *call) {
    const long err = bpf_map_update_elem(calls, &id, call, BPF_ANY);
    if (err) {
        bpf_dbg_printk("hyp save ch=%llx, err=%ld", call->key.channel.addr, err);
        return false;
    }

    rust_thread_state_t *thread = bpf_map_lookup_elem(&rust_threads, &id);
    if (thread) {
        thread->hyper_handoff = 1;
    }

    return true;
}

static __always_inline void rust_save_channel_context(u64 id, const rust_hyper_key_t *key) {
    // Clear first so a failed update cannot leave a reused channel snapshot.
    bpf_map_delete_elem(&rust_channel_context, key);
    const tp_info_pid_t *parent = rust_spawner_context(id);

    if (parent) {
        const long err = bpf_map_update_elem(&rust_channel_context, key, parent, BPF_ANY);
        if (err) {
            bpf_dbg_printk("save fail ch=%llx, err=%ld", key->channel.addr, err);
        } else {
            bpf_dbg_printk("save ch=%llx, seq=%llu", key->channel.addr, key->sequence);
        }
    } else {
        bpf_dbg_printk("hyp no parent ch=%llx", key->channel.addr);
    }
}

static __always_inline void
rust_hyper_send_begin(u64 id, u64 self, const rust_hyper_offsets_t *offsets) {
    rust_hyper_call_t call = {};

    if (!rust_hyper_begin(
            id, self, offsets->sender_pointer, offsets->send_position, &rust_hyper_sends, &call)) {
        return;
    }

    if (!bpf_map_lookup_elem(&rust_hyper_channels, &call.key.channel)) {
        const u8 http1 = 1;
        const long err =
            bpf_map_update_elem(&rust_hyper_channels, &call.key.channel, &http1, BPF_ANY);
        if (err) {
            bpf_dbg_printk("hyp reg ch=%llx, err=%ld", call.key.channel.addr, err);
            return;
        }
        call.registered_channel = 1;
    }

    if (!rust_hyper_save_call(id, &rust_hyper_sends, &call)) {
        if (call.registered_channel) {
            bpf_map_delete_elem(&rust_hyper_channels, &call.key.channel);
        }

        return;
    }

    // HTTP Sender owns the next reservation throughout this call.
    rust_save_channel_context(id, &call.key);
}

static __always_inline bool rust_hyper_end(u64 id, void *calls, rust_hyper_call_t *call) {
    rust_hyper_call_t *saved = bpf_map_lookup_elem(calls, &id);
    if (!saved) {
        return false;
    }

    if (saved->depth > 1) {
        saved->depth--;
        return false;
    }

    *call = *saved;
    bpf_map_delete_elem(calls, &id);

    return true;
}

static __always_inline void rust_hyper_send_end(u64 id) {
    rust_hyper_call_t call = {};
    if (!rust_hyper_end(id, &rust_hyper_sends, &call)) {
        return;
    }

    u64 next = 0;
    const long err = bpf_probe_read_user(&next, sizeof(next), (void *)call.counter);
    if (err || next == call.key.sequence) {
        bpf_dbg_printk("undo ch=%llx, err=%ld", call.key.channel.addr, err);

        // Rejected sends never reserved the position. Do not decode Result<Request<B>>.
        bpf_map_delete_elem(&rust_channel_context, &call.key);

        // A send after receiver destruction must not resurrect the channel marker.
        // Existing registrations may still belong to an earlier queued request.
        if (call.registered_channel) {
            bpf_map_delete_elem(&rust_hyper_channels, &call.key.channel);
        }
    }
}

static __always_inline void
rust_hyper_receive_begin(u64 id, u64 self, u32 pointer, const rust_hyper_offsets_t *offsets) {
    rust_hyper_call_t call = {};
    if (rust_hyper_begin(
            id, self, pointer, offsets->receive_position, &rust_hyper_receives, &call)) {
        rust_hyper_save_call(id, &rust_hyper_receives, &call);
    }
}

// A successful receive always replaces the driver's parent, including a map miss.
static __always_inline void rust_adopt_channel_context(u64 id, const rust_hyper_key_t *key) {
    tp_info_pid_t context = {};

    const tp_info_pid_t *queued = bpf_map_lookup_elem(&rust_channel_context, key);
    if (queued) {
        context = *queued;
        context.response_sent = 1;
    } else {
        bpf_dbg_printk("no context ch=%llx", key->channel.addr);
    }

    bpf_map_delete_elem(&rust_channel_context, key);

    rust_task_key_t task = {};
    if (!rust_current_task(id, &task)) {
        bpf_dbg_printk("no task ch=%llx", key->channel.addr);
        return;
    }

    // A copy must not mark the original server span live again.
    rust_expire_copied_context(id, &context);
    const long err = bpf_map_update_elem(&rust_task_context, &task, &context, BPF_ANY);
    if (err) {
        bpf_dbg_printk("adopt failed task=%llx, err=%ld", task.addr, err);
    } else {
        bpf_dbg_printk("task=%llx, valid=%u", task.addr, context.valid);
    }
}

static __always_inline void rust_hyper_receive_end(u64 id) {
    rust_hyper_call_t call = {};
    if (!rust_hyper_end(id, &rust_hyper_receives, &call)) {
        return;
    }

    // Check after poll_recv, because a concurrent first send may register during this call.
    if (!bpf_map_lookup_elem(&rust_hyper_channels, &call.key.channel)) {
        return;
    }

    u64 next = 0;
    const long err = bpf_probe_read_user(&next, sizeof(next), (void *)call.counter);
    if (err) {
        bpf_dbg_printk("hyp pos ch=%llx, err=%ld", call.key.channel.addr, err);
        return;
    }

    if (next != call.key.sequence + 1) {
        return;
    }

    bpf_dbg_printk("hyp recv ch=%llx, seq=%llu", call.key.channel.addr, call.key.sequence);

    rust_adopt_channel_context(id, &call.key);
}

static __always_inline void rust_hyper_drop(u64 id, u64 self, u32 pointer) {
    rust_task_key_t channel = {.pid = obi_pid(id)};

    if (bpf_probe_read_user(&channel.addr, sizeof(channel.addr), (void *)(self + pointer)) == 0) {
        if (bpf_map_delete_elem(&rust_hyper_channels, &channel) == 0) {
            bpf_dbg_printk("drop ch=%llx", channel.addr);
        }
    }
}

// These scopes distinguish normal request dispatch from shutdown/error drains.
static __always_inline void rust_hyper_write_begin(u64 id) {
    rust_thread_state_t *thread = bpf_map_lookup_elem(&rust_threads, &id);
    if (!thread || !thread->depth) {
        return;
    }

    if (thread->hyper_write_depth && thread->hyper_write_task_depth != thread->depth) {
        return;
    }

    thread->hyper_write_task_depth = thread->depth;
    thread->hyper_write_depth++;
    thread->hyper_handoff = 1;
}

static __always_inline void rust_hyper_write_end(u64 id) {
    rust_thread_state_t *thread = bpf_map_lookup_elem(&rust_threads, &id);
    if (thread && thread->hyper_write_depth && thread->hyper_write_task_depth == thread->depth) {
        thread->hyper_write_depth--;
    }
}

static __always_inline bool rust_hyper_receiving_request(u64 id) {
    rust_thread_state_t *thread = bpf_map_lookup_elem(&rust_threads, &id);
    if (thread && thread->hyper_write_depth && thread->hyper_write_task_depth == thread->depth) {
        return true;
    }

    // Balance this return probe without ending an enclosing receiver call.
    rust_hyper_call_t *nested = bpf_map_lookup_elem(&rust_hyper_receives, &id);
    if (nested) {
        nested->depth++;
    }

    return false;
}

// list::Rx::pop receives the embedded list::Tx directly, not an Arc handle.
static __always_inline void
rust_hyper_list_receive_begin(u64 id, u64 self, u64 sender, const rust_hyper_offsets_t *offsets) {
    rust_hyper_call_t *nested = bpf_map_lookup_elem(&rust_hyper_receives, &id);
    if (nested) {
        nested->depth++;
        return;
    }

    if (sender < offsets->list_sender) {
        return;
    }

    rust_hyper_call_t call = {
        .key.channel = {.pid = obi_pid(id), .addr = sender - offsets->list_sender},
        .counter = self + offsets->list_receive_position,
    };

    if (rust_hyper_read_position(&call)) {
        rust_hyper_save_call(id, &rust_hyper_receives, &call);
    }
}
