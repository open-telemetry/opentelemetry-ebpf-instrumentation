// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#include <assert.h>
#include <string.h>

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

#define __TARGET_ARCH_x86
#define __ksym
#define LIBBPF_PIN_BY_NAME 1

struct pt_regs {
    u64 di, si, dx, ax, ip;
};

#define PT_REGS_PARM1(ctx) ((ctx)->di)
#define PT_REGS_PARM2(ctx) ((ctx)->si)
#define PT_REGS_PARM3(ctx) ((ctx)->dx)
#define PT_REGS_RC(ctx) ((ctx)->ax)
#define PT_REGS_IP(ctx) ((ctx)->ip)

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

#include <generictracer/rust.c>

static rust_thread_state_t thread;
static rust_capabilities_t capabilities = {.task_context = 1};
static rust_hyper_call_t send_call, receive_call;
static bool sending, receiving;
static tp_info_pid_t queued_parent = {.valid = 1};

static void *lookup(void *map, const void *key) {
    if (map == &rust_capabilities) {
        return &capabilities;
    }
    if (map == &rust_channel_context) {
        return &queued_parent;
    }
    if (map == &rust_threads || map == &rust_hyper_sends || map == &rust_hyper_receives) {
        assert(*(const u64 *)key == bpf_current_pid_tgid_value);
    }
    if (map == &rust_threads) {
        return &thread;
    }
    if (map == &rust_hyper_sends) {
        return sending ? &send_call : NULL;
    }
    if (map == &rust_hyper_receives) {
        return receiving ? &receive_call : NULL;
    }
    return NULL;
}

static long store(void *map, const void *key, const void *value, unsigned long long flags) {
    (void)flags;
    assert(*(const u64 *)key == bpf_current_pid_tgid_value);
    if (map == &rust_hyper_sends) {
        send_call = *(const rust_hyper_call_t *)value;
        sending = true;
    } else {
        assert(map == &rust_hyper_receives);
        receive_call = *(const rust_hyper_call_t *)value;
        receiving = true;
    }
    return 0;
}

static long erase(void *map, const void *key) {
    assert(*(const u64 *)key == bpf_current_pid_tgid_value);
    if (map == &rust_hyper_sends) {
        sending = false;
    } else {
        assert(map == &rust_hyper_receives);
        receiving = false;
    }
    return 0;
}

int main(void) {
    bpf_current_pid_tgid_value = 1ULL << 32 | 1;
    bpf_map_lookup_elem_hook = lookup;
    bpf_map_update_elem_hook = store;
    bpf_map_delete_elem_hook = erase;
    const u64 id = bpf_current_pid_tgid_value;
    struct pt_regs first = {.di = 100};
    struct pt_regs second = {.di = 200};
    const rust_hyper_call_t unfinished = {.depth = 1};

    obi_rust_task_poll(&first);
    rust_hyper_write_begin(id);
    assert(rust_hyper_receiving_request(id));
    assert(rust_hyper_save_call(id, &rust_hyper_sends, &unfinished));
    assert(rust_hyper_save_call(id, &rust_hyper_receives, &unfinished));

    // A nested poll must leave the enclosing writer and its calls intact.
    obi_rust_task_poll(&second);
    obi_rust_task_poll_ret(&second);
    assert(rust_hyper_receiving_request(id));
    assert(lookup(&rust_hyper_sends, &id));
    assert(lookup(&rust_hyper_receives, &id));

    // A panic skips the writer and call return probes. Tokio catches it inside
    // the outer poll, then runs an unrelated task on the same worker.
    obi_rust_task_poll_ret(&first);
    obi_rust_task_poll(&second);
    assert(!rust_hyper_receiving_request(id) &&
           "an unwound writer must not authorize another task");
    assert(!lookup(&rust_hyper_sends, &id));
    assert(!lookup(&rust_hyper_receives, &id));
    assert(!thread.hyper_handoff);
    assert(!thread.hyper_write_task_depth);
    assert(lookup(&rust_channel_context, &unfinished.key) == &queued_parent);

    // A new, balanced dispatch must still work and close its own scope.
    rust_hyper_write_begin(id);
    assert(rust_hyper_receiving_request(id));
    rust_hyper_write_end(id);
    assert(!rust_hyper_receiving_request(id));
    obi_rust_task_poll_ret(&second);
    return 0;
}
