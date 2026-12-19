// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>
#include <bpfcore/utils.h>

#include <common/exception_emit.h>
#include <common/python_exception_state.h>
#include <common/tp_info.h>

#include <logger/bpf_dbg.h>

#include <maps/python_exception_pending.h>
#include <maps/python_exception_procs.h>

#include <pid/pid_helpers.h>

// Whether this thread is writing the response of the request that owns `tp`.
static __always_inline bool python_exception_responding(const tp_info_t *tp) {
    tp_info_t current = {};
    return python_exception_owner(bpf_get_current_pid_tgid(), &current) != k_exception_owner_none &&
           __builtin_memcmp(current.span_id, tp->span_id, sizeof(current.span_id)) == 0;
}

// The candidate's propagated instance while the thread that raised it handles
// it, which holds a reference to it. A freed candidate's address can hold
// another request's exception, so it is only matched against handled ones.
static __always_inline u64 python_exception_live(const python_exception_proc_t *proc,
                                                 const python_exception_candidate_t *candidate,
                                                 const u64 kept) {
    if (!candidate->capture_ns || candidate->pid_tgid != bpf_get_current_pid_tgid()) {
        return 0;
    }

    const u64 handled = python_exception_handled(proc, candidate->tstate, candidate, kept);
    return handled && python_exception_propagated(proc, handled, candidate->payload.type) ? handled
                                                                                          : 0;
}

// Selects the latest propagated exception unless it was swallowed while the
// kept candidate was being handled, else the kept candidate if it propagated.
static __always_inline const python_exception_candidate_t *
python_exception_choose(const python_exception_proc_t *proc,
                        const python_exception_pending_t *pending,
                        const tp_info_t *tp,
                        u64 *live_exception) {
    const python_exception_candidate_t *latest = &pending->latest;
    const python_exception_candidate_t *kept = &pending->kept;
    const bool responding = python_exception_responding(tp);

    const u64 live = responding ? python_exception_live(proc, latest, kept->exception) : 0;
    if (live && !python_exception_swallowed(proc, live, kept)) {
        *live_exception = live;
        return latest;
    }
    if (!live && latest->propagated && !latest->swallowed) {
        return latest;
    }

    const u64 held = responding ? python_exception_live(proc, kept, 0) : 0;
    const python_exception_candidate_t *replacement = &pending->replacement;
    const u64 replaced = responding ? python_exception_live(proc, replacement, 0) : 0;
    if (replaced && !python_exception_swallowed(proc, replaced, kept)) {
        *live_exception = replaced;
        return replacement;
    }

    if (!kept->capture_ns) {
        return NULL;
    }
    *live_exception = held;
    return kept->propagated || held ? kept : NULL;
}

// Sends the exception of the server request that owns `tp`, if it was raised
// after the request started.
static __always_inline void
python_exception_emit(const u32 host_pid, const tp_info_t *tp, const u64 request_start_ns) {
    python_exception_key_t key = {.pid = host_pid};
    __builtin_memcpy(key.span_id, tp->span_id, sizeof(key.span_id));

    python_exception_pending_t *pending = bpf_map_lookup_elem(&python_exception_pending, &key);
    if (!pending) {
        bpf_dbg_printk("python exception: no pending capture pid=%d", host_pid);
        return;
    }

    const u32 process_pid = pending->latest.payload.obi_pid;
    const python_exception_proc_t *proc =
        bpf_map_lookup_elem(&python_exception_procs, &process_pid);
    u64 live_exception = 0;
    const python_exception_candidate_t *candidate =
        proc ? python_exception_choose(proc, pending, tp, &live_exception) : NULL;
    if (!candidate || candidate->capture_ns < request_start_ns) {
        bpf_dbg_printk("python exception: no eligible candidate pid=%d", host_pid);
        bpf_map_delete_elem(&python_exception_pending, &key);
        return;
    }

    exception_record_t *record = exception_record_start();
    if (!record) {
        bpf_map_delete_elem(&python_exception_pending, &key);
        return;
    }

    record->hdr.capture_ns = candidate->capture_ns;
    record->hdr.tp = *tp;
    task_pid(&record->hdr.pid);
    record->hdr.runtime = k_exception_runtime_python;
    record->hdr.owner = candidate->owner;
    python_exception_payload_t *payload = (void *)record->payload;
    bpf_probe_read_kernel(
        payload, offsetof(python_exception_payload_t, links), &candidate->payload);
    if (live_exception) {
        const u64 traceback = python_read_ptr(live_exception + proc->exception_traceback);
        if (traceback) {
            payload->flags &= ~k_python_exception_truncated;
            python_traceback_walk(proc,
                                  traceback,
                                  payload->frames,
                                  &payload->frame_count,
                                  &payload->flags,
                                  k_python_exception_max_frames);
            if (!payload->frame_count) {
                bpf_probe_read_kernel(
                    payload, offsetof(python_exception_payload_t, links), &candidate->payload);
            }
        }
    }
    u8 frames = payload->frame_count;
    bpf_clamp_umax(frames, k_python_exception_max_frames);
    u32 len = offsetof(python_exception_payload_t, frames) + frames * sizeof(payload->frames[0]);
    if (payload->link_count) {
        if (bpf_probe_read_kernel(record->payload + len,
                                  sizeof(payload->links[0]),
                                  &candidate->payload.links[0]) == 0) {
            len += sizeof(payload->links[0]);
        } else {
            payload->link_count = 0;
        }
    }
    record->hdr.payload_len = len;

    bpf_dbg_printk("python exception: submitting pid=%d, owner=%d", host_pid, candidate->owner);
    exception_record_submit(record);
    bpf_map_delete_elem(&python_exception_pending, &key);
}
