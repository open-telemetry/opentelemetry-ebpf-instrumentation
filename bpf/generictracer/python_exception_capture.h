// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

#include <common/scratch_mem.h>

#include <generictracer/python_exception.h>

SCRATCH_MEM(python_exception_pending_t)
SCRATCH_MEM_SIZED(python_frame_buf, k_python_frame_buf_size)

// Walks active Python frames, skipping C-stack shims and non-code objects.
static __always_inline void python_exception_walk(const python_exception_proc_t *proc,
                                                  const u64 tstate,
                                                  python_exception_payload_t *payload) {
    unsigned char *buf = python_frame_buf_mem();
    if (!buf) {
        return;
    }

    u32 read_size = proc->frame_read_size;
    bpf_clamp_umax(read_size, k_python_frame_buf_size);
    u32 owner_offset = proc->frame_owner;
    bpf_clamp_umax(owner_offset, k_python_frame_buf_size - 1);

    u64 frame = python_exception_first_frame(proc, tstate);
    for (u32 i = 0; i < k_python_exception_max_walk && frame; i++) {
        if (bpf_probe_read_user(buf, read_size, (const void *)frame)) {
            return;
        }

        const u64 code = python_frame_field(buf, proc->frame_code) & ~k_python_stackref_tag;
        const bool shim = proc->frame_owner_cstack != k_python_frame_owner_none &&
                          buf[owner_offset] == proc->frame_owner_cstack;
        const u32 instr = python_frame_instr(proc, buf, code);
        frame = python_frame_field(buf, proc->frame_previous);

        if (shim || !python_is_code(proc, code)) {
            continue;
        }

        const u8 n = payload->frame_count;
        if (n >= k_python_exception_max_frames) {
            payload->flags |= k_python_exception_truncated;
            return;
        }

        payload->frames[n].code = code;
        payload->frames[n].instr = instr;
        payload->frames[n]._pad = 0;
        payload->frame_count = n + 1;
    }

    if (frame) {
        payload->flags |= k_python_exception_truncated;
    }
}

// A re-raise adds the current frame outside the existing traceback. Save both
// while they are available, including for responses sent after the handler exits.
static __always_inline void python_exception_capture_frames(const python_exception_proc_t *proc,
                                                            const u64 tstate,
                                                            const u64 traceback,
                                                            python_exception_payload_t *payload) {
    payload->frame_count = 0;
    payload->flags &= ~k_python_exception_truncated;
    if (traceback) {
        python_traceback_walk(proc,
                              traceback,
                              payload->frames,
                              &payload->frame_count,
                              &payload->flags,
                              k_python_exception_max_frames);
    }
    python_exception_walk(proc, tstate, payload);
}

static __always_inline void python_exception_capture(const python_exception_proc_t *proc,
                                                     const u64 tstate,
                                                     const u64 type,
                                                     const u64 value,
                                                     const u64 value_type,
                                                     python_exception_candidate_t *candidate) {
    const bool instance = python_exception_instance(proc, value_type);
    candidate->capture_ns = bpf_ktime_get_ns();
    candidate->pid_tgid = bpf_get_current_pid_tgid();
    candidate->tstate = tstate;
    candidate->exception = instance ? value : 0;
    candidate->propagated = 0;
    candidate->swallowed = 0;

    python_exception_payload_t *payload = &candidate->payload;
    payload->type = type;
    payload->flags = 0;
    payload->_pad = 0;
    payload->layout = proc->layout;
    python_exception_message(proc,
                             instance ? value_type : type,
                             value,
                             value_type,
                             &payload->message,
                             payload->text,
                             sizeof(payload->text));

    const u64 traceback = instance ? python_read_ptr(value + proc->exception_traceback) : 0;
    python_exception_capture_frames(proc, tstate, traceback, payload);
}

// The request's candidates, updated in place; a request's first raise creates
// them empty.
static __always_inline python_exception_pending_t *
python_exception_pending_slot(const python_exception_key_t *key) {
    python_exception_pending_t *pending = bpf_map_lookup_elem(&python_exception_pending, key);
    if (pending) {
        return pending;
    }

    python_exception_pending_t *empty = python_exception_pending_t_mem();
    if (!empty) {
        return NULL;
    }
    empty->latest.capture_ns = 0;
    empty->latest.exception = 0;
    empty->kept.capture_ns = 0;
    empty->kept.exception = 0;
    empty->replacement.capture_ns = 0;
    bpf_map_update_elem(&python_exception_pending, key, empty, BPF_NOEXIST);
    return bpf_map_lookup_elem(&python_exception_pending, key);
}
