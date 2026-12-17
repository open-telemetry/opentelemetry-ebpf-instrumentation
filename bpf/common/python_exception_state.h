// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>
#include <bpfcore/utils.h>

#include <common/exception_event.h>
#include <common/python_exception.h>
#include <common/python_task.h>
#include <common/runtime.h>
#include <common/scratch_mem.h>
#include <common/tp_info.h>
#include <common/trace_key.h>

#include <maps/python_context_task.h>
#include <maps/python_thread_state.h>
#include <maps/server_traces.h>

#include <pid/pid_helpers.h>

enum {
    // Frames walked per raise, including C-stack shim frames that are skipped.
    k_python_exception_max_walk = 32,
    // Traceback entries walked; the innermost frames are kept.
    k_python_traceback_max_walk = 128,
    // Exception states searched for the exception being handled.
    k_python_exc_info_max_walk = 16,
    // Covers the frame fields read on every supported version, PyFrameObject.f_lasti on 3.9.
    k_python_frame_buf_size = 112,
    k_python_frame_owner_none = 0xff,
};

// ABI-stable object offsets on 64-bit CPython 3.9-3.14.
enum {
    k_python_object_refcnt = 0,
    k_python_object_type = 8,
    k_python_var_object_size = 16,
    k_python_exception_args = 24,
    // PyBaseExceptionObject.context follows traceback.
    k_python_exception_context_after_traceback = 8,
    k_python_unicode_length = 16,
    k_python_unicode_state = 32,
    k_python_traceback_next = 16,
    k_python_traceback_frame = 24,
    k_python_traceback_lasti = 32,
    k_python_type_str = 136,
    // ob_size, or lv_tag on 3.12+, followed by the int's digits
    k_python_long_value = 16,
};

// PyLongObject digits: 30 bits in a u32 on 64-bit builds.
enum {
    k_python_long_digit_size = 4,
    // lv_tag keeps the sign and flags below the digit count
    k_python_long_tag_shift = 3,
};

// PEP 393 str state bits.
enum {
    k_python_unicode_1byte_kind = 1,
    k_python_unicode_2byte_kind = 2,
    k_python_unicode_4byte_kind = 4,
    k_python_unicode_kind_shift = 2,
    k_python_unicode_kind_mask = 7,
    k_python_unicode_compact = 1 << 5,
    k_python_unicode_ascii = 1 << 6,
};

// CPython 3.14 tags _PyStackRef pointers in their low bit.
static const u64 k_python_stackref_tag = 1;

// Per-process CPython layout, written by user space before the probe attaches.
typedef struct python_exception_proc {
    u64 main_interp;
    u64 code_type;
    u64 unicode_type;
    u64 tuple_type;
    u64 stop_iteration;
    u64 stop_async_iteration;
    u64 generator_exit;
    u64 long_type;
    // tp_str of BaseException and KeyError, whose str() OBI renders
    u64 base_exception_str;
    u64 key_error_str;
    python_exception_layout_t layout;
    u16 code_adaptive;
    u8 type_flags;
    u8 tstate_interp;
    // _PyCFrame* on 3.11 and 3.12, the current frame on 3.13+
    u8 tstate_frame;
    u8 cframe_current_frame;
    u8 frame_is_cframe;
    u8 frame_code;
    u8 frame_previous;
    u8 frame_instr;
    u8 frame_owner;
    // owner value of C-stack shim frames, k_python_frame_owner_none before 3.12
    u8 frame_owner_cstack;
    u8 tuple_items;
    u8 exception_traceback;
    u8 exception_context;
    u8 exception_cause;
    u8 exception_suppress_context;
    // ints keep lv_tag instead of ob_size, from 3.12
    u8 long_tagged;
    // bytes of each frame to read, at most k_python_frame_buf_size
    u8 frame_read_size;
    // 3.9 and 3.10 frames are PyFrameObjects with an int f_lasti, in bytes on 3.9
    u8 frame_lasti_int;
    u8 frame_lasti_bytes;
    // PyFrameObject.f_frame on 3.11+, 0 when frame objects are the frames
    u8 frame_object_frame;
    // PyThreadState.exc_info and the _PyErr_StackItem fields it points to
    u8 tstate_exc_info;
    u8 err_item_value;
    u8 err_item_previous;
    u8 _pad[7];
} python_exception_proc_t;

typedef struct python_exception_key {
    u32 pid;
    unsigned char span_id[SPAN_ID_SIZE_BYTES];
} python_exception_key_t;

// One raise inside a server request.
typedef struct python_exception_candidate {
    u64 capture_ns;
    u64 pid_tgid;
    u64 tstate;
    // the raised instance; 0 when C code raised a str or tuple
    u64 exception;
    u8 owner;
    // seen outside the frame that raised it
    u8 propagated;
    // last seen caught without leaving the frame handling the kept candidate
    u8 swallowed;
    u8 _pad[5];
    python_exception_payload_t payload;
} python_exception_candidate_t;

// Candidates for one request. A replacement can still escape the handler
// while a finally block raises another exception.
typedef struct python_exception_pending {
    python_exception_candidate_t latest;
    python_exception_candidate_t kept;
    python_exception_candidate_t replacement;
} python_exception_pending_t;

SCRATCH_MEM_SIZED(python_traceback_ring,
                  sizeof(python_exception_frame_t) * k_python_exception_max_frames)

static __always_inline u64 python_read_ptr(const u64 address) {
    u64 value = 0;
    bpf_probe_read_user(&value, sizeof(value), (const void *)address);
    return value;
}

static __always_inline u64 python_object_type(const u64 object) {
    return object ? python_read_ptr(object + k_python_object_type) : 0;
}

// The request served by this thread while its response is pending.
static __always_inline enum exception_owner python_exception_thread_owner(const u32 host_pid,
                                                                          tp_info_t *tp) {
    trace_key_t key = {};
    trace_key_from_pid_tid(&key);
    const tp_info_pid_t *server = bpf_map_lookup_elem(&server_traces, &key);
    if (!server || !server->valid || server->response_sent || server->pid != host_pid) {
        return k_exception_owner_none;
    }
    *tp = server->tp;
    return k_exception_owner_thread;
}

// The asyncio task running on this thread owns the raise, through the request
// it serves; a stale task owns nothing. A thread with no task, or whose context
// no task owns, falls back to the request it is serving.
static __always_inline enum exception_owner python_exception_owner(const u64 id, tp_info_t *tp) {
    const python_thread_state_t *thread = bpf_map_lookup_elem(&python_thread_state, &id);

    python_task_ref_t task = {};
    python_task_resolution_t resolution = PYTHON_TASK_NOT_FOUND;
    if (thread && thread->current_task) {
        trace_key_t key = {};
        trace_key_from_pid_tid(&key);
        resolution = resolve_python_current_task(&key, id, &task);
    } else if (thread && thread->current_context) {
        const python_addr_key_t key = python_addr_key(id, thread->current_context);
        const python_context_task_t *context = bpf_map_lookup_elem(&python_context_task, &key);
        // Synchronous thread contexts can change their variables without owning a task.
        // Validate stale bindings only when the context has a recorded task owner.
        if (context && (context->task.addr || context->task.generation)) {
            resolution = resolve_python_task_from_context(id, thread->current_context, &task);
        }
    }

    if (resolution == PYTHON_TASK_STALE) {
        return k_exception_owner_none;
    }
    if (resolution == PYTHON_TASK_NOT_FOUND) {
        return python_exception_thread_owner(pid_from_pid_tgid(id), tp);
    }

    const tp_info_pid_t *server = find_python_owning_server_trace(id, task, NULL);
    if (!server || !server->valid) {
        return k_exception_owner_none;
    }

    *tp = server->tp;
    return k_exception_owner_ongoing;
}

// Whether a live exception left the frame that raised it: its traceback gains
// an entry for each frame it passes through.
static __always_inline bool
python_exception_propagated(const python_exception_proc_t *proc, const u64 value, const u64 type) {
    if ((s64)python_read_ptr(value + k_python_object_refcnt) <= 0 ||
        python_object_type(value) != type) {
        return false;
    }

    const u64 traceback = python_read_ptr(value + proc->exception_traceback);
    return traceback && python_read_ptr(traceback + k_python_traceback_next);
}

// The code object a PyFrameObject runs, through its interpreter frame on 3.11+.
static __always_inline u64 python_frame_object_code(const python_exception_proc_t *proc,
                                                    const u64 frame_object) {
    u64 frame = frame_object;
    if (proc->frame_object_frame) {
        frame = python_read_ptr(frame_object + proc->frame_object_frame);
    }

    return python_read_ptr(frame + proc->frame_code) & ~k_python_stackref_tag;
}

// The innermost entry of a traceback, where its exception was raised; 0 when
// the traceback is longer than the walk.
static __always_inline u64 python_traceback_start(u64 traceback) {
    for (u32 i = 0; i < k_python_traceback_max_walk && traceback; i++) {
        const u64 next = python_read_ptr(traceback + k_python_traceback_next);
        if (!next) {
            return traceback;
        }
        traceback = next;
    }

    return 0;
}

// Whether a traceback entry is at the frame's code and instruction.
static __always_inline bool python_traceback_at(const python_exception_proc_t *proc,
                                                const u64 entry,
                                                const python_exception_frame_t *frame) {
    s32 lasti = 0;
    bpf_probe_read_user(&lasti, sizeof(lasti), (const void *)(entry + k_python_traceback_lasti));
    const u32 instr = lasti > 0 ? (u32)lasti >> 1 : 0;
    const u64 code =
        python_frame_object_code(proc, python_read_ptr(entry + k_python_traceback_frame));
    return code == frame->code && instr == frame->instr;
}

// Finds the exception instance being handled on this thread that the candidate captured.
static __always_inline u64 python_exception_handled(const python_exception_proc_t *proc,
                                                    const u64 tstate,
                                                    const python_exception_candidate_t *candidate,
                                                    const u64 kept) {
    u64 item = python_read_ptr(tstate + proc->tstate_exc_info);
    for (u32 i = 0; i < k_python_exc_info_max_walk && item; i++) {
        const u64 handled = python_read_ptr(item + proc->err_item_value);
        item = python_read_ptr(item + proc->err_item_previous);
        if (!handled) {
            continue;
        }

        if (candidate->exception) {
            if (handled == candidate->exception) {
                return handled;
            }
            continue;
        }

        // Candidates captured as a str or tuple match by type and by where the
        // traceback starts, excluding the saved exception. CPython raises and
        // clears same-type exceptions while handling one, as open() does.
        if (handled == kept || python_object_type(handled) != candidate->payload.type) {
            continue;
        }
        const u64 start =
            python_traceback_start(python_read_ptr(handled + proc->exception_traceback));
        if (!start || python_traceback_at(proc, start, &candidate->payload.frames[0])) {
            return handled;
        }
    }

    return 0;
}

// Whether `value` was raised while `older` was being handled.
static __always_inline bool python_exception_in_context_of(const python_exception_proc_t *proc,
                                                           const u64 value,
                                                           const u64 older) {
    const u32 offset = proc->exception_traceback + k_python_exception_context_after_traceback;
    u64 context = value;
    for (u32 i = 0; i < k_python_exc_info_max_walk; i++) {
        context = python_read_ptr(context + offset);
        if (!context || context == older) {
            return context != 0;
        }
    }

    return false;
}

// Whether `value` was raised and caught while the kept exception was being
// handled, as when a 500 handler fails to load its template: it never left the
// frame handling the kept exception, the outermost entry of its traceback.
static __always_inline bool python_exception_swallowed(const python_exception_proc_t *proc,
                                                       const u64 value,
                                                       const python_exception_candidate_t *kept) {
    if (!kept->capture_ns || !kept->exception || value == kept->exception ||
        !python_exception_in_context_of(proc, value, kept->exception)) {
        return false;
    }

    const u64 handler = python_read_ptr(
        python_read_ptr(kept->exception + proc->exception_traceback) + k_python_traceback_frame);
    if (!handler) {
        return false;
    }

    u64 traceback = python_read_ptr(value + proc->exception_traceback);
    for (u32 i = 0; i < k_python_traceback_max_walk && traceback; i++) {
        if (python_read_ptr(traceback + k_python_traceback_frame) == handler) {
            return i == 0;
        }
        traceback = python_read_ptr(traceback + k_python_traceback_next);
    }

    return true;
}

static __always_inline bool python_is_code(const python_exception_proc_t *proc, const u64 code) {
    return python_object_type(code) == proc->code_type;
}

// Walks a traceback, outermost entry first, keeping its last `max_frames`
// entries in a ring, and writes them to `frames` innermost first.
static __always_inline void python_traceback_walk(const python_exception_proc_t *proc,
                                                  u64 traceback,
                                                  python_exception_frame_t *frames,
                                                  u8 *frame_count,
                                                  enum python_exception_flags *flags,
                                                  const u32 max_frames) {
    python_exception_frame_t *ring = python_traceback_ring_mem();
    if (!ring) {
        return;
    }

    // The entry count lives in the payload rather than a register, so paths
    // that skip an entry do not multiply the verifier's states.
    *frame_count = 0;
    for (u32 i = 0; i < k_python_traceback_max_walk && traceback; i++) {
        const u64 code =
            python_frame_object_code(proc, python_read_ptr(traceback + k_python_traceback_frame));
        s32 lasti = 0;
        bpf_probe_read_user(
            &lasti, sizeof(lasti), (const void *)(traceback + k_python_traceback_lasti));
        traceback = python_read_ptr(traceback + k_python_traceback_next);

        if (!python_is_code(proc, code)) {
            continue;
        }

        const u8 seen = *frame_count;
        u32 slot = seen % max_frames;
        bpf_clamp_umax(slot, max_frames - 1);
        // tb_lasti counts bytes on every version
        ring[slot].code = code;
        ring[slot].instr = lasti > 0 ? (u32)lasti >> 1 : 0;
        ring[slot]._pad = 0;
        *frame_count = seen + 1;
    }

    const u32 total = *frame_count;
    if (traceback || total > max_frames) {
        *flags |= k_python_exception_truncated;
    }

    const u32 count = total < max_frames ? total : max_frames;
    *frame_count = 0;
    for (u32 n = 0; n < count && n < max_frames; n++) {
        u32 slot = (total - 1 - n) % max_frames;
        bpf_clamp_umax(slot, max_frames - 1);
        frames[n] = ring[slot];
        *frame_count = n + 1;
    }
}
