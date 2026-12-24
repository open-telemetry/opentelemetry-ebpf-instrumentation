// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

#include <common/python_exception_state.h>
#include <common/scratch_mem.h>

#include <maps/python_exception_pending.h>

SCRATCH_MEM(python_exception_pending_t)
SCRATCH_MEM_SIZED(python_frame_buf, k_python_frame_buf_size)

static __always_inline bool python_exception_control_flow(const python_exception_proc_t *proc,
                                                          const u64 type) {
    return type == proc->stop_iteration || type == proc->stop_async_iteration ||
           type == proc->generator_exit;
}

static __always_inline bool python_exception_instance(const python_exception_proc_t *proc,
                                                      const u64 value_type) {
    if (!value_type) {
        return false;
    }
    // Py_TPFLAGS_BASE_EXC_SUBCLASS includes custom exception subclasses.
    const u64 flags = python_read_ptr(value_type + proc->type_flags);
    enum { k_python_type_base_exception_subclass = 1U << 30 };
    return (flags & k_python_type_base_exception_subclass) != 0;
}

// Matches an explicit re-raise to its original capture.
// A traceback tells the re-raise from a new instance at a recycled address.
static __always_inline bool python_exception_reraised(const python_exception_proc_t *proc,
                                                      const python_exception_candidate_t *latest,
                                                      const u64 value,
                                                      const u64 value_type) {
    if (!python_exception_instance(proc, value_type) || latest->exception != value) {
        return false;
    }

    return python_read_ptr(value + proc->exception_traceback) != 0;
}

static __always_inline void python_exception_copy(python_exception_candidate_t *dst,
                                                  const python_exception_candidate_t *src) {
    bpf_probe_read_kernel(dst, sizeof(*dst), src);
}

// Before a new raise replaces the latest candidate, keeps it if it propagated
// or is still being handled, as by a finally block it may yet leave, unless it
// was swallowed while the kept candidate was being handled.
static __always_inline void python_exception_keep(const python_exception_proc_t *proc,
                                                  const u64 tstate,
                                                  python_exception_pending_t *pending) {
    python_exception_candidate_t *latest = &pending->latest;
    python_exception_candidate_t *kept = &pending->kept;
    if (!latest->capture_ns) {
        return;
    }

    const u64 held = kept->exception ? python_exception_handled(proc, tstate, kept, 0) : 0;
    if (!kept->propagated && held) {
        kept->propagated = python_exception_propagated(proc, held, kept->payload.type);
    }

    python_exception_candidate_t *replacement = &pending->replacement;
    const u64 replaced =
        replacement->capture_ns ? python_exception_handled(proc, tstate, replacement, 0) : 0;
    // A replacement caught while the kept exception is still handled never left the handler.
    if (held && !replaced) {
        replacement->capture_ns = 0;
    }
    // One still handled after leaving the kept exception's handler replaced it.
    if (replaced && python_exception_propagated(proc, replaced, replacement->payload.type) &&
        !python_exception_swallowed(proc, replaced, kept)) {
        python_exception_copy(kept, replacement);
        kept->exception = replaced;
        kept->propagated = true;
        replacement->capture_ns = 0;
    }

    const u64 handled = python_exception_handled(proc, tstate, latest, kept->exception);
    if (handled) {
        latest->exception = handled;
        latest->propagated =
            latest->propagated || python_exception_propagated(proc, handled, latest->payload.type);
        latest->swallowed = python_exception_swallowed(proc, handled, kept);
    }

    if (!latest->propagated && !handled) {
        return;
    }
    // A re-raise keeps the latest candidate, so this can outlive its handler.
    if (latest->swallowed) {
        // Cleanup can catch another error while the saved replacement is still unwinding.
        if (handled && (!replacement->capture_ns ||
                        !python_exception_in_context_of(proc, handled, replacement->exception))) {
            python_exception_copy(replacement, latest);
        }
        return;
    }
    if (kept->propagated && !latest->propagated) {
        // The newer exception can still escape. Keep the observed fallback
        // until the response can confirm the newer one propagated.
        python_exception_copy(replacement, latest);
        return;
    }
    python_exception_copy(kept, latest);
    replacement->capture_ns = 0;
}

// Stores a compact str; a longer one is cut to `capacity` whole code units.
static __always_inline enum python_exception_arg_kind
python_exception_str(const python_exception_proc_t *proc,
                     const u64 text,
                     unsigned char *dst,
                     const u32 capacity,
                     u16 *len,
                     bool *truncated) {
    u32 state = 0;
    bpf_probe_read_user(&state, sizeof(state), (const void *)(text + k_python_unicode_state));
    const u8 kind = (state >> k_python_unicode_kind_shift) & k_python_unicode_kind_mask;
    // Non-compact strings keep their data out of line; exception messages are compact.
    if (!(state & k_python_unicode_compact) ||
        (kind != k_python_unicode_1byte_kind && kind != k_python_unicode_2byte_kind &&
         kind != k_python_unicode_4byte_kind)) {
        return k_python_arg_none;
    }

    const u64 length = python_read_ptr(text + k_python_unicode_length);
    u64 size = length * kind;
    if (size > capacity) {
        size = capacity / kind * kind;
        *truncated = true;
    }
    bpf_clamp_umax(size, capacity);

    const u8 data_offset = (state & k_python_unicode_ascii) ? proc->layout.unicode_ascii_data
                                                            : proc->layout.unicode_compact_data;
    if (size && bpf_probe_read_user(dst, size, (const void *)(text + data_offset))) {
        return k_python_arg_none;
    }

    *len = size;
    return (enum python_exception_arg_kind)kind;
}

// Stores an int whole, or not at all.
static __always_inline enum python_exception_arg_kind
python_exception_int(const python_exception_proc_t *proc,
                     const u64 number,
                     unsigned char *dst,
                     const u32 capacity,
                     u16 *len) {
    const u64 value = python_read_ptr(number + k_python_long_value);
    const s64 ob_size = (s64)value;
    u64 digits;
    if (proc->long_tagged) {
        digits = value >> k_python_long_tag_shift;
    } else {
        digits = ob_size < 0 ? -value : value;
    }
    if (digits > (capacity - sizeof(value)) / k_python_long_digit_size) {
        return k_python_arg_none;
    }

    u64 size = sizeof(value) + digits * k_python_long_digit_size;
    bpf_clamp_umax(size, capacity);
    if (bpf_probe_read_user(dst, size, (const void *)(number + k_python_long_value))) {
        return k_python_arg_none;
    }

    *len = size;
    return k_python_arg_int;
}

// Stores argument `index` of a message, a str or, when `ints` is set, an int.
static __always_inline bool python_exception_arg(const python_exception_proc_t *proc,
                                                 python_exception_message_t *message,
                                                 u32 index,
                                                 const u64 arg,
                                                 const bool ints,
                                                 unsigned char *dst,
                                                 const u32 capacity) {
    const u64 type = python_object_type(arg);
    u16 len = 0;
    bool truncated = false;
    enum python_exception_arg_kind kind = k_python_arg_none;
    if (type == proc->unicode_type) {
        kind = python_exception_str(proc, arg, dst, capacity, &len, &truncated);
    } else if (ints && type == proc->long_type) {
        kind = python_exception_int(proc, arg, dst, capacity, &len);
    }
    if (kind == k_python_arg_none) {
        return false;
    }

    bpf_clamp_umax(index, k_python_exception_max_args - 1);
    message->kind[index] = kind;
    message->len[index] = len;
    if (truncated) {
        message->truncated_args_mask |= 1 << index;
    }
    return true;
}

// Records the arguments str() renders: `value` itself when C code raised a
// str or another non-tuple, else the instance's args or the raised tuple. An
// exception type with its own __str__ keeps only a str first argument. Of
// several arguments, those before one that cannot be stored are kept.
static __always_inline void python_exception_message(const python_exception_proc_t *proc,
                                                     const u64 type,
                                                     const u64 value,
                                                     const u64 value_type,
                                                     python_exception_message_t *message,
                                                     unsigned char *text,
                                                     const u32 capacity) {
    // User space reads only the stored lengths of `text`.
    __builtin_memset(message, 0, sizeof(*message));
    if (!value_type) {
        return;
    }

    const u64 str = python_read_ptr(type + k_python_type_str);
    message->quote_single_string = str && str == proc->key_error_str;
    const bool default_str =
        message->quote_single_string || (str && str == proc->base_exception_str);
    u64 args = value;
    if (value_type != proc->tuple_type) {
        if (!python_exception_instance(proc, value_type)) {
            message->count =
                python_exception_arg(proc, message, 0, value, default_str, text, capacity);
            return;
        }
        args = python_read_ptr(value + k_python_exception_args);
        if (python_object_type(args) != proc->tuple_type) {
            return;
        }
    }

    const s64 count = (s64)python_read_ptr(args + k_python_var_object_size);
    const u64 items = args + proc->tuple_items;
    if (count < 1) {
        return;
    }
    if (count == 1 || !default_str) {
        message->count = python_exception_arg(
            proc, message, 0, python_read_ptr(items), default_str, text, capacity);
        return;
    }

    const u32 part = capacity / k_python_exception_max_args;
    for (u32 i = 0; i < k_python_exception_max_args && i < count; i++) {
        const u64 item = python_read_ptr(items + i * sizeof(u64));
        if (!python_exception_arg(proc, message, i, item, true, text + i * part, part)) {
            break;
        }
        message->count = i + 1;
    }
    message->has_omitted_args = message->count < count;
}

static __always_inline u64 python_exception_first_frame(const python_exception_proc_t *proc,
                                                        const u64 tstate) {
    const u64 frame = python_read_ptr(tstate + proc->tstate_frame);
    if (!proc->frame_is_cframe || !frame) {
        return frame;
    }

    return python_read_ptr(frame + proc->cframe_current_frame);
}

static __always_inline u64 python_frame_field(const unsigned char *buf, u32 offset) {
    bpf_clamp_umax(offset, k_python_frame_buf_size - sizeof(u64));
    return *(const u64 *)(buf + offset);
}

// The executing instruction as code units into the bytecode.
static __always_inline u32 python_frame_instr(const python_exception_proc_t *proc,
                                              const unsigned char *buf,
                                              const u64 code) {
    if (proc->frame_lasti_int) {
        const s32 lasti = (s32)python_frame_field(buf, proc->frame_instr);
        if (lasti <= 0) {
            return 0;
        }
        return proc->frame_lasti_bytes ? (u32)lasti >> 1 : (u32)lasti;
    }

    const s64 units =
        ((s64)python_frame_field(buf, proc->frame_instr) - (s64)(code + proc->code_adaptive)) >> 1;
    return units > 0 ? (u32)units : 0;
}

// The exception being handled on this thread, to which _PyErr_SetObject
// chains a new raise as its __context__ after probe entry.
static __always_inline u64 python_exception_topmost(const python_exception_proc_t *proc,
                                                    const u64 tstate) {
    u64 item = python_read_ptr(tstate + proc->tstate_exc_info);
    for (u32 i = 0; i < k_python_exc_info_max_walk && item; i++) {
        const u64 handled = python_read_ptr(item + proc->err_item_value);
        if (python_exception_instance(proc, python_object_type(handled))) {
            return handled;
        }
        item = python_read_ptr(item + proc->err_item_previous);
    }

    return 0;
}

// At raise time tstate supplies the implicit context. Stored links use __context__.
static __always_inline u64 python_exception_predecessor(const python_exception_proc_t *proc,
                                                        const u64 exception,
                                                        const u64 tstate,
                                                        enum python_exception_relation *relation) {
    const u64 cause = python_read_ptr(exception + proc->exception_cause);
    if (cause) {
        *relation = k_python_exception_cause;
        return cause;
    }

    u8 suppress_context = 0;
    bpf_probe_read_user(&suppress_context,
                        sizeof(suppress_context),
                        (const void *)(exception + proc->exception_suppress_context));
    *relation = k_python_exception_context;
    if (suppress_context) {
        return 0;
    }
    if (tstate) {
        const u64 handled = python_exception_topmost(proc, tstate);
        if (handled && handled != exception) {
            return handled;
        }
    }
    return python_read_ptr(exception + proc->exception_context);
}

static __always_inline void python_exception_link(const python_exception_proc_t *proc,
                                                  const u64 exception,
                                                  const enum python_exception_relation relation,
                                                  python_exception_link_t *link) {
    const u64 type = python_object_type(exception);
    link->type = type;
    link->relation = relation;
    link->flags = 0;
    python_exception_message(
        proc, type, exception, type, &link->message, link->text, sizeof(link->text));

    const u64 traceback = python_read_ptr(exception + proc->exception_traceback);
    python_traceback_walk(proc,
                          traceback,
                          link->frames,
                          &link->frame_count,
                          &link->flags,
                          k_python_exception_link_max_frames);
}

// Records the exceptions CPython prints before the raised one, newest first.
// Explicit causes are already set at probe entry; the implicit context is
// the exception being handled, unless that is the raised instance itself.
static __always_inline void python_exception_chain(const python_exception_proc_t *proc,
                                                   const u64 tstate,
                                                   const u64 value,
                                                   const bool instance,
                                                   python_exception_payload_t *payload) {
    payload->link_count = 0;

    enum python_exception_relation relation = k_python_exception_context;
    u64 next = instance ? python_exception_predecessor(proc, value, tstate, &relation)
                        : python_exception_topmost(proc, tstate);

    u64 newer = value;
    for (u32 i = 0; i < k_python_exception_max_links; i++) {
        if (!next || next == value || next == newer ||
            !python_exception_instance(proc, python_object_type(next))) {
            return;
        }

        python_exception_link(proc, next, relation, &payload->links[i]);
        payload->link_count = i + 1;

        newer = next;
        next = python_exception_predecessor(proc, newer, 0, &relation);
    }
}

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
