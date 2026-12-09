// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_endian.h>
#include <bpfcore/bpf_helpers.h>
#include <bpfcore/utils.h>

#include <common/amqp_defs.h>
#include <common/connection_info.h>
#include <common/event_defs.h>
#include <common/http_types.h>
#include <common/iov_iter.h>
#include <common/preempt_guard.h>
#include <common/protocol_defs.h>
#include <common/ringbuf.h>
#include <common/scratch_mem.h>
#include <common/trace_helpers.h>
#include <common/trace_parent.h>

#include <generictracer/k_tracer_tailcall.h>
#include <generictracer/protocol_common.h>

#include <generictracer/maps/amqp_sockets.h>
#include <generictracer/maps/amqp_streams.h>
#include <generictracer/maps/protocol_cache.h>

#include <logger/bpf_dbg.h>

#include <pid/pid_helpers.h>

enum {
    // the walk without bpf_loop: frames per program, and programs per buffer
    k_amqp_frames_per_walk = 16,
    k_amqp_max_walks = 16,
    // the walk with bpf_loop: steps per program, each a frame or a scan, and
    // the programs per buffer, each sending the records of the one before
    k_amqp_loop_max_steps = 1 << 16,
    k_amqp_max_loop_rounds = 14,
    // times one bpf_loop walk program scans and walks on after losing sync
    k_amqp_max_resyncs = 8,
    k_amqp_max_messages = 64, // Masked array index requires a power of two.
    // a larger frame size means the walk lost the frame boundaries; RabbitMQ's
    // default frame_max is 128 KiB
    k_amqp_frame_size_max = 1 << 20,
    // The scan reads the bytes of this many offsets at a time. The walk without
    // bpf_loop scans fewer offsets, once per program, because the verifier
    // checks each of them.
    k_amqp_scan_positions = 512,
    k_amqp_scan_positions_legacy = 256,
    // how far into a buffer the walk scans
    k_amqp_scan_max = 64 * 1024,
    // a scan step reads the header and method ids at each offset it tries
    k_amqp_scan_buf_len =
        k_amqp_scan_positions + k_amqp_frame_header_len + k_amqp_method_header_len,
};

typedef struct amqp_msg_ref {
    u32 off;
    u32 size;
    u16 channel;
    u8 _pad[2];
} amqp_msg_ref_t;

// Walk state threaded through the tail calls of one buffer
typedef struct amqp_walk {
    u64 base;
    u64 start_monotime_ns;
    // the request the thread serves, shared by the messages of the buffer
    tp_info_t parent;
    u32 len;
    u32 pos;
    u32 scanned;
    u8 user;
    u8 walks;
    u8 messages;
    u8 resume_after_emit;
    // a header kept from the previous buffer and completed from this one; twice
    // the header size, so the completing read stays in bounds
    unsigned char header[2 * k_amqp_frame_header_len];
    u8 saved_method;
    u8 has_message;
    u16 saved_channel;
    u8 parent_found;
    enum parent_status parent_status;
    amqp_stream_key_t key;
    amqp_msg_ref_t msgs[k_amqp_max_messages];
    // The verifier bounds the append offset and read length independently.
    unsigned char method[2 * k_amqp_method_copy_len];
    // the buffer is the kernel's copy of a longer read or write
    u8 capped;
    u8 _pad[5];
} amqp_walk_t;

SCRATCH_MEM_TYPED(amqp_walk, amqp_walk_t)
SCRATCH_MEM_TYPED(amqp_msg_event, amqp_msg_event_t)
SCRATCH_MEM_SIZED(amqp_scan, k_amqp_scan_buf_len)

static __always_inline long amqp_read(void *dst, u32 n, const amqp_walk_t *w, u32 off) {
    const void *src = (const void *)(w->base + off);
    if (w->user) {
        return bpf_probe_read_user(dst, n, src);
    }
    return bpf_probe_read_kernel(dst, n, src);
}

static __always_inline u8 amqp_read_u8(const amqp_walk_t *w, u32 off) {
    u8 v = 0;
    amqp_read(&v, sizeof(v), w, off);
    return v;
}

static __always_inline u16 amqp_be16(const unsigned char *p) {
    u16 v;
    __builtin_memcpy(&v, p, sizeof(v));
    return bpf_ntohs(v);
}

static __always_inline u32 amqp_be32(const unsigned char *p) {
    u32 v;
    __builtin_memcpy(&v, p, sizeof(v));
    return bpf_ntohl(v);
}

static __always_inline bool amqp_protocol_header(const unsigned char *h) {
    return h[0] == 'A' && h[1] == 'M' && h[2] == 'Q' && h[3] == 'P' && h[4] == k_amqp_protocol_id &&
           h[5] == k_amqp_protocol_version_major && h[6] == k_amqp_protocol_version_minor &&
           h[7] == k_amqp_protocol_version_revision;
}

static __always_inline bool amqp_frame_type_valid(u8 type) {
    return type == k_amqp_frame_method || type == k_amqp_frame_content_header ||
           type == k_amqp_frame_body || type == k_amqp_frame_heartbeat;
}

static __always_inline bool amqp_basic_method(u16 class_id, u16 method_id) {
    if (class_id != k_amqp_class_basic) {
        return false;
    }

    switch (method_id) {
    case k_amqp_method_publish:
    case k_amqp_method_deliver:
    case k_amqp_method_get_ok:
    case k_amqp_method_ack:
    case k_amqp_method_reject:
    case k_amqp_method_nack:
        return true;
    default:
        return false;
    }
}

// If OBI missed the connection greeting, recognize a Basic method only when
// the buffer also contains the end marker at the offset declared by the frame.
static __always_inline bool amqp_sniff_frame(const unsigned char *data, u32 len) {
    unsigned char hdr[k_amqp_frame_header_len + k_amqp_method_header_len];
    if (len <= sizeof(hdr) || bpf_probe_read(hdr, sizeof(hdr), data) != 0) {
        return false;
    }

    if (hdr[0] != k_amqp_frame_method) {
        return false;
    }

    const u32 size = amqp_be32(hdr + k_amqp_frame_size_off);
    if (size < k_amqp_method_header_len || size >= len - k_amqp_frame_header_len) {
        return false;
    }

    u8 end = 0;
    if (bpf_probe_read(&end, sizeof(end), data + k_amqp_frame_header_len + size) != 0 ||
        end != k_amqp_frame_end) {
        return false;
    }

    const unsigned char *method = hdr + k_amqp_frame_header_len;
    return amqp_basic_method(amqp_be16(method), amqp_be16(method + sizeof(u16)));
}

static __always_inline u8 is_amqp(connection_info_t *conn_info,
                                  const unsigned char *data,
                                  u32 data_len,
                                  enum protocol_type *protocol_type) {
    if (*protocol_type != k_protocol_type_unknown || data_len < k_amqp_protocol_header_len) {
        return 0;
    }

    unsigned char hdr[k_amqp_protocol_header_len];
    if (bpf_probe_read(hdr, sizeof(hdr), data) != 0) {
        return 0;
    }

    // AMQP 1.0 shares the "AMQP" magic and stays with the userspace heuristic
    if (!amqp_protocol_header(hdr) && !amqp_sniff_frame(data, data_len)) {
        return 0;
    }

    *protocol_type = k_protocol_type_amqp;
    bpf_map_update_elem(&protocol_cache, conn_info, protocol_type, BPF_ANY);
    return 1;
}

// The frame boundaries are unknown from here: the walk resumes with a scan of
// this buffer from the given offset, and later buffers are scanned until a
// frame is found.
static __always_inline void amqp_lose_sync(amqp_stream_t *st, amqp_walk_t *w, u32 rescan) {
    __builtin_memset(st, 0, sizeof(*st));
    st->lost = 1;
    w->pos = rescan;
}

// The walk reached the end of a capped buffer inside a frame. The data goes on
// past what it can read, so the next buffer's first frame is unknown.
static __always_inline void amqp_lose_capped(amqp_stream_t *st, amqp_walk_t *w) {
    bpf_dbg_printk("lost sync at the end of a capped buffer: len=%u", w->len);
    amqp_lose_sync(st, w, w->len);
}

static __always_inline bool amqp_message_method(const call_protocol_args_t *args,
                                                const unsigned char *m) {
    if (amqp_be16(m) != k_amqp_class_basic) {
        return false;
    }

    const u16 method_id = amqp_be16(m + sizeof(u16));
    if (args->direction == TCP_SEND) {
        return method_id == k_amqp_method_publish;
    }
    return method_id == k_amqp_method_deliver || method_id == k_amqp_method_get_ok;
}

// The methods userspace times message spans with: a Basic.Get starts a receive,
// its Get-Ok or Get-Empty answers it, an acknowledgement ends a delivery's
// processing, and a Basic.Consume says whether its deliveries get one.
static __always_inline bool amqp_timing_method(const call_protocol_args_t *args,
                                               const unsigned char *m) {
    if (amqp_be16(m) != k_amqp_class_basic) {
        return false;
    }

    const u16 method_id = amqp_be16(m + sizeof(u16));
    if (args->direction == TCP_RECV) {
        return method_id == k_amqp_method_get_empty;
    }
    return method_id == k_amqp_method_get || method_id == k_amqp_method_ack ||
           method_id == k_amqp_method_nack || method_id == k_amqp_method_reject ||
           method_id == k_amqp_method_consume;
}

static __always_inline void amqp_record(const call_protocol_args_t *args,
                                        amqp_walk_t *w,
                                        const unsigned char *hdr,
                                        u32 payload,
                                        u32 size) {
    if (hdr[0] != k_amqp_frame_method || w->messages >= k_amqp_max_messages ||
        size < k_amqp_method_header_len) {
        return;
    }
    unsigned char method[k_amqp_method_header_len];
    if (amqp_read(method, sizeof(method), w, payload)) {
        return;
    }
    const bool message = amqp_message_method(args, method);
    if (!message && !amqp_timing_method(args, method)) {
        return;
    }

    // Save the method's location in this buffer. The emitter copies its bytes
    // after the walker has found the other message methods in the same buffer.
    amqp_msg_ref_t *ref = &w->msgs[w->messages & (k_amqp_max_messages - 1)];
    ref->off = payload;
    ref->size = size;
    ref->channel = amqp_be16(hdr + k_amqp_frame_channel_off);
    w->messages++;
    w->has_message |= message;
}

// A buffer that ends inside a method frame keeps the bytes it has, so that the
// next buffer of the same direction can complete the method.
static __always_inline void amqp_save_cut_method(
    amqp_walk_t *w, amqp_stream_t *st, const unsigned char *hdr, u32 payload, u32 size) {
    // the first half of w->method can hold the method resumed from the previous
    // buffer, which waits for the emit program
    unsigned char *staging = w->method + k_amqp_method_copy_len;
    u32 have = w->len - payload;
    bpf_clamp_umax(have, k_amqp_method_copy_len);
    if (have && amqp_read(staging, have, w, payload)) {
        return;
    }
    if (bpf_map_update_elem(&amqp_cut_methods, &w->key, staging, BPF_ANY)) {
        return;
    }

    st->method_target = size < k_amqp_method_copy_len ? size : k_amqp_method_copy_len;
    st->method_len = have;
    st->method_channel = amqp_be16(hdr + k_amqp_frame_channel_off);
}

// Every frame has a seven-byte header, a payload and a one-byte end marker.
// Use the size from the header to walk past all frame types, including bodies.
// Only traced methods contribute a record for userspace. A frame that fails
// its checks loses sync, and the walk scans from rescan.
static __always_inline bool amqp_payload(const call_protocol_args_t *args,
                                         amqp_walk_t *w,
                                         amqp_stream_t *st,
                                         const unsigned char *hdr,
                                         u32 payload,
                                         u32 rescan) {
    const u32 size = amqp_be32(hdr + k_amqp_frame_size_off);
    if (!amqp_frame_type_valid(hdr[0]) || size > k_amqp_frame_size_max) {
        bpf_dbg_printk("lost sync at invalid header: type=%u, size=%u", hdr[0], size);
        amqp_lose_sync(st, w, rescan);
        return true;
    }

    const u32 avail = w->len - payload;
    if (size > avail && w->capped) {
        amqp_record(args, w, hdr, payload, avail);
        amqp_lose_capped(st, w);
        return false;
    }
    if (size > avail) {
        // The payload continues in another buffer. Count the frame end in skip.
        if (hdr[0] == k_amqp_frame_method && avail < k_amqp_method_copy_len &&
            size >= k_amqp_method_header_len) {
            amqp_save_cut_method(w, st, hdr, payload, size);
        } else {
            amqp_record(args, w, hdr, payload, avail);
        }
        st->skip = size - avail + 1;
        return false;
    }

    w->pos = payload + size;
    if (w->pos == w->len) {
        // the frame end is the first byte of the next buffer
        amqp_record(args, w, hdr, payload, size);
        if (w->capped) {
            amqp_lose_capped(st, w);
            return false;
        }
        st->skip = sizeof(u8);
        return false;
    }

    // The expected frame end is inside this buffer. Check it before advancing.
    if (amqp_read_u8(w, w->pos) != k_amqp_frame_end) {
        bpf_dbg_printk("lost sync at frame end mismatch: offset=%u", w->pos);
        amqp_lose_sync(st, w, rescan);
        return true;
    }
    amqp_record(args, w, hdr, payload, size);
    w->pos++;
    return true;
}

static __always_inline bool
amqp_next_frame(const call_protocol_args_t *args, amqp_walk_t *w, amqp_stream_t *st) {
    const u32 pos = w->pos;
    if (pos >= w->len) {
        return false;
    }

    u32 rest = w->len - pos;
    if (rest <= k_amqp_frame_header_len && w->capped) {
        amqp_lose_capped(st, w);
        return false;
    }
    if (rest <= k_amqp_frame_header_len) {
        // py-amqp reads a frame header on its own; other reads may cut one
        bpf_clamp_umax(rest, k_amqp_frame_header_len);
        amqp_read(st->header, rest, w, pos);
        st->header_len = rest;
        return false;
    }

    unsigned char hdr[k_amqp_frame_header_len];
    amqp_read(hdr, sizeof(hdr), w, pos);
    return amqp_payload(args, w, st, hdr, pos + k_amqp_frame_header_len, pos + 1);
}

// Whether a method id is one the walk records in this direction. Method ids
// below 256 keep this to the low byte. Bitwise, so that the scan loop stays one
// branch per offset for the verifier.
static __always_inline bool amqp_traced_method_id(u8 id, bool send) {
    const bool sent = (id == k_amqp_method_publish) | (id == k_amqp_method_get) |
                      (id == k_amqp_method_ack) | (id == k_amqp_method_nack) |
                      (id == k_amqp_method_reject) | (id == k_amqp_method_consume);
    const bool received = (id == k_amqp_method_deliver) | (id == k_amqp_method_get_ok) |
                          (id == k_amqp_method_get_empty);
    return (send & sent) | (!send & received);
}

// The first of the scan window's offsets that starts like a traced method frame:
// its type, a size below 64 KiB, the Basic class and a traced method id. Returns
// tried when there is none.
static __always_inline u32 amqp_scan_window(const unsigned char *b,
                                            u32 tried,
                                            bool send,
                                            const u32 positions) {
    // frame offsets of the class and method id octets
    enum {
        k_class_hi = k_amqp_frame_header_len,
        k_class_lo,
        k_method_hi,
        k_method_lo,
    };

    for (u32 i = 0; i < positions; i++) {
        if (i >= tried) {
            break;
        }
        const unsigned char *f = b + i;
        const bool start = (f[0] == k_amqp_frame_method) & (f[k_amqp_frame_size_off] == 0) &
                           (f[k_amqp_frame_size_off + 1] == 0) & (f[k_class_hi] == 0) &
                           (f[k_class_lo] == k_amqp_class_basic) & (f[k_method_hi] == 0);
        if (start & amqp_traced_method_id(f[k_method_lo], send)) {
            return i;
        }
    }
    return tried;
}

// The walk resumes at a frame it can trust: one that starts like a traced
// method frame, f being its first bytes and at its offset, and whose payload and
// end marker are in this buffer.
static __always_inline bool
amqp_frame_trusted(const amqp_walk_t *w, const unsigned char *f, u32 at) {
    const u32 size = amqp_be32(f + k_amqp_frame_size_off);
    const u32 end = at + k_amqp_frame_header_len + size;
    return size >= k_amqp_method_header_len && size <= k_amqp_method_copy_len && end < w->len &&
           amqp_read_u8(w, end) == k_amqp_frame_end;
}

// The scan of the walk without bpf_loop: one window of positions offsets.
// Returns whether the walk continues in this buffer.
static __always_inline bool amqp_scan_step(const call_protocol_args_t *args,
                                           amqp_walk_t *w,
                                           amqp_stream_t *st,
                                           const u32 positions) {
    // the shortest frame the scan trusts: a header, the method ids, the end marker
    const u32 min_frame = k_amqp_frame_header_len + k_amqp_method_header_len + 1;
    if (w->pos >= w->len || w->len - w->pos < min_frame) {
        return false;
    }
    if (w->scanned >= k_amqp_scan_max) {
        bpf_dbg_printk("stopped scanning for a frame: offset=%u", w->pos);
        return false;
    }

    unsigned char *b = amqp_scan_mem();
    if (!b) {
        return false;
    }
    const u32 window = positions + k_amqp_frame_header_len + k_amqp_method_header_len;
    u32 n = w->len - w->pos;
    if (n > window) {
        n = window;
    }
    bpf_clamp_umax(n, k_amqp_scan_buf_len);
    if (amqp_read(b, n, w, w->pos)) {
        return false;
    }

    const u32 tried = n - (min_frame - 1);
    u32 i = amqp_scan_window(b, tried, args->direction == TCP_SEND, positions);
    if (i >= tried) {
        w->pos += tried;
        w->scanned += tried;
        return true;
    }
    bpf_clamp_umax(i, k_amqp_scan_positions);

    const u32 at = w->pos + i;
    if (amqp_frame_trusted(w, b + i, at)) {
        bpf_dbg_printk("resynchronized: offset=%u", at);
        st->lost = 0;
        w->pos = at;
        return true;
    }

    w->pos = at + 1;
    w->scanned += i + 1;
    return true;
}

static __always_inline bool
amqp_resume_header(const call_protocol_args_t *args, amqp_walk_t *w, amqp_stream_t *st) {
    u32 have = st->header_len;
    bpf_clamp_umax(have, k_amqp_frame_header_len);
    const u32 need = k_amqp_frame_header_len - have;
    u32 take = w->len < need ? w->len : need;
    bpf_clamp_umax(take, k_amqp_frame_header_len);
    __builtin_memcpy(w->header, st->header, k_amqp_frame_header_len);
    if (take && amqp_read(w->header + have, take, w, 0)) {
        amqp_lose_sync(st, w, w->len);
        return false;
    }

    // Keep the accumulated header until a read also contains payload bytes.
    if (w->len <= need) {
        __builtin_memcpy(st->header, w->header, k_amqp_frame_header_len);
        st->header_len = have + take;
        return false;
    }
    st->header_len = 0;
    return amqp_payload(args, w, st, w->header, need, 0);
}

static __always_inline void
amqp_resume_method(const call_protocol_args_t *args, amqp_walk_t *w, amqp_stream_t *st) {
    u32 have = st->method_len;
    const u32 target = st->method_target;
    if (!target || target > k_amqp_method_copy_len || have >= target) {
        return;
    }
    bpf_clamp_umax(have, k_amqp_method_copy_len);

    const amqp_cut_method_t *cut = bpf_map_lookup_elem(&amqp_cut_methods, &w->key);
    if (!cut) {
        st->method_target = 0;
        return;
    }

    const u32 need = target - have;
    u32 n = w->len < need ? w->len : need;
    bpf_clamp_umax(n, k_amqp_method_copy_len);
    if (bpf_probe_read_kernel(w->method, sizeof(cut->bytes), cut->bytes) ||
        amqp_read(w->method + have, n, w, 0)) {
        st->method_target = 0;
        return;
    }
    if (n < need) {
        if (bpf_map_update_elem(&amqp_cut_methods, &w->key, w->method, BPF_ANY)) {
            st->method_target = 0;
            return;
        }
        st->method_len = have + n;
        return;
    }

    st->method_target = 0;
    const bool message = amqp_message_method(args, w->method);
    if (message || amqp_timing_method(args, w->method)) {
        // A method resumed from the previous buffer is always the first record.
        w->saved_method = 1;
        w->saved_channel = st->method_channel;
        w->msgs[0].size = target;
        w->messages = 1;
        w->has_message = message;
    }
}

static __always_inline bool
amqp_resume(const call_protocol_args_t *args, amqp_walk_t *w, amqp_stream_t *st) {
    if (st->lost && w->len == k_amqp_frame_header_len) {
        // py-amqp reads each frame header on its own, so its payloads never hold a
        // whole frame for the scan: a read of exactly a valid header resumes the walk
        unsigned char hdr[k_amqp_frame_header_len];
        if (amqp_read(hdr, sizeof(hdr), w, 0) == 0 && amqp_frame_type_valid(hdr[0]) &&
            amqp_be32(hdr + k_amqp_frame_size_off) <= k_amqp_frame_size_max) {
            bpf_dbg_printk("resynchronized at a frame header read");
            st->lost = 0;
        }
    }
    if (st->lost) {
        return true;
    }
    if (st->header_len) {
        return amqp_resume_header(args, w, st);
    }

    // The previous buffer ended inside a payload. Skip its remaining bytes and
    // end marker before treating any bytes in this buffer as a new header.
    if (st->skip) {
        if (st->skip > w->len) {
            amqp_resume_method(args, w, st);
            if (w->capped) {
                amqp_lose_capped(st, w);
                return false;
            }
            st->skip -= w->len;
            return false;
        }
        w->pos = st->skip;
        st->skip = 0;
        if (amqp_read_u8(w, w->pos - 1) != k_amqp_frame_end) {
            bpf_dbg_printk("lost sync at frame end mismatch: offset=%u", w->pos - 1);
            amqp_lose_sync(st, w, 0);
            return true;
        }
        amqp_resume_method(args, w, st);
        return true;
    }

    return true;
}

static __always_inline void
amqp_event_init(amqp_msg_event_t *ev, const call_protocol_args_t *args, const amqp_walk_t *w) {
    // each event sends the method bytes it copied, so only the header is zeroed
    bpf_memset(ev, 0, __builtin_offsetof(amqp_msg_event_t, method));
    ev->type = k_event_type_amqp_message;
    ev->monotime_ns = w->start_monotime_ns;
    ev->conn_info = args->pid_conn.conn;
    fixup_connection_info(&ev->conn_info, 1, args->orig_dport);
    task_pid(&ev->pid);
}

// the messages of one buffer share the request the thread serves
static __always_inline void amqp_find_parent(const call_protocol_args_t *args, amqp_walk_t *w) {
    if (w->parent_found || !w->has_message) {
        return;
    }

    w->parent_found = 1;
    __builtin_memset(&w->parent, 0, sizeof(w->parent));
    w->parent.ts = bpf_ktime_get_ns();
    w->parent_status = find_trace_for_client_request(
        &args->pid_conn, args->orig_dport, args->lw_thread, &w->parent);
}

// Sends the i-th recorded method to userspace; amqp_find_parent ran before.
static __always_inline void
amqp_emit_ref(amqp_msg_event_t *ev, const call_protocol_args_t *args, const amqp_walk_t *w, u32 i) {
    const amqp_msg_ref_t *ref = &w->msgs[i & (k_amqp_max_messages - 1)];
    u32 len = ref->size;
    bpf_clamp_umax(len, k_amqp_method_copy_len);
    if (i == 0 && w->saved_method) {
        bpf_probe_read_kernel(ev->method, len, w->method);
        ev->channel = w->saved_channel;
    } else {
        amqp_read(ev->method, len, w, ref->off);
        ev->channel = ref->channel;
    }
    ev->method_len = len;

    if (amqp_message_method(args, ev->method)) {
        ev->parent_status = w->parent_status;
        ev->tp = w->parent;
        if (w->parent_status) {
            urand_bytes(ev->tp.span_id, SPAN_ID_SIZE_BYTES);
        } else {
            init_new_trace_for_pid(&ev->tp, &ev->pid);
        }
    } else {
        ev->parent_status = k_parent_status_none;
        __builtin_memset(&ev->tp, 0, sizeof(ev->tp));
    }

    events_ringbuf_output(ev, __builtin_offsetof(amqp_msg_event_t, method) + len);
}

static __always_inline void amqp_emit_recorded(void *ctx, const amqp_walk_t *w) {
    if (w->messages) {
        preempt_guarded_tail_call_static(ctx, &jump_table, k_tail_protocol_amqp_emit);
    }
}

// The emit program walks on from w->pos once it has sent the records.
static __always_inline void amqp_emit_and_continue(void *ctx, amqp_walk_t *w) {
    w->resume_after_emit = 1;
    amqp_emit_recorded(ctx, w);
    w->resume_after_emit = 0;
}

static __always_inline void
amqp_walk(void *ctx, const call_protocol_args_t *args, amqp_walk_t *w, amqp_stream_t *st) {
    // one scan per program keeps the verifier from walking a scan per frame;
    // a frame that loses sync ends the batch, and the next program scans
    if (st->lost && !amqp_scan_step(args, w, st, k_amqp_scan_positions_legacy)) {
        amqp_emit_recorded(ctx, w);
        return;
    }
    for (u8 i = 0; i < k_amqp_frames_per_walk; i++) {
        if (st->lost) {
            break;
        }
        if (!amqp_next_frame(args, w, st)) {
            amqp_emit_recorded(ctx, w);
            return;
        }
    }

    // Each invocation walks a bounded batch of frames. The continuation picks
    // up at w->pos with the message references collected so far.
    if (w->walks < k_amqp_max_walks) {
        w->walks++;
        // Leave room for one message per frame in the next walk.
        if (w->messages > k_amqp_max_messages - k_amqp_frames_per_walk) {
            amqp_emit_and_continue(ctx, w);
        } else {
            preempt_guarded_tail_call_static(ctx, &jump_table, k_tail_protocol_amqp_continue);
        }
        bpf_dbg_printk("failed to continue frame walk: offset=%u", w->pos);
    } else {
        bpf_dbg_printk("frame walk limit reached, lost sync: offset=%u", w->pos);
    }
    amqp_lose_sync(st, w, w->len);
    amqp_emit_recorded(ctx, w);
}

typedef struct amqp_loop {
    const call_protocol_args_t *args;
    amqp_walk_t *w;
    amqp_stream_t *st;
    u8 done;
    u8 _pad[7];
} amqp_loop_t;

// One frame of the bpf_loop walk. It stops when the records are full, so the
// emit program can send them, and when a frame loses sync, so the scan can run;
// a frame produces one record at most.
static int amqp_loop_step(u32 i, void *data) {
    (void)i;
    amqp_loop_t *l = data;
    if (l->w->messages >= k_amqp_max_messages || l->st->lost) {
        return 1;
    }
    if (!amqp_next_frame(l->args, l->w, l->st)) {
        l->done = 1;
        return 1;
    }
    return 0;
}

typedef struct amqp_scan_loop {
    const call_protocol_args_t *args;
    const amqp_walk_t *w;
    unsigned char *b; // the window: the bytes from buffer offset base on
    u32 start;
    u32 base;
    u32 n;
    u32 found;
} amqp_scan_loop_t;

// One offset of the bpf_loop scan. The window is read again once the offset's
// header and method ids would run past it.
static int amqp_scan_offset(u32 i, void *data) {
    amqp_scan_loop_t *c = data;
    const amqp_walk_t *w = c->w;
    // the shortest frame the scan trusts: a header, the method ids, the end marker
    const u32 min_frame = k_amqp_frame_header_len + k_amqp_method_header_len + 1;
    const u32 at = c->start + i;
    if (at >= w->len || w->len - at < min_frame) {
        return 1;
    }

    if (at - c->base >= k_amqp_scan_positions) {
        u32 n = w->len - at;
        bpf_clamp_umax(n, k_amqp_scan_buf_len);
        if (amqp_read(c->b, n, w, at)) {
            return 1;
        }
        c->base = at;
        c->n = n;
    }
    u32 j = at - c->base;
    bpf_clamp_umax(j, k_amqp_scan_positions - 1);
    if (amqp_scan_window(c->b + j, 1, c->args->direction == TCP_SEND, 1) != 0 ||
        !amqp_frame_trusted(w, c->b + j, at)) {
        return 0;
    }
    c->found = at;
    return 1;
}

// Scans the rest of the buffer for a frame the walk can trust, up to
// k_amqp_scan_max bytes into it. Returns whether the walk resumes at one.
static __always_inline bool
amqp_scan_buffer(const call_protocol_args_t *args, amqp_walk_t *w, amqp_stream_t *st) {
    unsigned char *b = amqp_scan_mem();
    if (!b || w->pos >= w->len || w->scanned >= k_amqp_scan_max) {
        return false;
    }

    u32 budget = w->len - w->pos;
    if (budget > k_amqp_scan_max - w->scanned) {
        budget = k_amqp_scan_max - w->scanned;
    }
    // the first offset reads the window
    amqp_scan_loop_t c = {
        .args = args,
        .w = w,
        .b = b,
        .start = w->pos,
        .base = w->pos - k_amqp_scan_positions,
        .found = w->len,
    };
    bpf_loop(budget, amqp_scan_offset, &c, 0);
    if (c.found >= w->len) {
        bpf_dbg_printk("no frame to resume at: offset=%u", w->pos);
        w->scanned += budget;
        w->pos = w->len;
        return false;
    }

    bpf_dbg_printk("resynchronized: offset=%u", c.found);
    w->scanned += c.found - w->pos;
    w->pos = c.found;
    st->lost = 0;
    return true;
}

// The protocol dispatcher enters here with one buffer from an AMQP connection.
SEC("kprobe/amqp")
int GUARDED_PROG(obi_protocol_amqp, void *, ctx) {
    call_protocol_args_t *args = protocol_args();
    amqp_walk_t *w = amqp_walk_mem();
    if (!args || !w) {
        return 0;
    }

    // Message references and method bytes are filled before use.
    __builtin_memset(w, 0, __builtin_offsetof(amqp_walk_t, msgs));
    w->start_monotime_ns = bpf_ktime_get_ns();
    w->key.p_conn = args->pid_conn;
    w->key.direction = args->direction;
    // a receive longer than the kernel copy is walked in the application's buffer
    if (args->user_buf && args->user_len > (u32)args->bytes_len) {
        w->base = args->user_buf;
        w->len = args->user_len;
        w->user = 1;
        w->capped = 0;
    } else {
        w->base = args->u_buf;
        w->len = (u32)args->bytes_len;
        w->user = args->ssl;
        // the kernel copy of a read or write stops at k_iovec_max_len bytes
        w->capped = !args->ssl && w->len >= k_iovec_max_len;
    }

    if (w->len == k_amqp_protocol_header_len) {
        unsigned char hdr[k_amqp_protocol_header_len];
        amqp_read(hdr, sizeof(hdr), w, 0);
        if (amqp_protocol_header(hdr)) {
            // the connection starts: drop what a previous one on this address left
            amqp_streams_forget(&args->pid_conn);
            amqp_socket_track(args->sock_ptr);
            return 0;
        }
    }

    // A read or write can end anywhere in a frame. Keep the position of each
    // direction so that the next buffer can finish that frame.
    amqp_stream_t *st = bpf_map_lookup_elem(&amqp_streams, &w->key);
    if (!st) {
        const amqp_stream_t fresh = {0};
        bpf_map_update_elem(&amqp_streams, &w->key, &fresh, BPF_NOEXIST);
        amqp_socket_track(args->sock_ptr);
        st = bpf_map_lookup_elem(&amqp_streams, &w->key);
    }
    if (!st) {
        return 0;
    }

    if (amqp_resume(args, w, st)) {
        preempt_guarded_tail_call_static(ctx, &jump_table, k_tail_protocol_amqp_continue);
        bpf_dbg_printk("failed to start frame walk: offset=%u", w->pos);
        amqp_lose_sync(st, w, w->len);
    }
    amqp_emit_recorded(ctx, w);
    return 0;
}

// k_tail_protocol_amqp_continue: walks the rest of the buffer in one program
SEC("kprobe/amqp")
int GUARDED_PROG(obi_protocol_amqp_continue, void *, ctx) {
    const call_protocol_args_t *args = protocol_args();
    amqp_walk_t *w = amqp_walk_mem();
    if (!args || !w) {
        return 0;
    }

    amqp_stream_t *st = bpf_map_lookup_elem(&amqp_streams, &w->key);
    if (!st) {
        return 0;
    }

    amqp_loop_t loop = {.args = args, .w = w, .st = st};
    for (u8 i = 0; i < k_amqp_max_resyncs; i++) {
        if (st->lost && !amqp_scan_buffer(args, w, st)) {
            loop.done = 1;
            break;
        }
        bpf_loop(k_amqp_loop_max_steps, amqp_loop_step, &loop, 0);
        if (loop.done || !st->lost) {
            break;
        }
    }
    if (loop.done) {
        amqp_emit_recorded(ctx, w);
        return 0;
    }

    // The records are full, or the steps ran out. Each round of emit and walk
    // takes two of the tail calls a probe can make.
    if (w->messages >= k_amqp_max_messages && w->walks < k_amqp_max_loop_rounds) {
        w->walks++;
        amqp_emit_and_continue(ctx, w);
        bpf_dbg_printk("failed to continue frame walk: offset=%u", w->pos);
    } else {
        bpf_dbg_printk("frame walk limit reached, lost sync: offset=%u", w->pos);
    }
    amqp_lose_sync(st, w, w->len);
    amqp_emit_recorded(ctx, w);
    return 0;
}

// k_tail_protocol_amqp_continue but for kernels < 5.17
SEC("kprobe/amqp")
int GUARDED_PROG(obi_protocol_amqp_continue_legacy, void *, ctx) {
    call_protocol_args_t *args = protocol_args();
    amqp_walk_t *w = amqp_walk_mem();
    if (!args || !w) {
        return 0;
    }

    amqp_stream_t *st = bpf_map_lookup_elem(&amqp_streams, &w->key);
    if (st) {
        amqp_walk(ctx, args, w, st);
    }
    return 0;
}

SEC("kprobe/amqp")
int GUARDED_PROG(obi_protocol_amqp_emit, void *, ctx) {
    const call_protocol_args_t *args = protocol_args();
    amqp_walk_t *w = amqp_walk_mem();
    amqp_msg_event_t *ev = amqp_msg_event_mem();
    if (!args || !w || !ev) {
        return 0;
    }

    amqp_event_init(ev, args, w);
    amqp_find_parent(args, w);

    // One buffer can hold several publishes or deliveries. Send one event to
    // userspace for each recorded method.
    for (u8 i = 0; i < k_amqp_max_messages; i++) {
        if (i >= w->messages) {
            break;
        }
        amqp_emit_ref(ev, args, w, i);
    }
    if (w->resume_after_emit) {
        w->saved_method = 0;
        w->messages = 0;
        w->resume_after_emit = 0;
        preempt_guarded_tail_call_static(ctx, &jump_table, k_tail_protocol_amqp_continue);
        amqp_stream_t *st = bpf_map_lookup_elem(&amqp_streams, &w->key);
        if (st) {
            amqp_lose_sync(st, w, w->len);
        }
        bpf_dbg_printk("failed to continue frame walk: offset=%u", w->pos);
    }
    return 0;
}
