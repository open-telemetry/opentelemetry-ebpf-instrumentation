// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <common/iov_iter.h>
#include <common/map_sizing.h>
#include <common/pin_internal.h>
#include <common/scratch_mem.h>
#include <common/send_args.h>
#include <generictracer/k_tracer_defs.h>
#include <generictracer/protocol_mongo.h>
#include <maps/msg_buffers.h>
#include <maps/ongoing_tcp_req.h>

typedef struct tcp_send_snapshot {
    pid_connection_info_t info;
    u64 sock_ptr;
    u64 observed;
    u32 captured_len;
    u32 sent_len;
    u16 orig_dport;
    u8 _pad[6];
    unsigned char buf[k_iovec_max_len];
} tcp_send_snapshot_t;

// Allocate payload storage only for sends awaiting their return probe.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_CONCURRENT_REQUESTS);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __uint(pinning, OBI_PIN_INTERNAL);
    __type(key, u64);
    __type(value, tcp_send_snapshot_t);
} pending_tcp_sends SEC(".maps");

// The optional entry probe runs only after its return probe was attached.
// Presence lets the backup stage bytes even when entry capture failed.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_CONCURRENT_REQUESTS);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __uint(pinning, OBI_PIN_INTERNAL);
    __type(key, u64);
    __type(value, u64);
} active_tcp_bpf_sends SEC(".maps");

SCRATCH_MEM_TYPED(tcp_send_snapshot, tcp_send_snapshot_t)

static __always_inline bool
tcp_send_needs_completion(const pid_connection_info_t *info, const unsigned char *buf, u32 len) {
    if (mongo_legacy_request(buf, len)) {
        return true;
    }
    const tcp_req_t *req = bpf_map_lookup_elem(&ongoing_tcp_req, info);
    if (req) {
        if (req->mongo_legacy) {
            return mongo_request_opcode(buf, len) != k_mongo_op_msg;
        }
        if (req->direction == TCP_SEND && !req->end_monotime_ns &&
            req->len < k_mongo_wire_header_len) {
            return true;
        }
    }
    // A short opening write cannot identify its protocol yet.
    return len < k_mongo_wire_header_len &&
           protocol_type_for_conn_info(info) == k_protocol_type_unknown;
}

static __always_inline void
tcp_stage_send(u64 id, const send_args_t *args, const unsigned char *buf, u32 len, u64 observed) {
    tcp_send_snapshot_t *snapshot = tcp_send_snapshot_mem();
    if (!snapshot) {
        return;
    }
    bpf_clamp_umax(len, sizeof(snapshot->buf));
    const long read_err = len ? bpf_probe_read_kernel(snapshot->buf, len, buf) : 0;
    if (read_err != 0) {
        bpf_dbg_printk("failed to stage TCP send: read=%d len=%u", read_err, len);
        return;
    }
    snapshot->info = args->p_conn;
    snapshot->sock_ptr = args->sock_ptr;
    snapshot->orig_dport = args->orig_dport;
    snapshot->observed = observed;
    snapshot->captured_len = len;
    snapshot->sent_len = 0;
    const long update_err = bpf_map_update_elem(&pending_tcp_sends, &id, snapshot, BPF_ANY);
    if (update_err != 0) {
        bpf_dbg_printk("failed to stage TCP send: map=%d len=%u", update_err, len);
    }
}

static __always_inline bool
tcp_stage_bpf_send(u64 id, const send_args_t *args, const unsigned char *buf, u32 len) {
    const u64 *observed = bpf_map_lookup_elem(&active_tcp_bpf_sends, &id);
    if (!observed || !tcp_send_needs_completion(&args->p_conn, buf, len)) {
        return false;
    }
    tcp_stage_send(id, args, buf, len, *observed);
    return true;
}

static __always_inline tcp_send_snapshot_t *tcp_complete_send(u64 id, int sent_len) {
    const tcp_send_snapshot_t *pending = bpf_map_lookup_elem(&pending_tcp_sends, &id);
    if (!pending) {
        return NULL;
    }
    connection_info_t conn = pending->info.conn;
    fixup_connection_info(&conn, true, pending->orig_dport);
    const egress_key_t key = msg_buffer_key(&conn);
    bpf_map_delete_elem(&msg_buffers, &key);

    tcp_send_snapshot_t *snapshot = NULL;
    if (sent_len > 0) {
        snapshot = tcp_send_snapshot_mem();
        if (snapshot) {
            u32 len = min(pending->captured_len, (u32)sent_len);
            bpf_clamp_umax(len, sizeof(snapshot->buf));
            const long read_err = len ? bpf_probe_read_kernel(snapshot->buf, len, pending->buf) : 0;
            if (read_err == 0) {
                snapshot->info = pending->info;
                snapshot->sock_ptr = pending->sock_ptr;
                snapshot->orig_dport = pending->orig_dport;
                snapshot->observed = pending->observed;
                snapshot->captured_len = len;
                snapshot->sent_len = sent_len;
            } else {
                bpf_dbg_printk("failed to complete TCP send: read=%d len=%u", read_err, len);
                snapshot = NULL;
            }
        }
    }
    bpf_map_delete_elem(&pending_tcp_sends, &id);
    return snapshot;
}
