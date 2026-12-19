// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

#include <common/algorithm.h>
#include <common/barrier.h>
#include <common/common.h>
#include <common/event_defs.h>
#include <common/event_source.h>
#include <common/iov_iter.h>
#include <common/large_buf_emit.h>
#include <common/large_buffers.h>
#include <common/lw_thread.h>
#include <common/protocol_defs.h>
#include <common/ringbuf.h>
#include <common/sock_port_ns.h>
#include <common/http_types.h>

#include <generictracer/maps/connection_meta_mem.h>
#include <generictracer/maps/listening_ports.h>
#include <generictracer/maps/protocol_args_mem.h>

volatile const s32 capture_header_buffer = 0;

static __always_inline bool http_server_index_enabled(void) {
    return capture_header_buffer != 0;
}

static __always_inline bool is_listening(const u16 port, const u32 netns) {
    const struct sock_port_ns pn = {
        .port = port,
        .netns = netns,
    };

    bool *is_listening = bpf_map_lookup_elem(&listening_ports, &pn);

    return (is_listening != NULL && *is_listening);
}

static __always_inline u32 task_netns() {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    return (u32)BPF_CORE_READ(task, nsproxy, net_ns, ns.inum);
}

static __always_inline u8 infer_packet_type(u8 direction, bool is_server) {
    if ((direction == TCP_RECV && is_server) || (direction == TCP_SEND && !is_server)) {
        return PACKET_TYPE_REQUEST;
    }
    return PACKET_TYPE_RESPONSE;
}

static __always_inline http_connection_metadata_t *empty_connection_meta() {
    int zero = 0;
    return bpf_map_lookup_elem(&connection_meta_mem, &zero);
}

static __always_inline call_protocol_args_t *protocol_args() {
    int zero = 0;
    return bpf_map_lookup_elem(&protocol_args_mem, &zero);
}

static __always_inline u8 request_type_by_direction(u8 direction, u8 packet_type) {
    if (packet_type == PACKET_TYPE_RESPONSE) {
        if (direction == TCP_RECV) {
            return k_event_type_http_client;
        } else {
            return k_event_type_http_request;
        }
    } else {
        if (direction == TCP_RECV) {
            return k_event_type_http_request;
        } else {
            return k_event_type_http_client;
        }
    }

    return 0;
}

static __always_inline http_connection_metadata_t *connection_meta_by_direction(u8 direction,
                                                                                u8 packet_type) {
    http_connection_metadata_t *meta = empty_connection_meta();
    if (!meta) {
        return 0;
    }

    meta->type = request_type_by_direction(direction, packet_type);
    task_pid(&meta->pid);

    return meta;
}

static __always_inline enum event_source_type event_source(lw_thread_t lw_thread) {
    if (lw_thread != k_lw_thread_none) {
        return k_event_source_lw_thread;
    }

    return k_event_source_kprobes;
}

// Copies up to chunk bytes of src to rbuf at offset captured when they fit, and
// returns how many were copied. Checking captured against a bound derived from
// the constant chunk lets the verifier prove the write stays inside rbuf.
static __always_inline u32 tcp_append_response_chunk(unsigned char *rbuf,
                                                     const u32 captured,
                                                     const unsigned char *src,
                                                     const u32 len,
                                                     const u32 chunk) {
    // keep the compiler from folding the bound checks the verifier relies on
    u64 off = captured;
    barrier_var(off);
    u64 n = len;
    barrier_var(n);

    if (n == 0 || off > k_tcp_res_len - chunk) {
        return 0;
    }
    if (n > chunk) {
        n = chunk;
    }

    bpf_probe_read(rbuf + off, n, src);

    return n;
}

// Keeps the start of the response in rbuf. Clients read the response in pieces
// of any size (often the TDS header on its own first), so each read is appended
// right after the previous one until rbuf is full. resp_len still counts the
// bytes before this read, so rbuf always holds min(resp_len, k_tcp_res_len)
// contiguous bytes.
static __always_inline void
tcp_capture_response_start(tcp_req_t *req, const unsigned char *u_buf, const u32 bytes_len) {
    u32 captured = req->resp_len;
    u32 consumed = 0;

#pragma unroll
    for (u32 chunk = k_tcp_res_len; chunk > 0; chunk /= 2) {
        if (captured >= k_tcp_res_len || consumed >= bytes_len) {
            return;
        }

        const u32 n = tcp_append_response_chunk(
            req->rbuf, captured, u_buf + consumed, bytes_len - consumed, chunk);
        captured += n;
        consumed += n;
    }
}
