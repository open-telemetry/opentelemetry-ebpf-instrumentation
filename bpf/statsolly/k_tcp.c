// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build obi_bpf_ignore
#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_builtins.h>
#include <bpfcore/bpf_helpers.h>
#include <bpfcore/bpf_tracing.h>
#include <bpfcore/bpf_core_read.h>

#include <common/connection_info.h>
#include <common/sockaddr.h>

#include <logger/bpf_dbg.h>

#include <pid/pid_ns.h>

#include <statsolly/abort_on_data.h>
#include <statsolly/types.h>
#include <statsolly/maps/closing_seg_rst.h>
#include <statsolly/maps/stats_events.h>
#include <statsolly/maps/sock_role.h>
#include <statsolly/maps/tcp_sendmsg_sock.h>
#include <statsolly/maps/tcp_io_accum.h>

enum {
    k_usec_per_sec = 1000000ULL,
    k_max_srtt_allowed = 60 * k_usec_per_sec,
};

typedef struct tcp_rtt {
    u8 flags; // Must be first, we use it to tell what kind of event we have on the ring buffer
    enum tcp_handshake_role role;
    u8 _pad[2];
    u32 srtt_us;
    connection_info_t conn;
} tcp_rtt_t;

typedef struct tcp_io {
    u8 flags; // Must be first, we use it to tell what kind of event we have on the ring buffer
    enum network_io_direction direction;
    enum tcp_handshake_role role;
    u8 _pad0[5];
    u64 sock_ptr;
    u64 start_ns;
    u64 bytes; // running total of the direction when the entry is flushed
    u64 cgroup_id;
    connection_info_t conn;
    u32 pid;
} tcp_io_t;

// Force structs into the ELF for automatic creation of Golang struct
const tcp_rtt_t *unused_tcp_rtt __attribute__((unused));
const tcp_io_t *unused_tcp_io __attribute__((unused));

static __always_inline void submit_tcp_io(u64 sock_ptr,
                                          const tcp_io_accum_t *accum,
                                          enum network_io_direction direction,
                                          u64 bytes) {
    if (bytes == 0) {
        return;
    }
    tcp_io_t *se = bpf_ringbuf_reserve(&stats_events, sizeof(*se), 0);
    if (!se) {
        bpf_d_printk("tcp io: ring buffer full, dropped bytes=%llu", bytes);
        return;
    }
    se->flags = k_stat_type_tcp_io;
    se->direction = direction;
    se->role = accum->role;
    se->sock_ptr = sock_ptr;
    se->start_ns = accum->start_ns;
    se->bytes = bytes;
    se->cgroup_id = accum->cgroup_id;
    se->conn = accum->conn;
    se->pid = accum->pid;
    bpf_ringbuf_submit(se, stats_events_flags());
}

static __always_inline tcp_io_accum_t *create_tcp_io_accum(struct sock *sk) {
    tcp_io_accum_t new_accum = {
        .start_ns = bpf_ktime_get_ns(),
        // mostly the owner's syscall; softirq, kworkers and sockmap redirects record another task
        .cgroup_id = bpf_get_current_cgroup_id(),
        .pid = obi_pid(bpf_get_current_pid_tgid()),
    };
    if (!parse_full_sock_info(sk, &new_accum.conn)) {
        return NULL;
    }
    // disconnected: a send that blocked before tcp_disconnect returns its bytes after it
    if (new_accum.conn.d_port == 0) {
        return NULL;
    }
    const u8 *role_ptr = bpf_map_lookup_elem(&sock_role, &sk);
    new_accum.role = role_ptr ? *role_ptr : k_role_unknown;

    // fails if another CPU created the entry first: the lookup then returns that one
    bpf_map_update_elem(&tcp_io_accum, &sk, &new_accum, BPF_NOEXIST);
    return bpf_map_lookup_elem(&tcp_io_accum, &sk);
}

static __always_inline void
accumulate_tcp_io(struct sock *sk, enum network_io_direction direction, u32 bytes) {
    tcp_io_accum_t *accum = bpf_map_lookup_elem(&tcp_io_accum, &sk);
    if (!accum) {
        accum = create_tcp_io_accum(sk);
    }
    if (!accum) {
        return;
    }

    u64 *total = direction == k_direction_transmit ? &accum->transmit_bytes : &accum->receive_bytes;
    __sync_fetch_and_add(total, bytes);
}

static __always_inline void flush_tcp_io_accum(struct sock *sk) {
    const tcp_io_accum_t *accum_ptr = bpf_map_lookup_elem(&tcp_io_accum, &sk);
    if (!accum_ptr) {
        return;
    }
    // No add lands between the copy and the delete. Adds run under the socket lock; here the
    // socket is dead (destroy) or its caller holds that lock (disconnect).
    const tcp_io_accum_t accum = *accum_ptr;

    // delete before submit: once userspace reads these events, no sweep can find the entry
    bpf_map_delete_elem(&tcp_io_accum, &sk);

    const u64 sock_ptr = (u64)(uintptr_t)sk;
    submit_tcp_io(sock_ptr, &accum, k_direction_transmit, accum.transmit_bytes);
    submit_tcp_io(sock_ptr, &accum, k_direction_receive, accum.receive_bytes);
}

// Not tcp_close: no send can follow the destroy and recreate the entry, and MPTCP subflows
// skip tcp_close. Sweeps export the bytes meanwhile, so a late destroy only delays the rest.
SEC("raw_tracepoint/tcp_destroy_sock")
int obi_stats_raw_tp_tcp_destroy_sock_io_flush(struct bpf_raw_tracepoint_args *ctx) {
    flush_tcp_io_accum((struct sock *)ctx->args[0]);
    return 0;
}

// connect(AF_UNSPEC) keeps the socket for another peer: its next bytes get a new entry
SEC("kprobe/tcp_disconnect")
int BPF_KPROBE(obi_stats_kprobe_tcp_disconnect, struct sock *sk) {
    (void)ctx;
    flush_tcp_io_accum(sk);
    return 0;
}

SEC("kprobe/tcp_close")
int BPF_KPROBE(obi_stats_kprobe_tcp_close_srtt, struct sock *sk) {
    (void)ctx;

    connection_info_t conn;
    if (!parse_full_sock_info(sk, &conn)) {
        return 0;
    }

    if (is_tcp_socket_never_connected(sk)) {
        return 0;
    }

    u32 srtt_us = BPF_CORE_READ((struct tcp_sock *)sk, srtt_us);

    srtt_us = srtt_us >> 3; // undo the scaling to have the real us

    if (srtt_us == 0) {
        return 0;
    }

    if (srtt_us > k_max_srtt_allowed) {
        return 0;
    }

    tcp_rtt_t *se = bpf_ringbuf_reserve(&stats_events, sizeof(*se), 0);
    if (!se) {
        return 0;
    }

    se->flags = k_stat_type_tcp_rtt;
    se->srtt_us = srtt_us;
    se->conn = conn;
    const u8 *role_ptr = bpf_map_lookup_elem(&sock_role, &sk);
    se->role = role_ptr ? *role_ptr : k_role_unknown;

    bpf_d_printk(
        "tcp rtt: s_port=%d, d_port=%d, srtt_us=%u", se->conn.s_port, se->conn.d_port, se->srtt_us);
    bpf_ringbuf_submit(se, stats_events_flags());

    return 0;
}

static __always_inline void account_tcp_send(const long sent) {
    const u64 pid_tgid = bpf_get_current_pid_tgid();
    struct sock *const *skp = bpf_map_lookup_elem(&tcp_sendmsg_sock, &pid_tgid);

    if (!skp) {
        return;
    }
    struct sock *const sk = *skp;
    bpf_map_delete_elem(&tcp_sendmsg_sock, &pid_tgid);

    if (sent <= 0) {
        return;
    }

    accumulate_tcp_io(sk, k_direction_transmit, (u32)sent);
}

// Not tcp_sendmsg: sockmap sockets send through tcp_bpf_sendmsg, which pushes into
// tcp_sendmsg_locked (do_tcp_sendpages before 6.5)
SEC("kprobe/tcp_sendmsg_locked")
int BPF_KPROBE(obi_stats_kprobe_tcp_send, struct sock *sk) {
    (void)ctx;
    const u64 pid_tgid = bpf_get_current_pid_tgid();
    bpf_map_update_elem(&tcp_sendmsg_sock, &pid_tgid, &sk, BPF_ANY);
    return 0;
}

SEC("kretprobe/tcp_sendmsg_locked")
int BPF_KRETPROBE(obi_stats_kretprobe_tcp_sendmsg_locked, int sent) {
    (void)ctx;
    account_tcp_send(sent);
    return 0;
}

SEC("kretprobe/do_tcp_sendpages")
int BPF_KRETPROBE(obi_stats_kretprobe_do_tcp_sendpages, long sent) {
    (void)ctx;
    account_tcp_send(sent);
    return 0;
}

SEC("kprobe/tcp_cleanup_rbuf")
int BPF_KPROBE(obi_stats_kprobe_tcp_cleanup_rbuf, struct sock *sk, int copied) {
    (void)ctx;

    if (copied <= 0) {
        return 0;
    }

    accumulate_tcp_io(sk, k_direction_receive, (u32)copied);
    return 0;
}

// every segment of a non-ESTABLISHED full socket, before tcp_reset() can run for it
SEC("kprobe/tcp_rcv_state_process")
int BPF_KPROBE(obi_stats_kprobe_tcp_rcv_state_process, struct sock *sk, struct sk_buff *skb) {
    (void)ctx;

    const u8 state = BPF_CORE_READ(sk, __sk_common.skc_state);
    if (!tcp_abort_on_data_state(state)) {
        return 0;
    }

    // filled before the socket processes the segment, also for backlog skbs
    const struct tcp_skb_cb *cb = (const struct tcp_skb_cb *)skb->cb;
    const u8 tcp_flags = BPF_CORE_READ(cb, tcp_flags);
    if (!segment_can_reset(tcp_flags, BPF_CORE_READ(cb, seq), BPF_CORE_READ(cb, end_seq))) {
        return 0;
    }

    const u8 rst = (tcp_flags & TCPHDR_RST) != 0;

    bpf_map_update_elem(&closing_seg_rst, &sk, &rst, BPF_ANY);
    return 0;
}
