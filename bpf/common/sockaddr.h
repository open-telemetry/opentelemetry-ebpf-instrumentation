// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>
#include <bpfcore/bpf_endian.h>
#include <bpfcore/bpf_core_read.h>

#include <common/connection_info.h>
#include <common/protocol_defs.h>

typedef struct sock_args {
    u64 addr; // linux sock or socket address
    u64 ts;
    int fd;
    u8 failed;
    u8 __pad[3];
} sock_args_t;

static __always_inline bool parse_sock_info(struct sock *s, connection_info_t *info) {
    short unsigned int skc_family;
    BPF_CORE_READ_INTO(&skc_family, s, __sk_common.skc_family);

    // We always store the IP addresses in IPV6 format, simplifies the code and
    // it matches natively what our Golang userspace processing will require.
    if (skc_family == AF_INET) {
        u32 ip4_s_l;
        u32 ip4_d_l;
        BPF_CORE_READ_INTO(
            &info->s_port, s, __sk_common.skc_num); // weirdly not in network byte order
        BPF_CORE_READ_INTO(&ip4_s_l, s, __sk_common.skc_rcv_saddr);
        BPF_CORE_READ_INTO(&info->d_port, s, __sk_common.skc_dport);
        info->d_port = bpf_ntohs(info->d_port);
        BPF_CORE_READ_INTO(&ip4_d_l, s, __sk_common.skc_daddr);

        __builtin_memcpy(info->s_addr, ip4ip6_prefix, sizeof(ip4ip6_prefix));
        __builtin_memcpy(info->d_addr, ip4ip6_prefix, sizeof(ip4ip6_prefix));
        __builtin_memcpy(info->s_addr + sizeof(ip4ip6_prefix), &ip4_s_l, sizeof(ip4_s_l));
        __builtin_memcpy(info->d_addr + sizeof(ip4ip6_prefix), &ip4_d_l, sizeof(ip4_d_l));

        return true;
    } else if (skc_family == AF_INET6) {
        BPF_CORE_READ_INTO(
            &info->s_port, s, __sk_common.skc_num); // weirdly not in network byte order
        BPF_CORE_READ_INTO(&info->s_addr, s, __sk_common.skc_v6_rcv_saddr.in6_u.u6_addr8);
        BPF_CORE_READ_INTO(&info->d_port, s, __sk_common.skc_dport);
        info->d_port = bpf_ntohs(info->d_port);
        BPF_CORE_READ_INTO(&info->d_addr, s, __sk_common.skc_v6_daddr.in6_u.u6_addr8);

        return true;
    }

    return false;
}

static __always_inline u16 resolve_local_port(const u16 skc_num, const u16 inet_sport) {
    // socket may be already in TCP_CLOSE and the port released, resolve from inet_sport
    return skc_num ? skc_num : bpf_ntohs(inet_sport);
}

static __always_inline bool parse_full_sock_info(struct sock *s, connection_info_t *info) {
    if (!parse_sock_info(s, info)) {
        return false;
    }

    if (!info->s_port) {
        const struct inet_sock *inet = (const struct inet_sock *)s;
        info->s_port = resolve_local_port(info->s_port, BPF_CORE_READ(inet, inet_sport));
    }

    return true;
}

// We tag the server and client calls in flags to avoid mistaking a mutual connection between two
// services as the same connection info. It would be almost impossible, but it might happen.
static __always_inline bool parse_accept_socket_info(sock_args_t *args, connection_info_t *info) {
    struct sock *s;

    struct socket *sock = (struct socket *)(args->addr);
    BPF_CORE_READ_INTO(&s, sock, sk);

    return parse_sock_info(s, info);
}

static __always_inline bool parse_connect_sock_info(sock_args_t *args, connection_info_t *info) {
    return parse_sock_info((struct sock *)(args->addr), info);
}

static __always_inline u16 get_sockaddr_port(struct sockaddr *addr) {
    short unsigned int sa_family;

    BPF_CORE_READ_INTO(&sa_family, addr, sa_family);
    u16 bport = 0;

    //bpf_dbg_printk("addr=%llx, sa_family=%d", addr, sa_family);

    if (sa_family == AF_INET) {
        struct sockaddr_in *baddr = (struct sockaddr_in *)addr;
        BPF_CORE_READ_INTO(&bport, baddr, sin_port);
        bport = bpf_ntohs(bport);
    } else if (sa_family == AF_INET6) {
        struct sockaddr_in6 *baddr = (struct sockaddr_in6 *)addr;
        BPF_CORE_READ_INTO(&bport, baddr, sin6_port);
        bport = bpf_ntohs(bport);
    }

    return bport;
}

static __always_inline u16 get_sockaddr_port_user(struct sockaddr *addr) {
    short unsigned int sa_family;

    bpf_probe_read(&sa_family, sizeof(short unsigned int), &addr->sa_family);
    u16 bport = 0;

    //bpf_dbg_printk("addr=%llx, sa_family=%d", addr, sa_family);

    if (sa_family == AF_INET) {
        bpf_probe_read(&bport, sizeof(u16), &(((struct sockaddr_in *)addr)->sin_port));
    } else if (sa_family == AF_INET6) {
        bpf_probe_read(&bport, sizeof(u16), &(((struct sockaddr_in6 *)addr)->sin6_port));
    }

    bport = bpf_ntohs(bport);

    return bport;
}

static __always_inline bool
parse_sockaddr_info(const u32 pid, struct sockaddr *addr, connection_info_part_t *info) {
    short unsigned int sa_family;

    bpf_probe_read(&sa_family, sizeof(short unsigned int), &addr->sa_family);

    // We always store the IP addresses in IPV6 format, simplifies the code and
    // it matches natively what our Golang userspace processing will require.
    if (sa_family == AF_INET) {
        u32 ip4_s_l;
        bpf_probe_read(&info->port, sizeof(u16), &(((struct sockaddr_in *)addr)->sin_port));
        bpf_probe_read(&ip4_s_l, sizeof(u32), &(((struct sockaddr_in *)addr)->sin_addr));

        __builtin_memcpy(info->addr, ip4ip6_prefix, sizeof(ip4ip6_prefix));
        __builtin_memcpy(info->addr + sizeof(ip4ip6_prefix), &ip4_s_l, sizeof(ip4_s_l));
    } else if (sa_family == AF_INET6) {
        bpf_probe_read(&info->port, sizeof(u16), &(((struct sockaddr_in6 *)addr)->sin6_port));
        bpf_probe_read(
            &info->addr, sizeof(struct in6_addr), &(((struct sockaddr_in6 *)addr)->sin6_addr));
    }

    info->port = bpf_ntohs(info->port);
    info->pid = pid;

    return false;
}

// Decides whether a socket's handshake ever completed, from the two values the
// kernel keeps for its whole lifetime.
//
// A socket that completed its handshake never returns to TCP_SYN_SENT or
// TCP_SYN_RECV, so either state answers the question on its own. Every other
// state except TCP_CLOSE is only reachable after the handshake completed.
//
// TCP_CLOSE is reached both ways: tcp_done() puts a connect that was refused,
// reset or timed out there, and so does a close that ran to completion after a
// normal exchange. bytes_acked separates them, because tcp_snd_una_update()
// counts the SYN's own sequence byte when the peer acknowledges it. It is
// therefore at least 1 for every socket whose handshake completed, whatever the
// connection carried afterwards, and 0 for one whose handshake did not. A
// socket the process never connected also reads 0 here; the callers gate on a
// connect-time entry, so it never reaches this predicate.
static __always_inline bool tcp_never_connected(u8 sk_state, u64 bytes_acked) {
    if (sk_state == TCP_SYN_SENT || // Connection attempt in progress
        sk_state == TCP_SYN_RECV    // SYN received but not established
    ) {
        return true;
    }

    if (sk_state != TCP_CLOSE) {
        return false;
    }

    return bytes_acked == 0;
}

static __always_inline bool is_tcp_socket_never_connected(struct sock *sk) {
    if (!sk) {
        return true;
    }

    const u8 sk_state = BPF_CORE_READ(sk, __sk_common.skc_state);
    const struct tcp_sock *tp = (const struct tcp_sock *)sk;

    return tcp_never_connected(sk_state, BPF_CORE_READ(tp, bytes_acked));
}
