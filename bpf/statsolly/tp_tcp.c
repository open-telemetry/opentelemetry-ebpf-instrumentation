// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build obi_bpf_ignore
#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>
#include <bpfcore/bpf_tracing.h>
#include <bpfcore/bpf_core_read.h>

#include <common/connection_info.h>
#include <common/sockaddr.h>

#include <logger/bpf_dbg.h>

#include <statsolly/abort_on_data.h>
#include <statsolly/failed_conn_port.h>
#include <statsolly/handshake_role.h>
#include <statsolly/types.h>
#include <statsolly/maps/closing_seg_rst.h>
#include <statsolly/maps/stats_events.h>
#include <statsolly/maps/sock_role.h>
#include <statsolly/maps/tcp_io_accum.h>

#ifndef ECONNREFUSED
#define ECONNREFUSED 111
#endif
#ifndef ECONNRESET
#define ECONNRESET 104
#endif
#ifndef ETIMEDOUT
#define ETIMEDOUT 110
#endif
#ifndef EHOSTUNREACH
#define EHOSTUNREACH 113
#endif
#ifndef ENETUNREACH
#define ENETUNREACH 101
#endif

static __always_inline enum tcp_fail_reason sk_err_to_reason(const int err) {
    switch (err) {
    case ECONNREFUSED:
        return k_reason_connection_refused;
    case ECONNRESET:
        return k_reason_connection_reset;
    case ETIMEDOUT:
        return k_reason_timed_out;
    case EHOSTUNREACH:
        return k_reason_host_unreachable;
    case ENETUNREACH:
        return k_reason_net_unreachable;
    case 0:
        return k_reason_unknown;
    default:
        return k_reason_other;
    }
}

typedef struct tcp_failed_connection {
    u8 flags; // Must be first, we use it to tell what kind of event we have on the ring buffer
    enum tcp_fail_reason reason;
    enum tcp_handshake_role role;
    u8 _pad[1];
    connection_info_t conn;
} tcp_failed_connection_t;

typedef struct tcp_retransmit {
    u8 flags; // Must be first, we use it to tell what kind of event we have on the ring buffer
    enum tcp_handshake_role role;
    u8 _pad[2];
    connection_info_t conn;
} tcp_retransmit_t;

typedef struct tcp_successful_connection {
    u8 flags; // Must be first, we use it to tell what kind of event we have on the ring buffer
    enum tcp_handshake_role role;
    u8 _pad[2];
    connection_info_t conn;
} tcp_successful_connection_t;

typedef struct tcp_reset {
    u8 flags; // Must be first, we use it to tell what kind of event we have on the ring buffer
    enum network_io_direction direction;
    enum tcp_reset_cause cause;
    enum tcp_handshake_role role;
    connection_info_t conn;
} tcp_reset_t;

// Force structs into the ELF for automatic creation of Golang struct
const tcp_failed_connection_t *unused_tcp_failed_connection __attribute__((unused));
const tcp_retransmit_t *unused_tcp_retransmit_t __attribute__((unused));
const tcp_successful_connection_t *unused_tcp_successful_connection __attribute__((unused));
const tcp_reset_t *unused_tcp_reset __attribute__((unused));

// obi_stats_tp_inet_sock_set_state_conn_role writes the role (client/server) when a connection
// is established. obi_stats_tp_tcp_destroy_sock removes it.
SEC("tracepoint/sock/inet_sock_set_state")
int obi_stats_tp_inet_sock_set_state_conn_role(struct trace_event_raw_inet_sock_set_state *args) {
    if (args->protocol != IPPROTO_TCP) {
        return 0;
    }

    struct sock *const sk = (struct sock *)args->skaddr;

    if (args->oldstate == TCP_SYN_SENT || args->oldstate == TCP_SYN_RECV) {
        if (args->newstate == TCP_ESTABLISHED) {
            const u8 role = (args->oldstate == TCP_SYN_SENT) ? k_role_client : k_role_server;
            bpf_map_update_elem(&sock_role, &sk, &role, BPF_ANY);

            // Fast Open reads data before the socket is established, so its io entry has no role yet
            tcp_io_accum_t *accum = stats_role_enabled(k_stat_type_tcp_io)
                                        ? bpf_map_lookup_elem(&tcp_io_accum, &sk)
                                        : NULL;
            if (accum) {
                accum->role = role;
            }
        }
    }

    return 0;
}

// close() can come before or after TCP_CLOSE, or never (accept-queue children)
SEC("tracepoint/tcp/tcp_destroy_sock")
int obi_stats_tp_tcp_destroy_sock(struct trace_event_raw_tcp_event_sk *args) {
    struct sock *const sk = (struct sock *)args->skaddr;
    bpf_map_delete_elem(&sock_role, &sk);
    return 0;
}

// the state decides the role during the handshake without a lookup; it is kept also when the
// metric does not use the role, because exporters outside OBI read it from the Stat
static __always_inline enum tcp_handshake_role
socket_handshake_role(struct sock *sk, const int state, const enum stat_type type) {
    const enum tcp_handshake_role state_role = handshake_role(state, k_role_unknown);
    if (state_role != k_role_unknown) {
        return state_role;
    }

    return stored_handshake_role(sk, type);
}

SEC("tracepoint/sock/inet_sock_set_state")
int obi_stats_tp_inet_sock_set_state_tcp_failed_connection(
    struct trace_event_raw_inet_sock_set_state *args) {
    if (args->protocol != IPPROTO_TCP) {
        return 0;
    }

    struct sock *const sk = (struct sock *)args->skaddr;

    if (args->newstate != TCP_CLOSE) {
        return 0;
    }

    // {TCP_LAST_ACK|TCP_TIME_WAIT}->TCP_CLOSE are normal close transitions
    // TCP_LISTEN->TCP_CLOSE is what happens when a listener socket is shut down
    if (args->oldstate == TCP_LAST_ACK || args->oldstate == TCP_TIME_WAIT ||
        args->oldstate == TCP_LISTEN) {
        return 0;
    }

    const int err = BPF_CORE_READ(sk, sk_err);
    // Trust sk_err: err==0 means the kernel saw no problem (e.g. local close()
    // with unread data sends RST without setting sk_err).
    // Exception: aborted connect (TCP_SYN_SENT -> TCP_CLOSE) never established, still a failure.
    if (err == 0 && args->oldstate != TCP_SYN_SENT) {
        return 0;
    }
    const u8 reason = sk_err_to_reason(err);

    connection_info_t conn;
    if (!parse_failed_sock_info(sk, args->oldstate, &conn)) {
        return 0;
    }

    bpf_d_printk("tcp failed: s_port=%d, d_port=%d, reason=%d", conn.s_port, conn.d_port, reason);

    tcp_failed_connection_t *const se = bpf_ringbuf_reserve(&stats_events, sizeof(*se), 0);
    if (!se) {
        return 0;
    }

    se->flags = k_stat_type_tcp_failed_connection;
    se->reason = reason;
    se->conn = conn;

    se->role = socket_handshake_role(sk, args->oldstate, k_stat_type_tcp_failed_connection);

    bpf_ringbuf_submit(se, stats_events_flags());

    return 0;
}

SEC("tracepoint/sock/inet_sock_set_state")
int obi_stats_tp_inet_sock_set_state_tcp_successful_connection(
    struct trace_event_raw_inet_sock_set_state *args) {
    if (args->protocol != IPPROTO_TCP) {
        return 0;
    }

    const int newstate = args->newstate;
    const int oldstate = args->oldstate;

    if (newstate == TCP_ESTABLISHED && (oldstate == TCP_SYN_SENT || oldstate == TCP_SYN_RECV)) {
        struct sock *const sk = (struct sock *)args->skaddr;
        connection_info_t conn;
        if (!parse_sock_info(sk, &conn)) {
            return 0;
        }

        bpf_d_printk("tcp successful: s_port=%d, d_port=%d", conn.s_port, conn.d_port);

        tcp_successful_connection_t *const se = bpf_ringbuf_reserve(&stats_events, sizeof(*se), 0);
        if (!se) {
            return 0;
        }

        se->flags = k_stat_type_tcp_successful_connection;
        se->conn = conn;
        if (oldstate == TCP_SYN_SENT) {
            se->role = k_role_client;
        } else {
            se->role = k_role_server;
        }

        bpf_ringbuf_submit(se, stats_events_flags());
    }
    return 0;
}

static __always_inline enum tcp_handshake_role tcp_retransmit_role(struct sock *sk) {
    // a SYN resend runs before the handshake stores the role
    const u8 state = BPF_CORE_READ(sk, __sk_common.skc_state);
    return socket_handshake_role(sk, state, k_stat_type_tcp_retransmit);
}

SEC("raw_tracepoint/tcp_retransmit_skb")
int obi_stats_raw_tp_tcp_retransmit_skb(struct bpf_raw_tracepoint_args *ctx) {

    struct sock *const sk = (struct sock *)ctx->args[0];

    connection_info_t conn;
    if (!parse_sock_info(sk, &conn)) {
        return 0;
    }

    bpf_d_printk("tcp retransmit: s_port=%d, d_port=%d", conn.s_port, conn.d_port);

    tcp_retransmit_t *const se = bpf_ringbuf_reserve(&stats_events, sizeof(*se), 0);
    if (!se) {
        return 0;
    }

    se->flags = k_stat_type_tcp_retransmit;
    se->role = tcp_retransmit_role(sk);
    se->conn = conn;

    bpf_ringbuf_submit(se, stats_events_flags());

    return 0;
}

static __always_inline bool tcp_reset_during_handshake(const u8 state) {
    switch (state) {
    case TCP_LISTEN:
    case TCP_SYN_SENT:
    case TCP_SYN_RECV:
    case TCP_NEW_SYN_RECV:
        return true; // counted as failed connections
    default:
        return false;
    }
}

static __always_inline enum tcp_reset_cause sent_reset_cause(const u8 state,
                                                             const bool answers_segment) {
    if (answers_segment) {
        return k_reset_cause_unknown;
    }
    // close() with unread data, SO_LINGER{0} or TCP_LINGER2 < 0 move to TCP_CLOSE first
    if (state == TCP_CLOSE) {
        return k_reset_cause_application;
    }
    // keepalive, user timeout, orphan timers and tcp_abort() leave the state unchanged
    return k_reset_cause_timeout;
}

// resets during the handshake are skipped, so the state never decides the role
static __always_inline enum tcp_handshake_role tcp_reset_role(struct sock *sk, const u8 state) {
    // timewait socks are never in sock_role and lack the fields of a full sock
    if (state == TCP_TIME_WAIT) {
        return k_role_unknown;
    }

    return stored_handshake_role(sk, k_stat_type_tcp_reset);
}

static __always_inline void submit_tcp_reset(struct sock *sk,
                                             const u8 state,
                                             const enum network_io_direction direction,
                                             const enum tcp_reset_cause cause) {
    connection_info_t conn;
    // only full sockets reach TCP_CLOSE, request and timewait socks have no inet_sport
    const bool parsed =
        state == TCP_CLOSE ? parse_full_sock_info(sk, &conn) : parse_sock_info(sk, &conn);
    if (!parsed) {
        return;
    }

    bpf_d_printk(
        "tcp reset: s_port=%d, d_port=%d, direction=%d", conn.s_port, conn.d_port, direction);

    tcp_reset_t *const se = bpf_ringbuf_reserve(&stats_events, sizeof(*se), 0);
    if (!se) {
        return;
    }

    se->flags = k_stat_type_tcp_reset;
    se->direction = direction;
    se->cause = cause;
    se->role = tcp_reset_role(sk, state);
    se->conn = conn;

    bpf_ringbuf_submit(se, stats_events_flags());
}

SEC("raw_tracepoint/tcp_send_reset")
int obi_stats_raw_tp_tcp_send_reset(struct bpf_raw_tracepoint_args *ctx) {
    struct sock *const sk = (struct sock *)ctx->args[0];
    if (!sk) { // 6.10+ fires without a socket when nothing listens on the port
        return 0;
    }

    const u8 state = BPF_CORE_READ(sk, __sk_common.skc_state);
    if (tcp_reset_during_handshake(state)) {
        return 0;
    }

    const bool answers_segment = ctx->args[1] != 0; // skb being answered, NULL for active resets
    submit_tcp_reset(sk, state, k_direction_transmit, sent_reset_cause(state, answers_segment));

    return 0;
}

SEC("raw_tracepoint/tcp_receive_reset")
int obi_stats_raw_tp_tcp_receive_reset(struct bpf_raw_tracepoint_args *ctx) {
    struct sock *const sk = (struct sock *)ctx->args[0];

    // fires before tcp_reset() changes the state
    const u8 state = BPF_CORE_READ(sk, __sk_common.skc_state);
    if (tcp_reset_during_handshake(state)) {
        return 0;
    }

    // data after a read shutdown: the kernel aborts the socket itself and only sends a reset
    const u8 *seg_rst = bpf_map_lookup_elem(&closing_seg_rst, &sk);
    if (received_reset_is_local_abort(state, seg_rst)) {
        return 0;
    }

    submit_tcp_reset(sk, state, k_direction_receive, k_reset_cause_unknown);

    return 0;
}

// sockets closed without a reset leave their entry, and a new socket can reuse the address
SEC("raw_tracepoint/tcp_destroy_sock")
int obi_stats_raw_tp_tcp_destroy_sock_seg_rst(struct bpf_raw_tracepoint_args *ctx) {
    struct sock *sk = (struct sock *)ctx->args[0];
    bpf_map_delete_elem(&closing_seg_rst, &sk);
    return 0;
}
