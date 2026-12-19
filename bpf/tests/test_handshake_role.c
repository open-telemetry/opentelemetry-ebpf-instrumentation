// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Run from repo root:
//   make -C bpf/tests test_handshake_role && bpf/tests/test_handshake_role
// Run from bpf/tests:
//   make test_handshake_role && ./test_handshake_role

#include <stdbool.h>
#include <stdio.h>

#include <statsolly/handshake_role.h>

static unsigned int failed_assertions;

static void assert_true(bool condition, const char *message) {
    if (condition) {
        printf("PASS: %s\n", message);
        return;
    }

    failed_assertions++;
    printf("FAIL: %s\n", message);
}

// sock_role keeps an entry until the socket is freed, so a socket reused with connect(AF_UNSPEC)
// can still hold the role of its previous connection when the next handshake fails.
static void test_handshake_states_ignore_a_stored_role(void) {
    assert_true(handshake_role(TCP_SYN_SENT, k_role_server) == k_role_client,
                "a failed connect is a client, whatever the previous connection was");
    assert_true(handshake_role(TCP_SYN_RECV, k_role_client) == k_role_server,
                "a failed accepted child is a server, whatever the previous connection was");
}

static void test_established_states_use_the_stored_role(void) {
    assert_true(handshake_role(TCP_ESTABLISHED, k_role_client) == k_role_client,
                "a reset client connection keeps its role");
    assert_true(handshake_role(TCP_CLOSE_WAIT, k_role_server) == k_role_server,
                "a reset server connection keeps its role");
    assert_true(handshake_role(TCP_ESTABLISHED, k_role_unknown) == k_role_unknown,
                "a connection established before OBI started has no role");
}

// tcp_retransmit_skb resends the SYN before the handshake stores a role, and resends data and FIN
// after it, until tcp_destroy_sock deletes the entry.
static void test_retransmit_states(void) {
    assert_true(handshake_role(TCP_SYN_SENT, k_role_unknown) == k_role_client,
                "a SYN resend is a client before the role is stored");
    assert_true(handshake_role(TCP_FIN_WAIT1, k_role_server) == k_role_server,
                "a FIN resend keeps the stored role");
}

int main(void) {
    test_handshake_states_ignore_a_stored_role();
    test_established_states_use_the_stored_role();
    test_retransmit_states();

    if (failed_assertions != 0) {
        printf("%u failed assertions\n", failed_assertions);
        return 1;
    }

    return 0;
}
