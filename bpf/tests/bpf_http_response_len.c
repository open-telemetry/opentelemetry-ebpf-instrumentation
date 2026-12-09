// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#include <stdio.h>
#include <stdlib.h>

#include <bpfcore/bpf_helpers.h>

#include <common/http_types.h>

static void assert_uint_eq(unsigned int expected, unsigned int actual, const char *message) {
    if (expected != actual) {
        fprintf(stderr, "FAIL: %s\n  expected %u, got %u\n", message, expected, actual);
        exit(1);
    }
}

static call_protocol_args_t response_buf(u8 direction, u8 ssl, int bytes_len) {
    call_protocol_args_t args = {0};
    args.direction = direction;
    args.ssl = ssl;
    args.bytes_len = bytes_len;
    return args;
}

static void test_send_counted_by_kretprobe_is_not_counted_again(void) {
    call_protocol_args_t args = response_buf(TCP_SEND, NO_SSL, 1000);
    args.send_counted_by_kretprobe = 1;

    assert_uint_eq(
        0, http_response_buf_len(&args), "a send the kretprobe counts is not counted twice");
}

static void test_send_without_kretprobe_is_counted(void) {
    call_protocol_args_t args = response_buf(TCP_SEND, NO_SSL, 1000);

    assert_uint_eq(1000,
                   http_response_buf_len(&args),
                   "a send from the sk_msg fallback or a Go write is counted here");
}

static void test_tls_send_is_counted(void) {
    call_protocol_args_t args = response_buf(TCP_SEND, WITH_SSL, 1000);

    assert_uint_eq(1000, http_response_buf_len(&args), "a TLS send has no kretprobe to count it");
}

static void test_receive_is_counted(void) {
    call_protocol_args_t args = response_buf(TCP_RECV, NO_SSL, 1000);

    assert_uint_eq(1000, http_response_buf_len(&args), "a received buffer is counted");
}

static void test_truncated_receive_counts_every_byte(void) {
    call_protocol_args_t args = response_buf(TCP_RECV, NO_SSL, 8192);
    args.user_buf = 0x1000;
    args.user_len = 65536;

    assert_uint_eq(
        65536, http_response_buf_len(&args), "a receive larger than the copy counts in full");
}

int main(void) {
    test_send_counted_by_kretprobe_is_not_counted_again();
    test_send_without_kretprobe_is_counted();
    test_tls_send_is_counted();
    test_receive_is_counted();
    test_truncated_receive_counts_every_byte();

    return 0;
}
