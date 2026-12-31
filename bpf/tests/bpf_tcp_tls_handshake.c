// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#include <assert.h>

#include <bpfcore/bpf_helpers.h>
#include <common/large_buffers.h>

#define tcp_max_captured_bytes 0
#define kafka_max_captured_bytes 0
#define delete_client_trace_info(conn) ((void)0)
#include <generictracer/tcp_capture.h>

static tcp_req_t request(u8 ssl, u64 end) {
    tcp_req_t req = {.direction = TCP_SEND, .ssl = ssl, .end_monotime_ns = end};
    return req;
}

static call_protocol_args_t bytes(u8 ssl) {
    call_protocol_args_t args = {.direction = TCP_SEND, .ssl = ssl};
    return args;
}

int main(void) {
    const tcp_req_t raw = request(NO_SSL, 0);
    const tcp_req_t raw_answered = request(NO_SSL, 1);
    const tcp_req_t decrypted = request(WITH_SSL, 0);
    const call_protocol_args_t raw_bytes = bytes(NO_SSL);
    const call_protocol_args_t decrypted_bytes = bytes(WITH_SSL);

    // The first decrypted message, such as a database login, starts its own request.
    assert(tcp_req_holds_tls_handshake(&raw, &decrypted_bytes));

    // Split plaintext and split decrypted requests keep growing.
    assert(!tcp_req_holds_tls_handshake(&raw, &raw_bytes));
    assert(!tcp_req_holds_tls_handshake(&decrypted, &decrypted_bytes));

    // An answered request was already reported.
    assert(tcp_req_answered(&raw_answered));
    assert(!tcp_req_holds_tls_handshake(&raw_answered, &decrypted_bytes));

    return 0;
}
