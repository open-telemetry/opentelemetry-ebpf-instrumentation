// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>

#include <common/common.h>
#include <common/go_h2_owned_stream.h>
#include <common/tp_info.h>

#include <gotracer/types/go_h2.h>

#define MAX_W_PTR_N 1024

static const char traceparent[] = "traceparent: ";

typedef struct http_client_data {
    s64 content_length;
    pid_info_t pid;
    unsigned char path[k_path_max_len];
    unsigned char raw_query[k_query_max_len];
    unsigned char host[k_host_max_len];
    unsigned char scheme[k_scheme_max_len];
    unsigned char method[k_method_max_len];
    u8 _pad[7];
} http_client_data_t;

// Per-request state in ongoing_http_server_requests, filled by the header,
// ServeHTTP and HTTP/2 handler probes; serve_http_returns turns it into the span.
typedef struct server_http_func_invocation {
    u64 start_monotime_ns;
    u64 content_length;
    u64 response_length;
    u64 status;
    u64 rpc_request_addr; // pointer to the jsonrpc Request
    u64 echo_context;
    u64 request_addr;
    tp_info_t tp;
    u8 method[k_method_max_len];
    u8 path[k_path_max_len];
    u8 raw_query[k_query_max_len];
    u8 pattern[k_pattern_max_len];
    unsigned char host[k_host_max_len];
    u8 is_tls;
    bool is_jsonrpc;
    u8 proto_major;
    u8 proto_minor;
    // set when an exception capture saw this request's goroutine panic
    bool panicked;
} server_http_func_invocation_t;

typedef struct http2_owned_stream_ref {
    go_h2_owned_stream_key_t stream;
} http2_owned_stream_ref_t;
