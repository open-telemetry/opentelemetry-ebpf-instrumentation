// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>

#include <common/h2_tp_huffman.h>
#include <common/http_types.h>

typedef struct grpc_frames_ctx {
    http2_grpc_request_t prev_info;
    u8 has_prev_info;
    u8 iterations;
    u8 terminate_search;
    // the stream the end program ends has ended already: END_STREAM on the frame
    // that tail-calls it, or a reset of the saved stream earlier in this write
    u8 stream_ended;

    int pos; //FIXME should be size_t equivalent
    int saved_buf_pos;
    u32 saved_stream_id;
    call_protocol_args_t args;
    http2_conn_stream_t stream;

    // set by the server scan, consumed by the huffman decode program
    h2_tp_huff_candidate_t huff;
    // candidate list backing huff, so a rejected candidate can be retried
    h2_tp_huff_scan_t huff_scan;
} grpc_frames_ctx_t;
