// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>

#include <common/tp_info.h>

typedef struct go_large_buffer_req {
    tp_info_t tp;
    u32 captured_bytes[2]; // of the current message, indexed by direction (TCP_RECV, TCP_SEND)
    u8 event_type;
    u8 _pad[7];
} go_large_buffer_req_t;
