// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

enum {
    k_mongo_wire_header_len = 16,
    // Use the documented maxMessageSizeBytes default as a fixed framing bound.
    // https://www.mongodb.com/docs/manual/reference/command/hello/#mongodb-data-hello.maxMessageSizeBytes
    k_mongo_max_message_len = 48000000,
    k_mongo_op_update = 2001,
    k_mongo_op_insert = 2002,
    k_mongo_op_query = 2004,
    k_mongo_op_get_more = 2005,
    k_mongo_op_delete = 2006,
    k_mongo_op_kill_cursors = 2007,
    k_mongo_op_msg = 2013,
};

// Only a prefix check: userspace validates each frame before emitting telemetry.
static __always_inline u32 mongo_request_opcode(const unsigned char *data, u32 len) {
    if (len < k_mongo_wire_header_len) {
        return 0;
    }

    const u32 message_len =
        (u32)data[0] | ((u32)data[1] << 8) | ((u32)data[2] << 16) | ((u32)data[3] << 24);
    if (message_len <= k_mongo_wire_header_len || message_len > k_mongo_max_message_len ||
        data[8] || data[9] || data[10] || data[11]) {
        return 0;
    }

    return (u32)data[12] | ((u32)data[13] << 8) | ((u32)data[14] << 16) | ((u32)data[15] << 24);
}

static __always_inline bool mongo_legacy_request(const unsigned char *data, u32 len) {
    switch (mongo_request_opcode(data, len)) {
    case k_mongo_op_update:
    case k_mongo_op_insert:
    case k_mongo_op_query:
    case k_mongo_op_get_more:
    case k_mongo_op_delete:
    case k_mongo_op_kill_cursors:
        return true;
    default:
        return false;
    }
}
