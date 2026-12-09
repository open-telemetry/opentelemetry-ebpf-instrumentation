// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

enum {
    // Each message starts with four 32-bit fields.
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

    // Header fields are little-endian 32-bit integers. Bytes 0-3 give the total
    // message length, including the header. Bytes 4-7 hold the sender's request
    // ID, which is not needed to recognize the protocol.
    const u32 message_len =
        (u32)data[0] | ((u32)data[1] << 8) | ((u32)data[2] << 16) | ((u32)data[3] << 24);
    // Bytes 8-11 (responseTo) identify the original request when replying.
    // Require zero to recognize a request, and require a nonempty body.
    // The declared length may exceed len because we only have a captured prefix.
    if (message_len <= k_mongo_wire_header_len || message_len > k_mongo_max_message_len ||
        data[8] || data[9] || data[10] || data[11]) {
        return 0;
    }

    // Bytes 12-15 contain the operation code, which determines the body format.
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
