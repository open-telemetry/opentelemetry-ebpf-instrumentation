// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#include <assert.h>

#include <generictracer/protocol_mongo.h>

static void put_le32(unsigned char *data, u32 value) {
    for (unsigned int i = 0; i < sizeof(value); ++i) {
        data[i] = value >> (8 * i);
    }
}

int main(void) {
    unsigned char header[k_mongo_wire_header_len] = {};
    // This prefix also resembles a PostgreSQL Q message of length ten.
    put_le32(header, 81);
    put_le32(header + 4, 10);
    const u32 operations[] = {2001, 2002, 2004, 2005, 2006, 2007};
    for (unsigned int i = 0; i < sizeof(operations) / sizeof(operations[0]); ++i) {
        put_le32(header + 12, operations[i]);
        assert(mongo_legacy_request(header, sizeof(header)));
    }

    put_le32(header + 12, 2004);
    for (unsigned int len = 0; len < sizeof(header); ++len) {
        assert(!mongo_legacy_request(header, len));
    }
    put_le32(header + 4, (u32)-1);
    assert(mongo_legacy_request(header, sizeof(header)));

    put_le32(header + 8, 1);
    assert(!mongo_legacy_request(header, sizeof(header)));
    put_le32(header + 8, 0);
    const u32 valid_sizes[] = {47999999, 48000000};
    for (unsigned int i = 0; i < sizeof(valid_sizes) / sizeof(valid_sizes[0]); ++i) {
        put_le32(header, valid_sizes[i]);
        assert(mongo_legacy_request(header, sizeof(header)));
    }
    const u32 invalid_sizes[] = {0, 16, 48000001, 50331648, (u32)-1};
    for (unsigned int i = 0; i < sizeof(invalid_sizes) / sizeof(invalid_sizes[0]); ++i) {
        put_le32(header, invalid_sizes[i]);
        assert(!mongo_legacy_request(header, sizeof(header)));
    }

    put_le32(header, 81);
    const u32 other_operations[] = {1, 2003, 2012, 2013};
    for (unsigned int i = 0; i < sizeof(other_operations) / sizeof(other_operations[0]); ++i) {
        put_le32(header + 12, other_operations[i]);
        assert(!mongo_legacy_request(header, sizeof(header)));
    }
    assert(mongo_request_opcode(header, sizeof(header)) == 2013);
    return 0;
}
