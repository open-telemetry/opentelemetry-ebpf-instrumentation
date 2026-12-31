// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Checks which first packets make is_mysql() classify an unknown connection.

#include <stdio.h>
#include <string.h>

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

static long read_bytes(void *dst, u32 size, const void *src) {
    memcpy(dst, src, size);
    return 0;
}

#define bpf_probe_read read_bytes

#include <generictracer/protocol_mysql.h>

static int failures = 0;

static struct mysql_state_data stored_header;
static bool has_stored_header;

static void *lookup_header(void *map, const void *key) {
    (void)key;
    return map == &mysql_state && has_stored_header ? &stored_header : NULL;
}

static long update_header(void *map, const void *key, const void *val, unsigned long long flags) {
    (void)key;
    (void)flags;
    if (map == &mysql_state) {
        memcpy(&stored_header, val, sizeof(stored_header));
        has_stored_header = true;
    }
    return 0;
}

static long delete_header(void *map, const void *key) {
    (void)key;
    if (map == &mysql_state) {
        has_stored_header = false;
    }
    return 0;
}

static u8 classify(const unsigned char *data, u32 len) {
    connection_info_t conn = {0};
    enum protocol_type protocol = k_protocol_type_unknown;
    return is_mysql(&conn, data, len, &protocol);
}

static void check(const char *name, u8 expected, u8 actual) {
    if (expected != actual) {
        fprintf(stderr, "FAIL: %s\n  expected is_mysql=%u, got %u\n", name, expected, actual);
        failures++;
    } else {
        printf("ok: %s\n", name);
    }
    has_stored_header = false;
}

static u32 put_command(unsigned char *buf, u8 command, const char *sql) {
    const u32 sql_len = (u32)strlen(sql);
    buf[0] = (unsigned char)(sql_len + k_mysql_hdr_command_id_size);
    buf[4] = command;
    memcpy(buf + k_mysql_hdr_size, sql, sql_len);
    return k_mysql_hdr_size + sql_len;
}

static void check_command(const char *name, u8 expected, u8 command, const char *sql) {
    unsigned char buf[128] = {0};
    const u32 len = put_command(buf, command, sql);
    check(name, expected, classify(buf, len));
}

static void test_split_header(void) {
    unsigned char buf[128] = {0};
    const u32 len = put_command(buf, k_mysql_com_query, "CALL archive(1)");

    classify(buf, k_mysql_hdr_without_command_size);
    check("CALL after a separate header",
          1,
          classify(buf + k_mysql_hdr_without_command_size, len - k_mysql_hdr_without_command_size));
}

static void test_other_protocols(void) {
    static const unsigned char postgres[] = "Q\0\0\0\x14"
                                            "CALL archive(1)";
    static const unsigned char redis[] = "*2\r\n$4\r\nCALL\r\n$1\r\n1\r\n";
    static const unsigned char http[] = "CALL /archive HTTP/1.1\r\nHost: example\r\n\r\n";
    static const unsigned char thrift[] = "\0\0\0\x0e"
                                          "\0\0\0\x04"
                                          "call\x01\0\0\0\x01\0";

    check("Postgres CALL", 0, classify(postgres, sizeof(postgres)));
    check("Redis CALL", 0, classify(redis, sizeof(redis) - 1));
    check("HTTP CALL", 0, classify(http, sizeof(http) - 1));
    check("Thrift call", 0, classify(thrift, sizeof(thrift) - 1));

    classify(thrift, k_mysql_hdr_without_command_size);
    check("Thrift call after a separate frame size",
          0,
          classify(thrift + k_mysql_hdr_without_command_size,
                   sizeof(thrift) - 1 - k_mysql_hdr_without_command_size));
}

int main(void) {
    bpf_map_lookup_elem_hook = lookup_header;
    bpf_map_update_elem_hook = update_header;
    bpf_map_delete_elem_hook = delete_header;

    check_command("SELECT query", 1, k_mysql_com_query, "SELECT 1");
    check_command("CALL query", 1, k_mysql_com_query, "CALL archive(1)");
    check_command("lowercase CALL query", 1, k_mysql_com_query, "call archive(1)");
    check_command("CALL prepare", 1, k_mysql_com_stmt_prepare, "CALL archive(?)");
    check_command("not a query", 0, k_mysql_com_query, "hello world");
    test_split_header();
    test_other_protocols();

    if (failures > 0) {
        fprintf(stderr, "%d test(s) failed\n", failures);
        return 1;
    }
    printf("all MySQL detection tests passed\n");
    return 0;
}
