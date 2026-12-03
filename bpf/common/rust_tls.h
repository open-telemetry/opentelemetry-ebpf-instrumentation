// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <common/rust_task.h>
#include <common/scratch_mem.h>
#include <maps/rust_tls.h>

SCRATCH_MEM_TYPED(rust_tls_read_connection, ssl_pid_connection_info_t)

static __always_inline const rust_tls_config_t *rust_tls_config(u64 id) {
    const u32 pid = obi_pid(id);
    return bpf_map_lookup_elem(&rust_tls_configs, &pid);
}

// Match the end of a socket read to the Rustls deframer's initialized range.
static __always_inline void rust_tls_save_read(
    u64 id, const void *address, u32 len, const pid_connection_info_t *conn, u16 port) {
    const rust_tls_config_t *config = rust_tls_config(id);
    if (!address || !len || !config || !config->rustls || !rust_process_instrumented(id)) {
        return;
    }

    const rust_task_key_t key = {.pid = obi_pid(id), .addr = (u64)address + len};
    ssl_pid_connection_info_t *info = rust_tls_read_connection_mem();
    if (!info || key.addr < (u64)address) {
        return;
    }

    __builtin_memset(info, 0, sizeof(*info));
    info->p_conn = *conn;
    info->orig_dport = port;
    const long result = bpf_map_update_elem(&rust_tls_reads, &key, info, BPF_ANY);
    if (result) {
        bpf_dbg_printk("read binding failed: %ld", result);
    }
}

static __always_inline void
rust_tls_save_send(u64 id, const pid_connection_info_t *conn, u16 port) {
    rust_tls_flush_t *flush = bpf_map_lookup_elem(&rust_tls_flushes, &id);
    if (flush && rust_process_instrumented(id)) {
        flush->connection.p_conn = *conn;
        flush->connection.orig_dport = port;
    }
}
