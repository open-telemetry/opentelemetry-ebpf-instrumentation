// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <common/rust_task.h>
#include <common/scratch_mem.h>
#include <maps/rustls.h>

SCRATCH_MEM_TYPED(rustls_read_connection, ssl_pid_connection_info_t)

static __always_inline const rustls_config_t *rustls_config(u64 id) {
    const u32 pid = obi_pid(id);
    return bpf_map_lookup_elem(&rustls_configs, &pid);
}

// Match the end of a socket read to the Rustls deframer's initialized range.
static __always_inline void rustls_save_read(u64 id,
                                             const rustls_config_t *config,
                                             const void *address,
                                             u32 len,
                                             const pid_connection_info_t *conn,
                                             u16 port) {
    if (!address || !len || !config || !config->enabled || !rust_process_instrumented(id)) {
        return;
    }

    const rust_task_key_t key = {.pid = obi_pid(id), .addr = (u64)address + len};
    ssl_pid_connection_info_t *info = rustls_read_connection_mem();
    if (!info || key.addr < (u64)address) {
        return;
    }

    __builtin_memset(info, 0, sizeof(*info));
    info->p_conn = *conn;
    info->orig_dport = port;
    const long result = bpf_map_update_elem(&rustls_reads, &key, info, BPF_ANY);
    if (result) {
        bpf_dbg_printk("read binding failed: %ld", result);
    }
}

static __always_inline void rustls_save_send(u64 id, const pid_connection_info_t *conn, u16 port) {
    rustls_flush_t *flush = bpf_map_lookup_elem(&rustls_flushes, &id);
    if (flush && rust_process_instrumented(id)) {
        flush->connection.p_conn = *conn;
        flush->connection.orig_dport = port;
    }
}

static __always_inline bool rustls_has_cipher(const rustls_connection_ciphers_t *ciphers,
                                              const rust_task_key_t *key) {
    return key->addr &&
           ((ciphers->encrypter.addr == key->addr && ciphers->encrypter.pid == key->pid) ||
            (ciphers->decrypter.addr == key->addr && ciphers->decrypter.pid == key->pid));
}

static __always_inline void rustls_forget_cipher(const pid_connection_info_t *conn,
                                                 const rust_task_key_t *key) {
    if (!key->addr) {
        return;
    }

    const ssl_pid_connection_info_t *binding = bpf_map_lookup_elem(&rustls_connections, key);
    // An address may have been rebound to another socket before the old one closes.
    if (binding && __builtin_memcmp(&binding->p_conn, conn, sizeof(*conn)) == 0) {
        bpf_map_delete_elem(&rustls_connections, key);
    }
}

static __always_inline void rustls_forget_connection(const pid_connection_info_t *conn) {
    const rustls_connection_ciphers_t *ciphers =
        bpf_map_lookup_elem(&rustls_connection_ciphers, conn);
    if (!ciphers) {
        return;
    }

    rustls_forget_cipher(conn, &ciphers->encrypter);
    rustls_forget_cipher(conn, &ciphers->decrypter);
    bpf_map_delete_elem(&rustls_connection_ciphers, conn);
}

static __always_inline bool rustls_track_connection(const pid_connection_info_t *conn,
                                                    const rustls_connection_ciphers_t *ciphers) {
    const rustls_connection_ciphers_t *previous =
        bpf_map_lookup_elem(&rustls_connection_ciphers, conn);

    if (previous) {
        if (!rustls_has_cipher(ciphers, &previous->encrypter)) {
            rustls_forget_cipher(conn, &previous->encrypter);
        }

        if (!rustls_has_cipher(ciphers, &previous->decrypter)) {
            rustls_forget_cipher(conn, &previous->decrypter);
        }
    }

    return bpf_map_update_elem(&rustls_connection_ciphers, conn, ciphers, BPF_ANY) == 0;
}

static __always_inline ssl_pid_connection_info_t *
rustls_bound_connection(const rust_task_key_t *key) {
    ssl_pid_connection_info_t *binding = bpf_map_lookup_elem(&rustls_connections, key);
    if (!binding) {
        return NULL;
    }

    const rustls_connection_ciphers_t *ciphers =
        bpf_map_lookup_elem(&rustls_connection_ciphers, &binding->p_conn);

    if (!ciphers || !rustls_has_cipher(ciphers, key)) {
        bpf_map_delete_elem(&rustls_connections, key);
        return NULL;
    }

    return binding;
}
