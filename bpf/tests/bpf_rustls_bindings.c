// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#include <assert.h>
#include <string.h>

#include <common/rustls.h>

enum { k_entries = 16 };

typedef struct entry {
    void *map;
    unsigned char key[sizeof(pid_connection_info_t)];
    unsigned char value[sizeof(ssl_pid_connection_info_t)];
} entry_t;

static entry_t entries[k_entries];

static u32 key_size(void *map) {
    return map == &rustls_connections ? sizeof(rust_task_key_t) : sizeof(pid_connection_info_t);
}

static entry_t *find(void *map, const void *key) {
    for (u32 i = 0; i < k_entries; i++) {
        if (entries[i].map == map && memcmp(entries[i].key, key, key_size(map)) == 0) {
            return &entries[i];
        }
    }
    return NULL;
}

static void *lookup(void *map, const void *key) {
    entry_t *entry = find(map, key);
    return entry ? entry->value : NULL;
}

static long store(void *map, const void *key, const void *value, unsigned long long flags) {
    (void)flags;
    entry_t *entry = find(map, key);
    if (!entry) {
        for (u32 i = 0; i < k_entries; i++) {
            if (!entries[i].map) {
                entry = &entries[i];
                break;
            }
        }
    }
    assert(entry);
    entry->map = map;
    memcpy(entry->key, key, key_size(map));
    const u32 size = map == &rustls_connections ? sizeof(ssl_pid_connection_info_t)
                                                : sizeof(rustls_connection_ciphers_t);
    memcpy(entry->value, value, size);
    return 0;
}

static long erase(void *map, const void *key) {
    entry_t *entry = find(map, key);
    if (entry) {
        entry->map = NULL;
    }
    return 0;
}

static void bind(const ssl_pid_connection_info_t *conn,
                 const rustls_connection_ciphers_t *ciphers) {
    assert(rustls_track_connection(&conn->p_conn, ciphers));
    store(&rustls_connections, &ciphers->encrypter, conn, BPF_ANY);
    store(&rustls_connections, &ciphers->decrypter, conn, BPF_ANY);
}

int main(void) {
    bpf_map_lookup_elem_hook = lookup;
    bpf_map_update_elem_hook = store;
    bpf_map_delete_elem_hook = erase;
    const ssl_pid_connection_info_t first = {
        .p_conn = {.pid = 100, .conn = {.s_port = 40000, .d_port = 443}}, .orig_dport = 443};
    const ssl_pid_connection_info_t second = {
        .p_conn = {.pid = 100, .conn = {.s_port = 40001, .d_port = 443}}, .orig_dport = 443};
    // Cipher keys use OBI's PID namespace; socket metadata uses host PIDs.
    const rustls_connection_ciphers_t old = {.encrypter = {.pid = 10, .addr = 1000},
                                             .decrypter = {.pid = 10, .addr = 2000}};
    const rustls_connection_ciphers_t rotated = {.encrypter = {.pid = 10, .addr = 3000},
                                                 .decrypter = old.decrypter};

    bind(&first, &old);
    assert(rustls_bound_connection(&old.encrypter));
    bind(&first, &rotated);
    assert(!rustls_bound_connection(&old.encrypter));
    assert(rustls_bound_connection(&rotated.encrypter));
    assert(rustls_bound_connection(&rotated.decrypter));

    // A new socket can reuse the retired address while the first is still live.
    bind(&second, &old);
    rustls_forget_connection(&first.p_conn);
    assert(!rustls_bound_connection(&rotated.encrypter));
    assert(rustls_bound_connection(&old.decrypter)->p_conn.conn.s_port == 40001);
    rustls_forget_connection(&second.p_conn);
    assert(!lookup(&rustls_connections, &old.encrypter));
    assert(!lookup(&rustls_connections, &old.decrypter));
    assert(!lookup(&rustls_connection_ciphers, &second.p_conn));

    // The same cleanup runs at accept/connect, before a reused tuple is bound.
    bind(&first, &old);
    rustls_forget_connection(&first.p_conn);
    assert(!rustls_bound_connection(&old.encrypter));
    bind(&first, &rotated);
    assert(rustls_bound_connection(&rotated.encrypter));

    // Independent LRU eviction must not leave a usable orphaned cipher entry.
    erase(&rustls_connection_ciphers, &first.p_conn);
    assert(!rustls_bound_connection(&rotated.encrypter));
    assert(!lookup(&rustls_connections, &rotated.encrypter));
    assert(!rustls_bound_connection(&rotated.decrypter));
    return 0;
}
