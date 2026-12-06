// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <common/connection_info.h>
#include <maps/rust_tasks.h>

typedef struct rustls_config {
    u32 reader_buffer;
    u32 tls_common;
    u32 tls_deframer_pointer;
    u32 tls_deframer_used;
    u32 tls_plaintext;
    u32 tls_decrypter;
    u32 tls_encrypter;
    u32 tls_sendable;
    u8 enabled;
    u8 tls_external_deframer;
    u8 _pad[2];
} rustls_config_t;

typedef struct rustls_flush {
    u64 common;
    ssl_pid_connection_info_t connection;
} rustls_flush_t;

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, u32);
    __type(value, rustls_config_t);
    __uint(max_entries, k_max_rust_processes);
    __uint(pinning, OBI_PIN_INTERNAL);
} rustls_configs SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, u64);
    __type(value, rustls_flush_t);
    __uint(max_entries, MAX_CONCURRENT_REQUESTS);
    __uint(pinning, OBI_PIN_INTERNAL);
} rustls_flushes SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, rust_task_key_t);
    __type(value, ssl_pid_connection_info_t);
    __uint(max_entries, MAX_CONCURRENT_TLS_CONNECTIONS);
    __uint(pinning, OBI_PIN_INTERNAL);
} rustls_reads SEC(".maps");

// Reverse ownership lets socket lifecycle probes retire the current cipher pair.
typedef struct rustls_connection_ciphers {
    rust_task_key_t encrypter;
    rust_task_key_t decrypter;
} rustls_connection_ciphers_t;

// Keyed by both the encrypter and decrypter address, like a connection's two BIOs.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, rust_task_key_t);
    __type(value, ssl_pid_connection_info_t);
    __uint(max_entries, MAX_CONCURRENT_TLS_BIOS);
    __uint(pinning, OBI_PIN_INTERNAL);
} rustls_connections SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, pid_connection_info_t);
    __type(value, rustls_connection_ciphers_t);
    __uint(max_entries, MAX_CONCURRENT_TLS_CONNECTIONS);
    __uint(pinning, OBI_PIN_INTERNAL);
} rustls_connection_ciphers SEC(".maps");
