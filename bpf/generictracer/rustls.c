// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build obi_bpf_ignore

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>
#include <bpfcore/bpf_tracing.h>

#include <common/algorithm.h>
#include <common/preempt_guard.h>
#include <common/rust_abi.h>
#include <common/rustls.h>
#include <generictracer/ssl_defs.h>

enum { k_rustls_max_buffer_len = 1 << 20 };

typedef struct rustls_process_args {
    u64 common;
    ssl_pid_connection_info_t connection;
} rustls_process_args_t;

typedef struct rustls_buffer {
    u64 common;
    u64 data;
    u64 len;
    u8 vectors;
    u8 read;
    u8 _pad[6];
} rustls_buffer_t;

typedef struct rustls_reader_args {
    u64 output;
    u64 buffer;
} rustls_reader_args_t;

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, u64);
    __type(value, rustls_process_args_t);
    __uint(max_entries, MAX_CONCURRENT_REQUESTS);
    __uint(pinning, OBI_PIN_INTERNAL);
} rustls_process_args SEC(".maps");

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
    __type(key, u64);
    __type(value, rustls_reader_args_t);
    __uint(max_entries, MAX_CONCURRENT_REQUESTS);
    __uint(pinning, OBI_PIN_INTERNAL);
} rustls_reader_args SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, rust_task_key_t);
    __type(value, rustls_buffer_t);
    __uint(max_entries, MAX_CONCURRENT_TLS_CONNECTIONS);
    __uint(pinning, OBI_PIN_INTERNAL);
} rustls_read_buffers SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, u64);
    __type(value, rustls_buffer_t);
    __uint(max_entries, MAX_CONCURRENT_REQUESTS);
    __uint(pinning, OBI_PIN_INTERNAL);
} rustls_plain_args SEC(".maps");

SCRATCH_MEM_TYPED(rustls_process, rustls_process_args_t)
SCRATCH_MEM_TYPED(rustls_flush, rustls_flush_t)

static __always_inline const rustls_config_t *rustls_enabled_config(u64 id) {
    const rustls_config_t *config = rustls_config(id);
    if (config && config->enabled && rust_process_instrumented(id) && valid_pid(id)) {
        return config;
    }

    return NULL;
}

static __always_inline u32 rustls_accepted_len(u64 requested, u64 available) {
    return min(requested, min(available, (u64)__INT_MAX__));
}

/**

The code is conceptually similar to how we handle OpenSSL correlation. We don't do encrypted
partial payload matching like we do in Java. Essentially, what in OpenSSL is the SSL* we here
use instead the Rustls CommonState and remember through similar tricks to OpenSSL the:

(PID, encrypter object address) -> TCP connection metadata
(PID, decrypter object address) -> TCP connection metadata

Once we have the encrypter/decrypter matched to the connection we can correlate the plaintext
to the connection and ship the buffers through the common path to be processed.

There are multiple probes in here doing the same thing, this is by design because of Rust
inlining decisions.
*/

// Fetches the key address which is our unique identifier we use to determine which socket owns
// this Rustls connection. It conceptually matches to *(u64 *)(CommonState + cipher_field_offset)
static __always_inline bool rustls_anchor(u64 id, u64 common, u32 offset, rust_task_key_t *key) {
    *key = (rust_task_key_t){.pid = obi_pid(id)};
    if (!rust_process_instrumented(id)) {
        return false;
    }

    if (!common) {
        return false;
    }

    if (!offset) {
        return false;
    }

    const void *pointer_field = (const void *)(common + offset);
    const long read_result = bpf_probe_read_user(&key->addr, sizeof(key->addr), pointer_field);
    if (read_result != 0) {
        return false;
    }

    return key->addr > k_rust_low_address_limit;
}

static __always_inline ssl_pid_connection_info_t *
rustls_lookup_anchor(u64 id, u64 common, u32 offset) {
    rust_task_key_t key = {};
    if (!rustls_anchor(id, common, offset, &key)) {
        return NULL;
    }

    return bpf_map_lookup_elem(&rustls_connections, &key);
}

// Finds the connection info associated with a Rustls CommonState.
static __always_inline ssl_pid_connection_info_t *rustls_connection(u64 id, u64 common) {
    const rustls_config_t *config = rustls_config(id);
    if (!config) {
        return NULL;
    }

    ssl_pid_connection_info_t *connection = rustls_lookup_anchor(id, common, config->tls_encrypter);
    if (connection) {
        return connection;
    }

    connection = rustls_lookup_anchor(id, common, config->tls_decrypter);
    if (connection) {
        bpf_dbg_printk("decrypt fallback common=%llx", common);
        return connection;
    }

    bpf_dbg_printk("connection missing common=%llx", common);
    return NULL;
}

static __always_inline void
rustls_bind_anchor(u64 id, u64 common, u32 offset, const ssl_pid_connection_info_t *connection) {
    rust_task_key_t key = {};
    if (!rustls_anchor(id, common, offset, &key)) {
        return;
    }

    const long result = bpf_map_update_elem(&rustls_connections, &key, connection, BPF_ANY);
    bpf_dbg_printk("bind key=%llx, err=%ld", key.addr, result);
    bpf_map_update_elem(&active_ssl_connections, &connection->p_conn, &key.addr, BPF_ANY);
}

// Associates a connection info with both the encrypt and decrypt Rustls cipher objects.
static __always_inline void
rustls_bind_connection(u64 id, u64 common, const ssl_pid_connection_info_t *connection) {
    const rustls_config_t *config = rustls_config(id);
    if (!config) {
        return;
    }

    rustls_bind_anchor(id, common, config->tls_encrypter, connection);
    rustls_bind_anchor(id, common, config->tls_decrypter, connection);
}

// We setup metadata so the generic tracer can help us associate the socket information.
// While this entry exists, the generic tcp_sendmsg probe calls rustls_save_send() to record the socket being written.
static __always_inline void rustls_flush_entry(u64 id, u64 common) {
    bpf_map_delete_elem(&rustls_flushes, &id);
    rustls_flush_t *flush = rustls_flush_mem();

    if (flush && rustls_enabled_config(id)) {
        __builtin_memset(flush, 0, sizeof(*flush));
        flush->common = common;

        bpf_dbg_printk("flush enter common=%llx", common);
        bpf_map_update_elem(&rustls_flushes, &id, flush, BPF_ANY);
    }
}

// Marks a synchronous write_tls scope so generic socket-send probes can record
// the connection used to flush this Rustls state.
SEC("uprobe/rust:rustls_flush")
int GUARDED_PROG(obi_rustls_flush, struct pt_regs *, ctx) {
    rustls_flush_entry(bpf_get_current_pid_tgid(), PT_REGS_PARM1(ctx));
    return 0;
}

// ConnectionCommon::write_tls receives the enclosing connection, unlike
// CommonState::write_tls in Rustls 0.20.
SEC("uprobe/rust:rustls_flush_connection")
int GUARDED_PROG(obi_rustls_flush_connection, struct pt_regs *, ctx) {
    const u64 id = bpf_get_current_pid_tgid();
    const rustls_config_t *config = rustls_config(id);

    if (config) {
        rustls_flush_entry(id, PT_REGS_PARM1(ctx) + config->tls_common);
    }

    return 0;
}

// Covers inlined write_tls calls through ChunkVecBuffer::write_to. Recovers the
// CommonState from the TLS buffer before tracking socket sends.
SEC("uprobe/rust:rustls_flush_buffer")
int GUARDED_PROG(obi_rustls_flush_buffer, struct pt_regs *, ctx) {
    const u64 id = bpf_get_current_pid_tgid();
    const rustls_config_t *config = rustls_config(id);

    if (config && config->tls_sendable) {
        rustls_flush_entry(id, PT_REGS_PARM1(ctx) - config->tls_sendable);
    }

    return 0;
}

// Shared return hook for all flush entries: binds the socket observed during the
// flush to the current cipher objects, then discards the per-thread flush scope.
SEC("uretprobe/rust:rustls_flush")
int GUARDED_PROG(obi_rustls_flush_ret, struct pt_regs *, ctx) {
    (void)ctx;
    const u64 id = bpf_get_current_pid_tgid();
    const rustls_flush_t *flush = bpf_map_lookup_elem(&rustls_flushes, &id);

    // Only socket I/O performed inside this synchronous write_tls call can bind it.
    if (flush && rust_process_instrumented(id) && flush->connection.orig_dport) {
        bpf_dbg_printk(
            "flush bind common=%llx, port=%u", flush->common, flush->connection.orig_dport);
        rustls_bind_connection(id, flush->common, &flush->connection);
    } else if (flush) {
        bpf_dbg_printk("flush unbound common=%llx", flush->common);
    }

    bpf_map_delete_elem(&rustls_flushes, &id);
    return 0;
}

// It tries to match a Rustls deframer against an earlier encrypted socket read.
// After all the sanity checks we calculate the buffer end, which is the buffer ptr + used length.
// The generic socket-receive path previously stored the connection in rustls_reads
// under the same buffer end address key. An exact match therefore identifies the socket that supplied
// the encrypted bytes.
static __always_inline ssl_pid_connection_info_t *rustls_read_connection(u64 id, u64 deframer) {
    const rustls_config_t *config = rustls_config(id);
    if (!config) {
        bpf_dbg_printk("deframer config missing");
        return NULL;
    }

    u64 pointer = 0;
    const long pointer_read_result = bpf_probe_read_user(
        &pointer, sizeof(pointer), (void *)(deframer + config->tls_deframer_pointer));
    if (pointer_read_result != 0) {
        bpf_dbg_printk("deframer pointer unavailable addr=%llx", deframer);
        return NULL;
    }

    u64 used = 0;
    const long used_read_result =
        bpf_probe_read_user(&used, sizeof(used), (void *)(deframer + config->tls_deframer_used));
    if (used_read_result != 0) {
        bpf_dbg_printk("deframer length unavailable addr=%llx", deframer);
        return NULL;
    }

    if (used == 0) {
        bpf_dbg_printk("deframer empty addr=%llx", deframer);
        return NULL;
    }

    if (used > k_rustls_max_buffer_len) {
        bpf_dbg_printk("deframer too large used=%llu", used);
        return NULL;
    }

    const u64 buffer_end = pointer + used;
    if (buffer_end < pointer) {
        bpf_dbg_printk("deframer overflow ptr=%llx, used=%llu", pointer, used);
        return NULL;
    }

    const rust_task_key_t key = {.pid = obi_pid(id), .addr = buffer_end};
    bpf_dbg_printk("deframer lookup end=%llx, used=%llu", key.addr, used);

    return bpf_map_lookup_elem(&rustls_reads, &key);
}

// This starts tracking a process_new_packets call. Older Rustls versions generally depend on bindings
// established by handshake writes, but newer versions can also recover the association from received encrypted data.
static __always_inline void rustls_process_entry(u64 id, u64 object, u64 deframer) {
    bpf_map_delete_elem(&rustls_process_args, &id);
    const rustls_config_t *config = rustls_enabled_config(id);
    rustls_process_args_t *args = rustls_process_mem();
    if (!config || !args) {
        return;
    }

    args->common = object + config->tls_common;
    bpf_dbg_printk("process common=%llx", args->common);

    // Only ConnectionCore in 0.22.1+ receives the deframer as an argument. Older Rustls
    // embeds it at a feature-dependent offset, so it and the ConnectionCommon wrapper
    // rely on the cipher binding that handshake writes establish.
    ssl_pid_connection_info_t *connection = NULL;
    if (config->tls_external_deframer && deframer) {
        connection = rustls_read_connection(id, deframer);
    }

    if (!connection) {
        connection = rustls_connection(id, args->common);
    }

    if (connection) {
        args->connection = *connection;
        bpf_dbg_printk(
            "process matched common=%llx, port=%u", args->common, connection->orig_dport);
        bpf_map_update_elem(&rustls_process_args, &id, args, BPF_ANY);
    } else {
        bpf_dbg_printk("process connection missing common=%llx", args->common);
    }
}

// At ConnectionCore::process_new_packets entry, we match the encrypted deframer bytes to a
// socket read or we reuse the existing cipher binding. Here we save that connection for the
// return hook.
SEC("uprobe/rust:rustls_process")
int GUARDED_PROG(obi_rustls_process, struct pt_regs *, ctx) {
    rustls_process_entry(bpf_get_current_pid_tgid(), rust_sret_arg1(ctx), rust_sret_arg2(ctx));
    return 0;
}

// ConnectionCommon::process_new_packets takes no deframer argument, so this entry
// reuses only the existing cipher binding.
SEC("uprobe/rust:rustls_process_legacy")
int GUARDED_PROG(obi_rustls_process_legacy, struct pt_regs *, ctx) {
    rustls_process_entry(bpf_get_current_pid_tgid(), rust_sret_arg1(ctx), 0);
    return 0;
}

// After client or server packet processing, we bind the saved socket to the cipher
// objects. Typically handshake processing and key updates can replace them.
SEC("uretprobe/rust:rustls_process")
int GUARDED_PROG(obi_rustls_process_ret, struct pt_regs *, ctx) {
    (void)ctx;
    const u64 id = bpf_get_current_pid_tgid();
    const rustls_process_args_t *args = bpf_map_lookup_elem(&rustls_process_args, &id);

    if (args && rust_process_instrumented(id)) {
        rustls_bind_connection(id, args->common, &args->connection);
    } else if (args) {
        bpf_dbg_printk("process disabled common=%llx", args->common);
    }

    bpf_map_delete_elem(&rustls_process_args, &id);
    return 0;
}

// Starts the peek/consume capture path used by tokio-rustls. We save the Reader's
// plaintext-buffer identity and hidden result pointer for the returned slice,
// and finish any delayed HTTP request before the next read.
SEC("uprobe/rust:rustls_first_chunk")
int GUARDED_PROG(obi_rustls_first_chunk, struct pt_regs *, ctx) {
    const u64 id = bpf_get_current_pid_tgid();
    const rustls_config_t *config = rustls_enabled_config(id);

    if (!config) {
        return 0;
    }

    rustls_reader_args_t args = {.output = rust_sret(ctx)};
    if (bpf_probe_read_user(&args.buffer,
                            sizeof(args.buffer),
                            (void *)(rust_sret_arg1(ctx) + config->reader_buffer)) != 0) {
        bpf_dbg_printk("reader buffer unavailable reader=%llx", rust_sret_arg1(ctx));
        return 0;
    }

    ssl_pid_connection_info_t *connection =
        rustls_connection(id, args.buffer - config->tls_plaintext);
    if (connection) {
        finish_possible_delayed_tls_http_request(&connection->p_conn);
        bpf_map_update_elem(&rustls_reader_args, &id, &args, BPF_ANY);
    }

    return 0;
}

// This helper runs after Reader::into_first_chunk() returns. This Rust method exposes the currently
// available decrypted bytes as a slice, but does not remove them from Rustls internal buffer.
static __always_inline void
rustls_save_peeked_buffer(u64 id, const rustls_reader_args_t *args, const rustls_config_t *config) {
    rustls_buffer_t buffer = {.common = args->buffer - config->tls_plaintext};

    const long data_read_result =
        bpf_probe_read_user(&buffer.data, sizeof(buffer.data), (void *)args->output);
    if (data_read_result != 0) {
        bpf_dbg_printk("peek data unavailable output=%llx", args->output);
        return;
    }

    const long length_read_result = bpf_probe_read_user(
        &buffer.len, sizeof(buffer.len), (void *)(args->output + sizeof(buffer.data)));
    if (length_read_result != 0) {
        bpf_dbg_printk("peek length unavailable output=%llx", args->output);
        return;
    }

    if (buffer.data <= k_rust_low_address_limit) {
        bpf_dbg_printk("peek invalid data=%llx", buffer.data);
        return;
    }

    if (buffer.len == 0) {
        bpf_dbg_printk("peek empty common=%llx", buffer.common);
        return;
    }

    if (buffer.len > k_rustls_max_buffer_len) {
        bpf_dbg_printk("peek too large len=%llu", buffer.len);
        return;
    }

    const rust_task_key_t key = {.pid = obi_pid(id), .addr = args->buffer};
    bpf_dbg_printk("peek common=%llx, len=%llu", buffer.common, buffer.len);
    bpf_map_update_elem(&rustls_read_buffers, &key, &buffer, BPF_ANY);
}

// Retains the slice returned by Reader::into_first_chunk. The capture waits for
// consume_first_chunk, so peeking alone does not emit plaintext multiple times.
SEC("uretprobe/rust:rustls_first_chunk")
int GUARDED_PROG(obi_rustls_first_chunk_ret, struct pt_regs *, ctx) {
    (void)ctx;
    const u64 id = bpf_get_current_pid_tgid();
    const rustls_reader_args_t *args = bpf_map_lookup_elem(&rustls_reader_args, &id);
    const rustls_config_t *config = rustls_config(id);

    if (args && config && rust_process_instrumented(id)) {
        rustls_save_peeked_buffer(id, args, config);
    }

    bpf_map_delete_elem(&rustls_reader_args, &id);
    return 0;
}

// Feeds the consumed portion of the saved peeked slice to the generic TLS parser
// and advances the slice so partial consumes do not replay the same plaintext.
static __always_inline int rustls_consume(struct pt_regs *ctx, u64 address, u64 consumed) {
    const u64 id = bpf_get_current_pid_tgid();
    const rust_task_key_t key = {.pid = obi_pid(id), .addr = address};
    rustls_buffer_t *buffer = bpf_map_lookup_elem(&rustls_read_buffers, &key);

    if (!buffer) {
        if (rust_process_instrumented(id)) {
            bpf_dbg_printk("consume buffer missing addr=%llx", key.addr);
        }
        return 0;
    }

    ssl_pid_connection_info_t *connection = rustls_connection(id, buffer->common);
    if (!connection) {
        return 0;
    }

    const u64 data = buffer->data;
    const u32 amount = rustls_accepted_len(consumed, buffer->len);
    buffer->data += amount;
    buffer->len -= amount;
    bpf_dbg_printk("consume common=%llx, bytes=%u", buffer->common, amount);
    handle_buf_with_connection(ctx,
                               &connection->p_conn,
                               (void *)data,
                               amount,
                               WITH_SSL,
                               TCP_RECV,
                               connection->orig_dport,
                               0);
    return 0;
}

SEC("uprobe/rust:rustls_consume")
int GUARDED_PROG(obi_rustls_consume, struct pt_regs *, ctx) {
    return rustls_consume(ctx, PT_REGS_PARM1(ctx), PT_REGS_PARM2(ctx));
}

// Reader::consume remains available when ChunkVecBuffer::consume_first_chunk is inlined.
SEC("uprobe/rust:rustls_reader_consume")
int GUARDED_PROG(obi_rustls_reader_consume, struct pt_regs *, ctx) {
    const u64 id = bpf_get_current_pid_tgid();
    const rustls_config_t *config = rustls_enabled_config(id);
    u64 buffer = 0;
    if (config && bpf_probe_read_user(&buffer,
                                      sizeof(buffer),
                                      (void *)(PT_REGS_PARM1(ctx) + config->reader_buffer)) == 0) {
        return rustls_consume(ctx, buffer, PT_REGS_PARM2(ctx));
    }
    return 0;
}

// It saves the destination buffer and capacity before Rustls copies plaintext into it.
// It also removes any saved peek state for the same buffer, preventing stale peek data from being consumed later.
static __always_inline void rustls_read_entry(u64 id, u64 address, u64 data, u64 len) {
    bpf_map_delete_elem(&rustls_plain_args, &id);
    const rustls_config_t *config = rustls_enabled_config(id);
    if (!config) {
        return;
    }

    const rust_task_key_t key = {.pid = obi_pid(id), .addr = address};
    bpf_map_delete_elem(&rustls_read_buffers, &key);
    const rustls_buffer_t args = {
        .common = key.addr - config->tls_plaintext, .data = data, .len = len, .read = true};

    ssl_pid_connection_info_t *connection = rustls_connection(id, args.common);
    if (connection) {
        bpf_dbg_printk("read enter common=%llx, len=%llu", args.common, args.len);
        finish_possible_delayed_tls_http_request(&connection->p_conn);
        bpf_map_update_elem(&rustls_plain_args, &id, &args, BPF_ANY);
    }
}

// Saves ChunkVecBuffer::read's destination before plaintext is copied into it.
// The return hook captures only the bytes actually read, covering the copying
// read path alongside the peek/consume path.
SEC("uprobe/rust:rustls_read")
int GUARDED_PROG(obi_rustls_read, struct pt_regs *, ctx) {
    rustls_read_entry(
        bpf_get_current_pid_tgid(), PT_REGS_PARM1(ctx), PT_REGS_PARM2(ctx), PT_REGS_PARM3(ctx));
    return 0;
}

// Covers binaries that inline ChunkVecBuffer::read through Reader::read. Resolves
// the Reader's plaintext buffer and saves its destination for the shared return hook.
SEC("uprobe/rust:rustls_reader_read")
int GUARDED_PROG(obi_rustls_reader_read, struct pt_regs *, ctx) {
    const u64 id = bpf_get_current_pid_tgid();
    const rustls_config_t *config = rustls_config(id);
    u64 buffer = 0;
    if (config && bpf_probe_read_user(&buffer,
                                      sizeof(buffer),
                                      (void *)(PT_REGS_PARM1(ctx) + config->reader_buffer)) == 0) {
        rustls_read_entry(id, buffer, PT_REGS_PARM2(ctx), PT_REGS_PARM3(ctx));
    }
    return 0;
}

// It records the enclosing CommonState, plaintext address, length, and whether the address refers to an
// IoSlice array. The actual capture waits until return so OBI can report only bytes Rustls accepted.
static __always_inline void
rustls_plain_entry(u64 id, u64 object, u64 data, u64 len, bool vectors) {
    const rustls_config_t *config = rustls_enabled_config(id);
    if (config) {
        const rustls_buffer_t args = {
            .common = object + config->tls_common, .data = data, .len = len, .vectors = vectors};
        bpf_dbg_printk("write enter common=%llx, len=%llu, vec=%u", args.common, len, vectors);
        bpf_map_update_elem(&rustls_plain_args, &id, &args, BPF_ANY);
    }
}

// Saves the scalar plaintext slice passed to PlaintextSink::write before encryption.
// The return hook limits capture to the bytes accepted by Rustls.
SEC("uprobe/rust:rustls_write")
int GUARDED_PROG(obi_rustls_write, struct pt_regs *, ctx) {
    rustls_plain_entry(bpf_get_current_pid_tgid(),
                       PT_REGS_PARM1(ctx),
                       PT_REGS_PARM2(ctx),
                       PT_REGS_PARM3(ctx),
                       false);
    return 0;
}

// Saves PlaintextSink::write_vectored's IoSlice array and count. The shared return
// hook gathers the accepted prefix using the generic tracer bounded iovec copy.
SEC("uprobe/rust:rustls_write_vectored")
int GUARDED_PROG(obi_rustls_write_vectored, struct pt_regs *, ctx) {
    rustls_plain_entry(bpf_get_current_pid_tgid(),
                       PT_REGS_PARM1(ctx),
                       PT_REGS_PARM2(ctx),
                       PT_REGS_PARM3(ctx),
                       true);
    return 0;
}

static __always_inline u32 rustls_copy_vectors(u64 address, u64 count, u64 written) {
    unsigned char *data = iovec_memory();
    if (!data) {
        return 0;
    }

    iovec_iter_ctx vectors = {.iter_type = bpf_core_enum_value(enum iter_type, ITER_IOVEC),
                              .iov = (void *)address,
                              .nr_segs = count};

    return read_iovec_ctx_memory(&vectors, data, min(written, (u64)k_iovec_max_len), true);
}

// Shared return for scalar and vectored writes and for both read paths: submit only the
// bytes Rustls accepted or copied to the generic protocol parser and clear the saved call state.
SEC("uretprobe/rust:rustls_plain")
int GUARDED_PROG(obi_rustls_plain_ret, struct pt_regs *, ctx) {
    const u64 id = bpf_get_current_pid_tgid();
    const rustls_buffer_t *saved = bpf_map_lookup_elem(&rustls_plain_args, &id);
    if (!saved) {
        return 0;
    }

    const rustls_buffer_t args = *saved;
    bpf_map_delete_elem(&rustls_plain_args, &id);
    if (!rust_process_instrumented(id) || PT_REGS_RC(ctx)) {
        bpf_dbg_printk("IO skipped result=%llx", PT_REGS_RC(ctx));
        return 0;
    }

    ssl_pid_connection_info_t *connection = rustls_connection(id, args.common);
    if (!connection) {
        return 0;
    }

    u64 data = args.data;
    u32 amount = rustls_accepted_len(rust_return_word2(ctx), args.len);
    if (args.vectors) {
        data = (u64)iovec_memory();
        if (!data) {
            return 0;
        }
        amount = rustls_copy_vectors(args.data, args.len, rust_return_word2(ctx));
    }

    bpf_dbg_printk("common=%llx, bytes=%u, read=%u", args.common, amount, args.read);
    handle_buf_with_connection(ctx,
                               &connection->p_conn,
                               (void *)data,
                               amount,
                               WITH_SSL,
                               args.read ? TCP_RECV : TCP_SEND,
                               connection->orig_dport,
                               0);
    return 0;
}
