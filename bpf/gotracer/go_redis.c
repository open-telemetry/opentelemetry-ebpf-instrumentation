// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build obi_bpf_ignore

#include <bpfcore/utils.h>
#include <bpfcore/bpf_builtins.h>

#include <common/preempt_guard.h>
#include <common/ringbuf.h>
#include <common/scratch_mem.h>

#include <gotracer/go_common.h>

#include <gotracer/maps/redis.h>

#include <logger/bpf_dbg.h>

#include <gotracer/go_obi_ctx.h>

SCRATCH_MEM_TYPED(req_client, redis_client_req_t);

static __always_inline void release_redis_connection(const redis_client_req_t *req) {
    connection_info_t sorted_conn = req->conn;
    sort_connection_info(&sorted_conn);
    remove_go_handled_connection(&sorted_conn);
}

static __always_inline void setup_request(void *goroutine_addr) {
    redis_client_req_t *req = req_client_mem();

    if (req) {
        bpf_memset(req, 0, sizeof(*req));

        req->type = k_event_type_go_redis;
        req->start_monotime_ns = bpf_ktime_get_ns();

        go_addr_key_t g_key = {};
        go_addr_key_from_id(&g_key, goroutine_addr);

        client_trace_parent(goroutine_addr, &req->tp);

        bpf_map_update_elem(&ongoing_redis_requests, &g_key, req, BPF_ANY);
    }
}

// github.com/redis/go-redis/v9.(*baseClient)._process
// func (c *baseClient) _process(ctx context.Context, cmd Cmder, attempt int) (bool, error) {
SEC("uprobe/redis_process")
int GUARDED_PROG(obi_uprobe_redis_process, struct pt_regs *, ctx) {
    bpf_dbg_printk("=== uprobe/redis_process ===");
    void *goroutine_addr = GOROUTINE_PTR(ctx);
    bpf_dbg_printk("goroutine_addr=%lx", goroutine_addr);

    setup_request(goroutine_addr);

    go_addr_key_t g_key = {};
    go_addr_key_from_id(&g_key, goroutine_addr);
    redis_client_req_t *req = bpf_map_lookup_elem(&ongoing_redis_requests, &g_key);
    if (req) {
        go_obi_ctx__begin(&g_key, k_obi_ctx_redis, &req->tp, go_obi_ctx__stack_off(ctx));
    }

    return 0;
}

SEC("uprobe/redis_process")
int GUARDED_PROG(obi_uprobe_redis_process_ret, struct pt_regs *, ctx) {
    bpf_dbg_printk("=== uprobe/redis_process ===");
    void *goroutine_addr = GOROUTINE_PTR(ctx);
    bpf_dbg_printk("goroutine_addr=%lx", goroutine_addr);
    go_addr_key_t g_key = {};
    go_addr_key_from_id(&g_key, goroutine_addr);

    redis_client_req_t *req = bpf_map_lookup_elem(&ongoing_redis_requests, &g_key);
    if (req) {
        redis_client_req_t *trace = events_ringbuf_reserve(sizeof(redis_client_req_t), 0);
        if (trace) {
            bpf_dbg_printk("Sending redis client go trace");
            __builtin_memcpy(trace, req, sizeof(redis_client_req_t));
            trace->end_monotime_ns = bpf_ktime_get_ns();
            task_pid(&trace->pid);
            bpf_ringbuf_submit(trace, get_flags());
        }
    }

    go_obi_ctx__end(&g_key, k_obi_ctx_redis, req ? &req->tp : NULL);
    bpf_map_delete_elem(&ongoing_redis_requests, &g_key);

    return 0;
}

// github.com/redis/go-redis/v9/internal/pool.(*Conn).WithWriter
// func (cn *Conn) WithWriter(
//	ctx context.Context, timeout time.Duration, fn func(wr *proto.Writer) error,
// ) error
SEC("uprobe/redis_with_writer")
int GUARDED_PROG(obi_uprobe_redis_with_writer, struct pt_regs *, ctx) {
    bpf_dbg_printk("=== uprobe/redis_with_writer ===");
    void *goroutine_addr = GOROUTINE_PTR(ctx);
    void *cn_ptr = GO_PARAM1(ctx);

    off_table_t *ot = get_offsets_table();

    bpf_dbg_printk("goroutine_addr=%lx", goroutine_addr);
    go_addr_key_t g_key = {};
    go_addr_key_from_id(&g_key, goroutine_addr);

    redis_client_req_t *req = bpf_map_lookup_elem(&ongoing_redis_requests, &g_key);

    if (req) {
        void *bw_ptr = 0;

        bpf_probe_read(&bw_ptr,
                       sizeof(void *),
                       cn_ptr + go_offset_of(ot, (go_offset){.v = _redis_conn_bw_pos}));
        bpf_dbg_printk("bw_ptr=%llx", bw_ptr);

        bpf_map_update_elem(&redis_writes, &g_key, &bw_ptr, BPF_ANY);

        if (bw_ptr) {
            void *conn_ptr = 0;
            bpf_probe_read(
                &conn_ptr,
                sizeof(conn_ptr),
                (void *)(bw_ptr + go_offset_of(ot, (go_offset){.v = _io_writer_wr_pos}) + 8));
            bpf_dbg_printk("conn_ptr=%llx", conn_ptr);
            if (conn_ptr && !get_conn_info(conn_ptr, &req->conn)) {
                __builtin_memset(&req->conn, 0, sizeof(connection_info_t));
            }
        }
    }

    return 0;
}

SEC("uprobe/redis_with_writer")
int GUARDED_PROG(obi_uprobe_redis_with_writer_ret, struct pt_regs *, ctx) {
    bpf_dbg_printk("=== uprobe/redis_with_writer ===");
    void *goroutine_addr = GOROUTINE_PTR(ctx);
    off_table_t *ot = get_offsets_table();
    bpf_dbg_printk("goroutine_addr=%lx", goroutine_addr);
    go_addr_key_t g_key = {};
    go_addr_key_from_id(&g_key, goroutine_addr);

    redis_client_req_t *req = bpf_map_lookup_elem(&ongoing_redis_requests, &g_key);

    if (req) {
        void **bw_ptr = bpf_map_lookup_elem(&redis_writes, &g_key);

        if (bw_ptr) {
            void *bw = *bw_ptr;
            if (bw) {
                bpf_dbg_printk("Found bw: %llx", bw);

                const u64 io_writer_buf_ptr_pos =
                    go_offset_of(ot, (go_offset){.v = _io_writer_buf_ptr_pos});

                void *buf = 0;
                bpf_probe_read(&buf, sizeof(void *), bw + io_writer_buf_ptr_pos);
                u64 len = 0;
                bpf_probe_read(&len, sizeof(u64), bw + io_writer_buf_ptr_pos + 8);

                bpf_dbg_printk("buf=%llx, buf=[%s], len=%ld", buf, buf, len);

                if (len > 0) {
                    if (len > k_redis_max_len) {
                        len = k_redis_max_len;
                    }
                    if (bpf_probe_read(&req->buf, len, buf) == 0) {
                        req->buf_len = len;
                    }
                }
            }
        }
        if (GO_PARAM1(ctx)) {
            release_redis_connection(req);
        }
    }
    return 0;
}

// The caller still owns the pooled connection here. _process returns after
// withConn has released it, when another goroutine may already be using it.
SEC("uprobe/redis_with_reader_return")
int GUARDED_PROG(obi_uprobe_redis_with_reader_ret, struct pt_regs *, ctx) {
    go_addr_key_t key = {};
    go_addr_key_from_id(&key, GOROUTINE_PTR(ctx));
    const redis_client_req_t *req = bpf_map_lookup_elem(&ongoing_redis_requests, &key);
    if (req) {
        release_redis_connection(req);
    }
    return 0;
}

SCRATCH_MEM_TYPED(redis_receive, redis_pubsub_req_t);

// ReceiveMessage returns only application messages. The Channel prefetch worker
// calls Receive instead, so it must not produce a span at this boundary.
SEC("uprobe/redis_receive_message")
int GUARDED_PROG(obi_uprobe_redis_receive_message, struct pt_regs *, ctx) {
    redis_pubsub_req_t *req = redis_receive_mem();
    if (!req) {
        return 0;
    }
    bpf_memset(req, 0, sizeof(*req));
    req->type = k_event_type_go_redis_pubsub;
    req->start_monotime_ns = bpf_ktime_get_ns();
    client_trace_parent(GOROUTINE_PTR(ctx), &req->tp);

    go_addr_key_t key = {};
    go_addr_key_from_id(&key, GOROUTINE_PTR(ctx));
    bpf_map_update_elem(&ongoing_redis_receives, &key, req, BPF_ANY);
    return 0;
}

static __always_inline void redis_receive_output(redis_pubsub_req_t *req, const void *message) {
    off_table_t *ot = get_offsets_table();
    const u64 channel_pos = go_offset_of(ot, (go_offset){.v = _redis_message_channel_pos});
    const u64 payload_pos = go_offset_of(ot, (go_offset){.v = _redis_message_payload_pos});
    if (!message || channel_pos == (u64)-1 || payload_pos == (u64)-1) {
        return;
    }

    struct {
        const unsigned char *ptr;
        u64 len;
    } channel = {};
    if (bpf_probe_read_user(&channel, sizeof(channel), message + channel_pos) ||
        channel.len > sizeof(req->channel)) {
        return;
    }
    req->channel_len = channel.len;
    if (channel.len && bpf_probe_read_user(req->channel, channel.len, channel.ptr)) {
        return;
    }
    if (bpf_probe_read_user(&req->body_size,
                            sizeof(req->body_size),
                            message + payload_pos + k_go_string_len_offset)) {
        return;
    }
    req->end_monotime_ns = bpf_ktime_get_ns();
    task_pid(&req->pid);
    events_ringbuf_output(req, sizeof(*req));
}

SEC("uprobe/redis_receive_message_return")
int GUARDED_PROG(obi_uprobe_redis_receive_message_ret, struct pt_regs *, ctx) {
    go_addr_key_t key = {};
    go_addr_key_from_id(&key, GOROUTINE_PTR(ctx));
    redis_pubsub_req_t *req = bpf_map_lookup_elem(&ongoing_redis_receives, &key);
    if (!req) {
        return 0;
    }

    if (!GO_PARAM2(ctx)) {
        redis_receive_output(req, GO_PARAM1(ctx));
    }
    bpf_map_delete_elem(&ongoing_redis_receives, &key);
    return 0;
}
