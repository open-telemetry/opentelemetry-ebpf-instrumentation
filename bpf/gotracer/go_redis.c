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

SCRATCH_MEM_TYPED(redis_receive, redis_receive_t);

static __always_inline int redis_receive_start(struct pt_regs *ctx, bool timeout) {

    if (timeout) {
        const u64 delta =
            go_offset_of(get_offsets_table(), (go_offset){.v = _redis_message_type_delta});
        if (delta != (u64)-1) {
            const u64 message_type = PT_REGS_IP(ctx) + delta;
            const u64 pid = pid_from_pid_tgid(bpf_get_current_pid_tgid());
            bpf_map_update_elem(&redis_message_types, &pid, &message_type, BPF_ANY);
        }
    }
    go_addr_key_t key = {};
    go_addr_key_from_id(&key, GOROUTINE_PTR(ctx));
    redis_receive_t *existing = bpf_map_lookup_elem(&ongoing_redis_receives, &key);
    if (existing) {
        u32 depth = existing->depth;
        bpf_clamp_umax(depth, 2);
        const u32 stack_off = go_obi_ctx__stack_off(ctx);
        // Go restarts entry after growing the stack. Keep one frame per call.
        if (stack_off > existing->stack_offs[depth] && depth < 2) {
            depth++;
            existing->depth = depth;
            bpf_clamp_umax(depth, 2);
            existing->stack_offs[depth] = stack_off;
        }
        if (timeout) {
            const u64 delta =
                go_offset_of(get_offsets_table(), (go_offset){.v = _redis_message_type_delta});
            if (delta != (u64)-1) {
                existing->message_type = PT_REGS_IP(ctx) + delta;
            }
        }
        return 0;
    }

    off_table_t *ot = get_offsets_table();
    const u64 msg_ch_pos = go_offset_of(ot, (go_offset){.v = _redis_pubsub_msg_ch_pos});
    const u64 all_ch_pos = go_offset_of(ot, (go_offset){.v = _redis_pubsub_all_ch_pos});
    if (msg_ch_pos == (u64)-1 || all_ch_pos == (u64)-1) {
        return 0;
    }
    void *msg_ch = NULL;
    void *all_ch = NULL;
    const unsigned char *pubsub = GO_PARAM1(ctx);
    if (bpf_probe_read_user(&msg_ch, sizeof(msg_ch), pubsub + msg_ch_pos) ||
        bpf_probe_read_user(&all_ch, sizeof(all_ch), pubsub + all_ch_pos) || msg_ch || all_ch) {
        return 0;
    }

    redis_receive_t *receive = redis_receive_mem();
    if (!receive) {
        return 0;
    }
    bpf_memset(receive, 0, sizeof(*receive));
    receive->stack_offs[0] = go_obi_ctx__stack_off(ctx);
    receive->event.type = k_event_type_go_redis_pubsub;
    receive->event.start_monotime_ns = bpf_ktime_get_ns();
    client_trace_parent(GOROUTINE_PTR(ctx), &receive->event.tp);
    if (timeout) {
        const u64 delta = go_offset_of(ot, (go_offset){.v = _redis_message_type_delta});
        if (delta != (u64)-1) {
            receive->message_type = PT_REGS_IP(ctx) + delta;
        }
    }
    bpf_map_update_elem(&ongoing_redis_receives, &key, receive, BPF_ANY);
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

static __always_inline int redis_receive_end(struct pt_regs *ctx, bool typed_message) {
    go_addr_key_t key = {};
    go_addr_key_from_id(&key, GOROUTINE_PTR(ctx));
    redis_receive_t *receive = bpf_map_lookup_elem(&ongoing_redis_receives, &key);
    if (!receive) {
        return 0;
    }
    if (receive->depth) {
        receive->depth--;
        return 0;
    }
    if (typed_message) {
        if (!GO_PARAM2(ctx)) {
            redis_receive_output(&receive->event, GO_PARAM1(ctx));
        }
    } else if (!GO_PARAM3(ctx) && receive->message_type &&
               (u64)GO_PARAM1(ctx) == receive->message_type) {
        redis_receive_output(&receive->event, GO_PARAM2(ctx));
    }
    bpf_map_delete_elem(&ongoing_redis_receives, &key);
    return 0;
}

SEC("uprobe/redis_receive_message")
int GUARDED_PROG(obi_uprobe_redis_receive_message, struct pt_regs *, ctx) {
    return redis_receive_start(ctx, false);
}

SEC("uprobe/redis_receive_message_return")
int GUARDED_PROG(obi_uprobe_redis_receive_message_ret, struct pt_regs *, ctx) {
    return redis_receive_end(ctx, true);
}

SEC("uprobe/redis_receive")
int GUARDED_PROG(obi_uprobe_redis_receive, struct pt_regs *, ctx) {
    return redis_receive_start(ctx, false);
}

SEC("uprobe/redis_receive_timeout")
int GUARDED_PROG(obi_uprobe_redis_receive_timeout, struct pt_regs *, ctx) {
    return redis_receive_start(ctx, true);
}

SEC("uprobe/redis_receive_return")
int GUARDED_PROG(obi_uprobe_redis_receive_ret, struct pt_regs *, ctx) {
    return redis_receive_end(ctx, false);
}

static __always_inline redis_go_pointer_t redis_save_pointer(struct pt_regs *ctx, const void *ptr) {
    redis_go_pointer_t saved = {.addr = (u64)ptr};
    struct {
        u64 lo;
        u64 hi;
    } stack = {};
    if (!bpf_probe_read_user(&stack, sizeof(stack), GOROUTINE_PTR(ctx)) && saved.addr >= stack.lo &&
        saved.addr < stack.hi) {
        saved.stack_off = stack.hi - saved.addr;
    }
    return saved;
}

static __always_inline void *redis_load_pointer(struct pt_regs *ctx,
                                                const redis_go_pointer_t *saved) {
    if (!saved->stack_off) {
        return (void *)saved->addr;
    }
    u64 hi = 0;
    if (bpf_probe_read_user(&hi, sizeof(hi), GOROUTINE_PTR(ctx) + k_g_stack_hi_off)) {
        return NULL;
    }
    return (void *)(hi - saved->stack_off);
}

static __always_inline int redis_register_channel(struct pt_regs *ctx, u8 interface_element) {
    const void *channel = GO_PARAM1(ctx);
    if (channel) {
        go_addr_key_t key = {};
        go_addr_key_from_id(&key, (void *)channel);
        bpf_map_update_elem(&redis_channels, &key, &interface_element, BPF_ANY);
    }
    return 0;
}

SEC("uprobe/redis_message_channel_return")
int GUARDED_PROG(obi_uprobe_redis_message_channel_ret, struct pt_regs *, ctx) {
    return redis_register_channel(ctx, false);
}

SEC("uprobe/redis_all_channel_return")
int GUARDED_PROG(obi_uprobe_redis_all_channel_ret, struct pt_regs *, ctx) {
    return redis_register_channel(ctx, true);
}

// Closing a buffered channel still permits draining it. Invalidate its old
// registration on allocation, when the runtime can reuse the hchan address.
SEC("uprobe/redis_makechan_return")
int GUARDED_PROG(obi_uprobe_redis_makechan_ret, struct pt_regs *, ctx) {
    go_addr_key_t key = {};
    go_addr_key_from_id(&key, GO_PARAM1(ctx));
    bpf_map_delete_elem(&redis_channels, &key);
    return 0;
}

static __always_inline void
redis_channel_output(struct pt_regs *ctx, u64 start, const void *channel, const void *element) {
    if (!element) {
        return;
    }
    go_addr_key_t key = {};
    go_addr_key_from_id(&key, (void *)channel);
    const u8 *interface_element = bpf_map_lookup_elem(&redis_channels, &key);
    if (!interface_element) {
        return;
    }
    const void *message = NULL;
    if (*interface_element) {
        struct {
            u64 type;
            void *message;
        } value = {};
        const u64 pid = pid_from_pid_tgid(bpf_get_current_pid_tgid());
        const u64 *expected = bpf_map_lookup_elem(&redis_message_types, &pid);
        if (!expected || bpf_probe_read_user(&value, sizeof(value), element) ||
            value.type != *expected) {
            return;
        }
        message = value.message;
    } else if (bpf_probe_read_user(&message, sizeof(message), element)) {
        return;
    }
    redis_receive_t *receive = redis_receive_mem();
    if (!receive) {
        return;
    }
    bpf_memset(receive, 0, sizeof(*receive));
    receive->event.type = k_event_type_go_redis_pubsub;
    receive->event.start_monotime_ns = start;
    client_trace_parent(GOROUTINE_PTR(ctx), &receive->event.tp);
    redis_receive_output(&receive->event, message);
}

SEC("uprobe/redis_chanrecv")
int GUARDED_PROG(obi_uprobe_redis_chanrecv, struct pt_regs *, ctx) {
    go_addr_key_t channel_key = {};
    go_addr_key_from_id(&channel_key, GO_PARAM1(ctx));
    if (!bpf_map_lookup_elem(&redis_channels, &channel_key)) {
        return 0;
    }
    redis_channel_receive_t receive = {
        .start = bpf_ktime_get_ns(),
        .channel = (u64)GO_PARAM1(ctx),
        .element = redis_save_pointer(ctx, GO_PARAM2(ctx)),
    };
    go_addr_key_t key = {};
    go_addr_key_from_id(&key, GOROUTINE_PTR(ctx));
    bpf_map_update_elem(&redis_channel_receives, &key, &receive, BPF_ANY);
    return 0;
}

SEC("uprobe/redis_chanrecv_return")
int GUARDED_PROG(obi_uprobe_redis_chanrecv_ret, struct pt_regs *, ctx) {
    go_addr_key_t key = {};
    go_addr_key_from_id(&key, GOROUTINE_PTR(ctx));
    const redis_channel_receive_t *receive = bpf_map_lookup_elem(&redis_channel_receives, &key);
    // chanrecv returns (selected, received); a closed or empty channel is not a message.
    if (receive && GO_PARAM1(ctx) && GO_PARAM2(ctx)) {
        redis_channel_output(ctx,
                             receive->start,
                             (void *)receive->channel,
                             redis_load_pointer(ctx, &receive->element));
    }
    bpf_map_delete_elem(&redis_channel_receives, &key);
    return 0;
}

SEC("uprobe/redis_selectgo")
int GUARDED_PROG(obi_uprobe_redis_selectgo, struct pt_regs *, ctx) {
    redis_channel_receive_t receive = {
        .start = bpf_ktime_get_ns(),
        .element = redis_save_pointer(ctx, GO_PARAM1(ctx)),
        .sends = (u64)GO_PARAM4(ctx),
        .cases = (u64)GO_PARAM4(ctx) + (u64)GO_PARAM5(ctx),
    };
    go_addr_key_t key = {};
    go_addr_key_from_id(&key, GOROUTINE_PTR(ctx));
    bpf_map_update_elem(&redis_selects, &key, &receive, BPF_ANY);
    return 0;
}

SEC("uprobe/redis_selectgo_return")
int GUARDED_PROG(obi_uprobe_redis_selectgo_ret, struct pt_regs *, ctx) {
    go_addr_key_t key = {};
    go_addr_key_from_id(&key, GOROUTINE_PTR(ctx));
    const redis_channel_receive_t *receive = bpf_map_lookup_elem(&redis_selects, &key);
    const u64 chosen = (u64)GO_PARAM1(ctx);
    if (receive && GO_PARAM2(ctx) && chosen >= receive->sends && chosen < receive->cases &&
        chosen < k_go_select_max_cases) {
        // runtime.scase is the compiler/runtime ABI pair (channel, element).
        struct {
            void *channel;
            void *element;
        } selected = {};
        const unsigned char *cases = redis_load_pointer(ctx, &receive->element);
        if (cases &&
            !bpf_probe_read_user(&selected, sizeof(selected), cases + chosen * sizeof(selected))) {
            redis_channel_output(ctx, receive->start, selected.channel, selected.element);
        }
    }
    bpf_map_delete_elem(&redis_selects, &key);
    return 0;
}
