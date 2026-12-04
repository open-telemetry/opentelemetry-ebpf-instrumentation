// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build obi_bpf_ignore

#include "pid/types/pid_key.h"
#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>
#include <bpfcore/bpf_tracing.h>

#include <common/connection_info.h>
#include <common/common.h>
#include <common/event_defs.h>
#include <common/preempt_guard.h>
#include <common/protocol_defs.h>
#include <common/ringbuf.h>
#include <common/scratch_mem.h>
#include <common/trace_key.h>
#include <common/trace_parent.h>

#include <generictracer/jvm.h>
#include <generictracer/k_tracer_defs.h>
#include <generictracer/maps/java_http1_requests.h>
#include <generictracer/maps/pid_tid_to_conn.h>

#include <logger/bpf_dbg.h>

#include <maps/active_ssl_connections.h>
#include <maps/java_tasks.h>
#include <maps/java_vt_threads.h>
#include <maps/tp_char_buf_mem.h>

#include <pid/pid.h>

#include <shared/obi_ctx.h>

enum { k_ioctl_magic_id = 0x0b10b1 };
enum {
    k_ioctl_java_send = 1,
    k_ioctl_java_recv = 2,
    k_ioctl_java_threads = 3,
    k_ioctl_java_vt_mount = 4,   // virtual thread mounted on this carrier
    k_ioctl_java_vt_unmount = 5, // virtual thread unmounted from this carrier
    k_ioctl_java_runtime_metrics = 6,
    k_ioctl_java_gc_duration = 7,
    k_ioctl_java_http1_parent = 8,
    k_ioctl_java_http1_traceparent = 11,
    k_ioctl_java_http1_traceparent_release = 12,
    k_ioctl_java_custom_span = 9,
};

enum { k_ioctl_invalid_op = 0xff };
// Keep this ceiling aligned with the largest large-buffer capture limit in
// bpf/common/large_buffers.h.
enum { k_ioctl_max_payload_len = 1 << 16 };
enum { k_ioctl_max_custom_span_len = 1 << 14 };

SCRATCH_MEM_SIZED(java_custom_span_event, sizeof(go_auto_span_t) + k_ioctl_max_custom_span_len);

// Reserve and release share the packet layout in JdkHttpClientPropagation:
// opcode | connection | header value offset | traceparent | parent context.
enum {
    k_http1_connection_offset = sizeof(u8),
    k_http1_value_offset_field = k_http1_connection_offset + sizeof(connection_info_t),
    k_http1_traceparent_offset = k_http1_value_offset_field + sizeof(u32),
    k_http1_parent_offset = k_http1_traceparent_offset + TP_MAX_VAL_LENGTH,
    k_http1_request_id_offset = k_http1_parent_offset + sizeof(java_http1_parent_t),
};

SCRATCH_MEM_TYPED(java_http1_request, java_http1_request_data_t);

static __always_inline void java_http1_parent(unsigned char *uarg) {
    if (!g_bpf_java_http1_enabled || !g_bpf_header_propagation || !g_bpf_probe_write_user_enabled) {
        return;
    }
    trace_key_t key = {};
    trace_key_from_pid_tid(&key);
    const tp_info_pid_t *server = find_parent_java_trace(&key, NULL);
    const tp_info_t now = {.ts = bpf_ktime_get_ns()};
    java_http1_parent_t parent = {};
    if (server) {
        // A conflicting or stale server context cannot safely parent this send.
        // Leave capture unacknowledged so Java skips injection for this call.
        if (!server->valid || !valid_trace(server->tp.trace_id) ||
            !valid_span(server->tp.span_id) || !should_be_in_same_transaction(&server->tp, &now)) {
            return;
        }
        bpf_memcpy(parent.trace_id, server->tp.trace_id, sizeof(parent.trace_id));
        bpf_memcpy(parent.span_id, server->tp.span_id, sizeof(parent.span_id));
        parent.flags = server->tp.flags;
        parent.parent_status = parent_kind(server);
    }
    const u8 complete = 0;
    if (bpf_probe_write_user(uarg + 1, &parent, sizeof(parent)) == 0) {
        bpf_probe_write_user(uarg, &complete, sizeof(complete));
    }
}

static __always_inline void java_http1_traceparent(unsigned char *uarg) {
    if (!g_bpf_java_http1_enabled || !g_bpf_header_propagation || !g_bpf_probe_write_user_enabled) {
        return;
    }

    pid_connection_info_t conn = {.pid = pid_from_pid_tgid(bpf_get_current_pid_tgid())};
    if (bpf_probe_read_user(&conn.conn, sizeof(conn.conn), uarg + k_http1_connection_offset) != 0 ||
        is_empty_connection_info(&conn.conn)) {
        return;
    }
    sort_connection_info(&conn.conn);
    java_http1_request_data_t *request = java_http1_request_mem();
    unsigned char *traceparent = tp_char_buf_mem();
    if (!request || !traceparent) {
        return;
    }
    bpf_memset(request, 0, sizeof(*request));
    if (bpf_probe_read_user(&request->value_offset,
                            sizeof(request->value_offset),
                            uarg + k_http1_value_offset_field) != 0) {
        return;
    }
    if (request->value_offset > k_ioctl_max_payload_len - TP_MAX_VAL_LENGTH) {
        return;
    }
    request->conn = conn;
    tp_info_pid_t *tp = &request->tp;
    init_new_trace(&tp->tp);
    java_http1_parent_t parent = {};
    if (bpf_probe_read_user(&parent, sizeof(parent), uarg + k_http1_parent_offset) != 0) {
        return;
    }
    if (valid_trace(parent.trace_id) && parent.parent_status <= k_parent_status_conditional) {
        bpf_memcpy(tp->tp.trace_id, parent.trace_id, sizeof(tp->tp.trace_id));
        bpf_memcpy(tp->tp.parent_id, parent.span_id, sizeof(tp->tp.parent_id));
        tp->tp.flags = parent.flags;
        request->parent_status = parent.parent_status;
    } else {
        bpf_memcpy(parent.trace_id, tp->tp.trace_id, sizeof(parent.trace_id));
        bpf_memcpy(parent.span_id, tp->tp.parent_id, sizeof(parent.span_id));
        parent.flags = tp->tp.flags;
        parent.parent_status = request->parent_status;
    }
    tp->pid = conn.pid;
    tp->valid = 1;
    tp->written = 1;
    tp->req_type = k_event_type_http_client;
    if (!valid_trace(tp->tp.trace_id) || !valid_span(tp->tp.span_id)) {
        return;
    }
    make_tp_string(traceparent, &tp->tp);

    const u64 request_id = java_http1_request_reserve(request);
    if (!request_id) {
        return;
    }
    const u8 complete = 0;
    if (bpf_probe_write_user(uarg + k_http1_request_id_offset, &request_id, sizeof(request_id)) !=
            0 ||
        bpf_probe_write_user(uarg + k_http1_parent_offset, &parent, sizeof(parent)) != 0 ||
        bpf_probe_write_user(uarg + k_http1_traceparent_offset, traceparent, TP_MAX_VAL_LENGTH) !=
            0 ||
        bpf_probe_write_user(uarg, &complete, sizeof(complete)) != 0) {
        java_http1_request_retire(&conn, java_http1_request_lookup(&conn, request_id), request_id);
    }
}

static __always_inline void java_http1_traceparent_release(const unsigned char *uarg) {
    if (!g_bpf_java_http1_enabled) {
        return;
    }
    pid_connection_info_t conn = {.pid = pid_from_pid_tgid(bpf_get_current_pid_tgid())};
    if (bpf_probe_read_user(&conn.conn, sizeof(conn.conn), uarg + k_http1_connection_offset) != 0) {
        return;
    }
    sort_connection_info(&conn.conn);
    u64 request_id = 0;
    if (bpf_probe_read_user(&request_id, sizeof(request_id), uarg + k_http1_request_id_offset) !=
        0) {
        return;
    }
    java_http1_request_t *request = java_http1_request_lookup(&conn, request_id);
    unsigned char *scratch = tp_char_buf_mem();
    if (!request || !scratch) {
        return;
    }
    unsigned char *reserved_traceparent = scratch;
    unsigned char *released_traceparent = scratch + TP_MAX_VAL_LENGTH;
    if (bpf_probe_read_user(
            released_traceparent, TP_MAX_VAL_LENGTH, uarg + k_http1_traceparent_offset) != 0) {
        return;
    }
    make_tp_string(reserved_traceparent, &request->data.tp.tp);
    // A delayed cleanup must not delete a later request on a reused connection.
    if (bpf_memcmp(reserved_traceparent, released_traceparent, TP_MAX_VAL_LENGTH) == 0) {
        java_http1_request_retire(&conn, request, request_id);
    }
}

static __always_inline u8 cmd_to_op(u8 cmd) {
    switch (cmd) {
    case k_ioctl_java_send:
        return TCP_SEND;
    case k_ioctl_java_recv:
        return TCP_RECV;
    default:
        return k_ioctl_invalid_op;
    }
}

SEC("kprobe/sys_ioctl")
// unsigned int fd, unsigned int cmd, void *arg
int BPF_KPROBE_GUARDED(obi_kprobe_sys_ioctl) {
    const u64 id = bpf_get_current_pid_tgid();

    if (!valid_pid(id)) {
        return 0;
    }

    bpf_dbg_printk("=== kprobe/sys_ioctl id=%d ===", id);

    // unwrap the syscall arguments in __ctx
    struct pt_regs *__ctx = (struct pt_regs *)PT_REGS_PARM1(ctx);

    unsigned int fd = 0;
    unsigned int cmd = 0;
    void *arg = 0;

    bpf_probe_read(&fd, sizeof(unsigned int), (void *)&PT_REGS_PARM1(__ctx));
    bpf_probe_read(&cmd, sizeof(unsigned int), (void *)&PT_REGS_PARM2(__ctx));
    bpf_probe_read(&arg, sizeof(void *), (void *)&PT_REGS_PARM3(__ctx));

    // it must be fd == 0 if we are considering this request
    if (fd) {
        return 0;
    }

    // some other IOCTL by the app
    if (cmd != k_ioctl_magic_id) {
        return 0;
    }

    bpf_dbg_printk("data=%llx", arg);

    if (!arg) {
        return 0;
    }

    unsigned char *uarg = arg;

    u8 op_cmd = 0;
    if (bpf_probe_read_user(&op_cmd, sizeof(op_cmd), uarg) != 0) {
        return 0;
    }

    // Control opcodes each handle themselves and return; the data opcodes
    // (send/recv) fall through to the connection/payload path below.
    switch (op_cmd) {
    case k_ioctl_java_custom_span: {
        u32 wire_len = 0;
        if (bpf_probe_read_user(&wire_len, sizeof(wire_len), uarg + 4) != 0) {
            return 0;
        }
        u64 len = wire_len;
        if (len == 0 || len > k_ioctl_max_custom_span_len) {
            return 0;
        }

        go_auto_span_t *event = java_custom_span_event_mem();
        if (!event) {
            return 0;
        }

        bpf_memset(event, 0, offsetof(go_auto_span_t, buf));
        event->type = k_event_type_custom_span;
        event->size = (u32)len;
        task_pid(&event->pid);
        // Keep the bound adjacent to the helper: older verifiers may lose the
        // range across spills/reloads of the wire-format u32.
        bpf_clamp_umax(len, k_ioctl_max_custom_span_len);
        if (bpf_probe_read_user(event->buf, len, uarg + 8) != 0) {
            return 0;
        }

        u64 total_size = offsetof(go_auto_span_t, buf) + len;
        bpf_clamp_umax(total_size, offsetof(go_auto_span_t, buf) + k_ioctl_max_custom_span_len);
        events_ringbuf_output(event, total_size);
        return 0;
    }
    case k_ioctl_java_http1_parent:
        java_http1_parent(uarg);
        return 0;
    case k_ioctl_java_http1_traceparent:
        java_http1_traceparent(uarg);
        return 0;
    case k_ioctl_java_http1_traceparent_release:
        java_http1_traceparent_release(uarg);
        return 0;
    case k_ioctl_java_vt_mount: {
        // The agent reports, on every VirtualThread.mount(), the logical
        // thread id now mounted on this carrier; the current kernel thread
        // IS the carrier.
        u64 vt_id = 0;
        if (bpf_probe_read_user(&vt_id, sizeof(vt_id), uarg + 1) != 0) {
            return 0;
        }

        pid_key_t carrier = {0};
        task_tid(&carrier);

        bpf_dbg_printk("Java VT mount carrier=%d, vt=%lld", carrier.tid, vt_id);
        bpf_map_update_elem(&java_vt_threads, &carrier, &vt_id, BPF_ANY);

        return 0;
    }
    case k_ioctl_java_vt_unmount: {
        // The mounted VT left this carrier: delete the entry so a carrier
        // with no mounted VT is never translated. mount/unmount for a
        // carrier always execute ON that carrier thread, so write and
        // delete are in program order.
        pid_key_t carrier = {0};
        task_tid(&carrier);

        bpf_dbg_printk("Java VT unmount carrier=%d", carrier.tid);
        bpf_map_delete_elem(&java_vt_threads, &carrier);

        return 0;
    }
    case k_ioctl_java_threads: {
        u64 parent_id = 0;
        if (bpf_probe_read_user(&parent_id, sizeof(parent_id), uarg + 1) != 0) {
            return 0;
        }

        pid_key_t child = {0};
        task_tid(&child);
        pid_key_t parent = child;
        const u32 parent_tid = tid_from_pid_tgid(parent_id);
        parent.tid = parent_tid;

        if (parent.tid == child.tid) {
            bpf_dbg_printk("self referencing thread=%d, not recording", child.tid);
            return 0;
        }

        bpf_dbg_printk("Java thread mapping parent=%d, child=%d", parent.tid, child.tid);
        bpf_map_update_elem(&java_tasks, &child, &parent, BPF_ANY);

        // Walk the java_tasks chain to find the parent's server trace and
        // refresh traces_ctx_v1 for this child thread.
        trace_key_t t_key = {.p_key = parent, .extra_id = extra_runtime_id_with_task_id(parent_id)};
        tp_info_pid_t *server_tp = find_parent_java_trace(&t_key, NULL);

        if (server_tp && server_tp->valid) {
            obi_ctx__set(id, &server_tp->tp);
        } else {
            obi_ctx__del(id);
        }

        return 0;
    }
    case k_ioctl_java_runtime_metrics: {
        if (!jvm_runtime_metrics_are_enabled()) {
            return 0;
        }

        struct jvm_runtime_metrics_event *event = events_ringbuf_reserve(sizeof(*event), 0);
        if (!event) {
            return 0;
        }

        bpf_memset(event, 0, sizeof(*event));
        if (bpf_probe_read_user(
                &event->loaded_class_count, k_jvm_runtime_metrics_payload_len, uarg + 1) != 0) {
            bpf_ringbuf_discard(event, 0);
            return 0;
        }

        event->type = k_event_type_jvm_runtime_metrics;
        event->timestamp = bpf_ktime_get_ns();
        event->global_pid = pid_from_pid_tgid(id);
        event->global_tid = tid_from_pid_tgid(id);

        struct task_struct *task = (struct task_struct *)bpf_get_current_task();
        int ns_pid = 0;
        int ns_ppid = 0;
        ns_pid_ppid(task, &ns_pid, &ns_ppid, &event->pid_ns_id);
        event->ns_pid = (u32)ns_pid;
        event->ns_tid = get_task_tid();

        bpf_ringbuf_submit(event, get_flags());
        return 0;
    }
    case k_ioctl_java_gc_duration: {
        if (!jvm_runtime_metrics_are_enabled()) {
            return 0;
        }

        struct jvm_gc_duration_event *event = events_ringbuf_reserve(sizeof(*event), 0);
        if (!event) {
            return 0;
        }

        bpf_memset(event, 0, sizeof(*event));
        if (bpf_probe_read_user(&event->duration_ns, k_jvm_gc_duration_payload_len, uarg + 1) !=
            0) {
            bpf_ringbuf_discard(event, 0);
            return 0;
        }

        event->type = k_event_type_jvm_gc_duration;
        event->timestamp = bpf_ktime_get_ns();
        event->global_pid = pid_from_pid_tgid(id);
        event->global_tid = tid_from_pid_tgid(id);

        struct task_struct *task = (struct task_struct *)bpf_get_current_task();
        int ns_pid = 0;
        int ns_ppid = 0;
        ns_pid_ppid(task, &ns_pid, &ns_ppid, &event->pid_ns_id);
        event->ns_pid = (u32)ns_pid;
        event->ns_tid = get_task_tid();

        bpf_ringbuf_submit(event, get_flags());
        return 0;
    }
    default:
        break;
    }

    const u8 op = cmd_to_op(op_cmd);

    if (op == k_ioctl_invalid_op) {
        bpf_dbg_printk("unknown cmd=%d", op_cmd);
        return 0;
    }

    bpf_dbg_printk("op=%d, cmd=%d", op, op_cmd);

    pid_connection_info_t p_conn = {0};
    if (bpf_probe_read_user(&p_conn.conn, sizeof(p_conn.conn), uarg + 1) != 0) {
        return 0;
    }
    d_print_http_connection_info(&p_conn.conn);
    u16 orig_dport = 0;
    // What we get from Java is correct, unlike the reversed information we
    // get from the kernel probes. So we need to fake the orig_dport to match
    // what the rest of the APIs expect.
    if (op == TCP_RECV) {
        orig_dport = p_conn.conn.s_port;
    } else {
        orig_dport = p_conn.conn.d_port;
    }

    sort_connection_info(&p_conn.conn);
    p_conn.pid = pid_from_pid_tgid(id);

    if (is_empty_connection_info(&p_conn.conn)) {
        ssl_pid_connection_info_t *l = bpf_map_lookup_elem(&pid_tid_to_conn, &id);
        bpf_dbg_printk("lookup for empty connection info: %llx", l);
        if (l) {
            p_conn = l->p_conn;
        }
    }

    u32 len = 0;
    if (bpf_probe_read_user(&len, sizeof(len), uarg + 1 + sizeof(connection_info_t)) != 0) {
        return 0;
    }

    // Bound the parser-visible payload length before we touch the payload
    // pointer or hand it to the shared protocol path.
    u32 max_len = len;
    bpf_clamp_umax(max_len, k_ioctl_max_payload_len);

    bpf_dbg_printk("payload len=%d", max_len);

    if (max_len > 0) {
        unsigned char *buf = uarg + 1 + sizeof(connection_info_t) + sizeof(u32);
        // This path consumes one flat user pointer supplied from Java. The
        // security boundary here is "user memory vs. non-user memory", not
        // full range validation. We therefore verify that the claimed payload
        // starts and ends in user-readable memory before the generic tracer
        // consumes it, while keeping the rest of the generic buffer path
        // unchanged.
        unsigned char first = 0;
        if (bpf_probe_read_user(&first, sizeof(first), buf) != 0) {
            return 0;
        }
        unsigned char last = 0;
        if (bpf_probe_read_user(&last, sizeof(last), buf + max_len - 1) != 0) {
            return 0;
        }

        const u64 zero = 0;
        bpf_map_update_elem(&active_ssl_connections, &p_conn, &zero, BPF_ANY);
        handle_buf_with_connection(ctx, &p_conn, buf, max_len, WITH_SSL, op, orig_dport, 0);
    }

    return 0;
}
