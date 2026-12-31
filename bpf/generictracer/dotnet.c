// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build obi_bpf_ignore

#define OBI_DOTNET_CONTEXT 1

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_builtins.h>
#include <bpfcore/bpf_helpers.h>
#include <bpfcore/bpf_tracing.h>
#include <bpfcore/utils.h>

#include <common/dotnet_context.h>
#include <common/event_defs.h>
#include <common/preempt_guard.h>
#include <common/scratch_mem.h>
#include <common/trace_helpers.h>

#include <maps/dotnet_context.h>
#include <pid/valid_pid.h>

typedef struct dotnet_descriptor {
    u64 pointer;
    u32 size;
    u32 reserved;
} dotnet_descriptor_t;

typedef struct dotnet_projection {
    u16 count;
    u16 trace_key[8];
    u16 trace_id[33];
    u16 span_key[7];
    u16 span_id[17];
    u16 parent_key[13];
    u16 parent_id[17];
    u16 id_key[3];
    u16 id[56];
} dotnet_projection_t;

SCRATCH_MEM_TYPED(dotnet_projection, dotnet_projection_t)

static __always_inline bool dotnet_decode_hex(unsigned char *out, const u16 *in, u32 bytes) {
    for (u32 i = 0; i < bytes && i < TRACE_ID_SIZE_BYTES; i++) {
        const u16 a = in[2 * i];
        const u16 b = in[2 * i + 1];
        if (!((a >= '0' && a <= '9') || (a >= 'a' && a <= 'f')) ||
            !((b >= '0' && b <= '9') || (b >= 'a' && b <= 'f'))) {
            return false;
        }
        out[i] = ((a <= '9' ? a - '0' : a - 'a' + 10) << 4) | (b <= '9' ? b - '0' : b - 'a' + 10);
    }
    return true;
}

SEC("uprobe/dotnet_activity_control")
int GUARDED_PROG(obi_uprobe_dotnet_activity_control, struct pt_regs *, ctx) {
    const u64 id = bpf_get_current_pid_tgid();
    const u32 pid = valid_pid(id);
    const u64 *generation = bpf_map_lookup_elem(&dotnet_processes, &pid);
    // EVENT_ACTIVITY_CTRL_SET_ID, including execution-context restoration/clearing.
    if (!generation || PT_REGS_PARM1(ctx) != 2) {
        return 0;
    }
    dotnet_thread_activity_t activity = {.generation = *generation};
    if (bpf_probe_read_user(activity.guid, sizeof(activity.guid), (void *)PT_REGS_PARM2(ctx))) {
        bpf_map_delete_elem(&dotnet_threads, &id);
        obi_ctx__del(id);
        return 0;
    }
    if (bpf_map_update_elem(&dotnet_threads, &id, &activity, BPF_ANY)) {
        bpf_map_delete_elem(&dotnet_threads, &id);
        obi_ctx__del(id);
        return 0;
    }
    dotnet_sync_trace_context(id);
    return 0;
}

SEC("uprobe/dotnet_write_event")
int GUARDED_PROG(obi_uprobe_dotnet_write_event, struct pt_regs *, ctx) {
    const u64 id = bpf_get_current_pid_tgid();
    const u32 pid = valid_pid(id);
    const u64 *generation = bpf_map_lookup_elem(&dotnet_processes, &pid);
    if (!generation || PT_REGS_PARM3(ctx) != 3) {
        return 0;
    }
    dotnet_activity_key_t key = {.pid = pid, .generation = *generation};
    const dotnet_thread_activity_t *thread = bpf_map_lookup_elem(&dotnet_threads, &id);
    if (thread && thread->generation == key.generation) {
        __builtin_memcpy(key.guid, thread->guid, sizeof(key.guid));
    }
    if (PT_REGS_PARM4(ctx) &&
        bpf_probe_read_user(key.guid, sizeof(key.guid), (void *)PT_REGS_PARM4(ctx))) {
        return 0;
    }
    if (!(key.guid[0] | key.guid[1])) {
        return 0;
    }
    dotnet_descriptor_t descriptor = {};
    if (bpf_probe_read_user(&descriptor,
                            sizeof(descriptor),
                            (void *)(PT_REGS_PARM2(ctx) + 2 * sizeof(descriptor))) ||
        descriptor.size < sizeof(dotnet_projection_t)) {
        return 0;
    }
    dotnet_projection_t *projection = dotnet_projection_mem();
    if (!projection ||
        bpf_probe_read_user(projection, sizeof(*projection), (void *)descriptor.pointer)) {
        return 0;
    }
    const u16 trace_key[] = u"TraceId";
    const u16 span_key[] = u"SpanId";
    const u16 parent_key[] = u"ParentSpanId";
    const u16 id_key[] = u"Id";
    if (projection->count < 4 || bpf_memcmp(projection->trace_key, trace_key, sizeof(trace_key)) ||
        bpf_memcmp(projection->span_key, span_key, sizeof(span_key)) ||
        bpf_memcmp(projection->parent_key, parent_key, sizeof(parent_key)) ||
        bpf_memcmp(projection->id_key, id_key, sizeof(id_key)) || projection->trace_id[32] ||
        projection->span_id[16] || projection->parent_id[16] || projection->id[55] ||
        projection->id[52] != '-') {
        return 0;
    }
    tp_info_pid_t parent = {.pid = pid, .valid = 1, .req_type = k_event_type_http_request};
    if (!dotnet_decode_hex(parent.tp.trace_id, projection->trace_id, sizeof(parent.tp.trace_id)) ||
        !dotnet_decode_hex(parent.tp.span_id, projection->span_id, sizeof(parent.tp.span_id)) ||
        !dotnet_decode_hex(
            parent.tp.parent_id, projection->parent_id, sizeof(parent.tp.parent_id)) ||
        !dotnet_decode_hex(&parent.tp.flags, &projection->id[53], sizeof(parent.tp.flags)) ||
        !valid_trace(parent.tp.trace_id) || !valid_span(parent.tp.span_id)) {
        return 0;
    }
    parent.tp.ts = bpf_ktime_get_ns();
    bpf_map_update_elem(&dotnet_contexts, &key, &parent, BPF_ANY);
    dotnet_sync_trace_context(id);
    return 0;
}
