// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build obi_bpf_ignore
// Copyright Grafana Labs
//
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

#include <gotracer/jump_table_extra.h>

#include <bpfcore/utils.h>

#include <common/pin_internal.h>
#include <common/preempt_guard.h>

#include <gotracer/go_entry_prog.h>
#include <gotracer/go_offsets.h>

enum { k_max_go_executable_identity_requests = 64 };

// Serialized transient thread entry held only during uprobe_register; userspace
// inserts and deletes entries, BPF only looks up and updates in place.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, u64);   // current_thread_key()
    __type(value, u64); // inode address
    __uint(max_entries, k_max_go_executable_identity_requests);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __uint(pinning, OBI_PIN_INTERNAL);
} go_executable_identity_requests SEC(".maps");

static __always_inline u64 current_thread_key(void) {
    const struct task_struct *task = (const struct task_struct *)bpf_get_current_task();
    const struct pid *pid = BPF_CORE_READ(task, thread_pid);
    const u32 level = BPF_CORE_READ(pid, level);

    struct upid upid = {};
    bpf_probe_read_kernel(&upid, sizeof(upid), &pid->numbers[level]);

    return ((u64)BPF_CORE_READ(upid.ns, ns.inum) << 32) | (u32)upid.nr;
}

SEC("kprobe/uprobe_register")
int GUARDED_PROG(obi_capture_go_executable_identity, struct pt_regs *, ctx) {
    const u64 thread = current_thread_key();
    u64 *identity = bpf_map_lookup_elem(&go_executable_identity_requests, &thread);
    if (!identity) {
        return 0;
    }

    *identity = (u64)PT_REGS_PARM1_CORE(ctx);
    return 0;
}

#include "go_runtime.c"
#include "go_net.c"
#include "go_net_tls.c"
#include "go_nethttp.c"
#include "go_errors.c"
#include "go_sql.c"
#include "go_grpc.c"

SEC("uprobe/h2FramerWriteContinuation")
int GO_ENTRY_GUARDED_PROG(obi_uprobe_h2FramerWriteContinuation, ctx) {
    on_http2FramerWriteContinuation(ctx);
    on_grpcFramerWriteContinuation(ctx);
    return 0;
}

SEC("uprobe/h2FramerWriteContinuation_returns")
int GUARDED_PROG(obi_uprobe_h2FramerWriteContinuation_returns, struct pt_regs *, ctx) {
    on_http2FramerWriteHeadersReturns(ctx);
    on_grpcFramerWriteHeadersReturns(ctx);
    return 0;
}

#include "go_redis.c"
#include "go_kafka_go.c"
#include "go_sarama.c"
#include "go_sdk.c"
#include "go_mongo.c"
//FIXME - move common code to common location
#include "generictracer/protocol_handler.c"

// Force payload BTF emission for bpf2go.
const go_exception_payload_t *unused_go_exception_payload __attribute__((unused));

char __license[] SEC("license") = "Dual MIT/GPL";
