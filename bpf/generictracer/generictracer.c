// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build obi_bpf_ignore

#include <common/exception_emit.h>
#include <common/pin_internal.h>
#include <common/preempt_guard.h>
#include <common/uprobe_identity.h>

// Serialized transient thread entry held only during uprobe_register; userspace
// inserts and deletes entries, BPF only looks up and updates in place.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, uprobe_identity_key_t);
    __type(value, executable_key_t);
    __uint(max_entries, k_max_uprobe_identity_requests);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __uint(pinning, OBI_PIN_INTERNAL);
} generic_executable_identity_requests SEC(".maps");

SEC("kprobe/uprobe_register")
int GUARDED_PROG(obi_capture_generic_executable_identity, struct pt_regs *, ctx) {
    capture_uprobe_executable_identity(&generic_executable_identity_requests, ctx);
    return 0;
}

#include "iter_tcp.c"
#include "java_tls.c"
#include "jvm.c"
#include "k_tracer.c"
#include "libssl.c"
#include "nginx.c"
#include "nodejs.c"
#include "python.c"
#include "python_exception.c"
#include "protocol_handler.c"
#include "ruby.c"
#include "rust.c"
#include "rustls.c"
#include "python_runtime.c"

char __license[] SEC("license") = "Dual MIT/GPL";
