// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build obi_bpf_ignore

#define OBI_DOTNET_CONTEXT 1

#include <common/exception_emit.h>

#include "dotnet.c"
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
