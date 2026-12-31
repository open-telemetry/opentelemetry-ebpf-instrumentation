// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build obi_bpf_ignore

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

#include "python.c"
#include "python_exception.c"
#include "python_runtime.c"

char __license[] SEC("license") = "Dual MIT/GPL";
