// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package cgroupskb // import "go.opentelemetry.io/obi/pkg/internal/rdns/ebpf/cgroupskb"

// $BPF_CLANG and $BPF_CFLAGS are set by the Makefile.
//go:generate $BPF2GO -cc $BPF_CLANG -cflags $BPF_CFLAGS -type dns_answer_t -target $BPF_TARGETS Bpf ../../../../../bpf/rdns/rdns_cgroup_skb.c -- -I../../../../../bpf
