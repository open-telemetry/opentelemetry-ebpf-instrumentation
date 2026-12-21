// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build obi_bpf_ignore

#pragma once

#include <bpfcore/vmlinux.h>

// The Go StatType* constants in pkg/internal/statsolly/ebpf/stat.go are derived from this enum
enum stat_type : u8 {
    k_stat_type_tcp_rtt = 1,
    k_stat_type_tcp_failed_connection = 2,
    k_stat_type_tcp_retransmit = 3,
    k_stat_type_tcp_io = 4,
    k_stat_type_tcp_successful_connection = 5,
    k_stat_type_tcp_reset = 6,
};

enum tcp_handshake_role : u8 {
    k_role_unknown = 0,
    k_role_client = 1,
    k_role_server = 2,
};

enum tcp_fail_reason : u8 {
    k_reason_unknown = 0,
    k_reason_connection_refused = 1,
    k_reason_connection_reset = 2,
    k_reason_timed_out = 3,
    k_reason_host_unreachable = 4,
    k_reason_net_unreachable = 5,
    k_reason_other = 255,
};

enum network_io_direction : u8 {
    k_direction_receive = 1,
    k_direction_transmit = 2,
};

enum tcp_reset_cause : u8 {
    k_reset_cause_unknown = 0,
    k_reset_cause_application = 1,
    k_reset_cause_timeout = 2,
};
