// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build obi_bpf_ignore

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

#include <statsolly/types.h>

static __always_inline enum tcp_handshake_role
handshake_role(const int state, const enum tcp_handshake_role stored_role) {
    // a stored role can belong to an earlier connection of the same socket
    if (state == TCP_SYN_SENT) {
        return k_role_client;
    }

    if (state == TCP_SYN_RECV) {
        return k_role_server;
    }

    return stored_role;
}
