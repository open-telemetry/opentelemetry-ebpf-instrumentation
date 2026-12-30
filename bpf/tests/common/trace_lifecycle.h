// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#ifdef OBI_TEST_REAL_TRACE_LIFECYCLE
#include "../../common/trace_lifecycle.h"
#else

#include <bpfcore/vmlinux.h>

#include <common/connection_info.h>
#include <common/tp_info.h>
#include <common/trace_key.h>

typedef struct http_info http_info_t;

static __always_inline void
delete_server_trace(pid_connection_info_t *pid_conn, trace_key_t *key, const tp_info_t *owner_tp) {
    (void)pid_conn;
    (void)key;
    (void)owner_tp;
}

#endif
