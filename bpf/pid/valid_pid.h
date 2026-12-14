// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <pid/maps/valid_pids.h>
#include <pid/pid.h>

static __always_inline u32 valid_pid(u64 id) {
    return pid_in_filter(&valid_pids, id);
}
