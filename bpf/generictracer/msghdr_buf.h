// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

#include <common/iov_iter.h>

#include <generictracer/maps/iovec_mem.h>

static __always_inline unsigned char *iovec_memory() {
    const u32 zero = 0;
    return bpf_map_lookup_elem(&iovec_mem, &zero);
}

static __always_inline int read_msghdr_buf(struct msghdr *msg, unsigned char *buf, size_t max_len) {
    if (max_len == 0) {
        return 0;
    }

    iovec_iter_ctx ctx;

    struct iov_iter___dummy *iov_iter = (struct iov_iter___dummy *)&msg->msg_iter;
    get_iovec_ctx(&ctx, iov_iter);

    return read_iovec_ctx(&ctx, buf, max_len);
}
