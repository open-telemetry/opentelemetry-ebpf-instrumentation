// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>
#include <bpfcore/bpf_core_read.h>

typedef struct executable_key {
    u64 dev;
    u64 ino;
} executable_key_t;

static __always_inline bool executable_key_from_inode(struct inode *inode, executable_key_t *key) {
    if (!inode) {
        return false;
    }
    key->dev = (u64)BPF_CORE_READ(inode, i_sb, s_dev);
    key->ino = (u64)BPF_CORE_READ(inode, i_ino);
    return key->ino != 0;
}

static __always_inline bool current_executable_key(executable_key_t *key) {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct inode *inode = BPF_CORE_READ(task, mm, exe_file, f_inode);

    return executable_key_from_inode(inode, key);
}