// Copyright The OpenTelemetry Authors
// Copyright Authors of Tetragon
// SPDX-License-Identifier: BSD-2-Clause

// Test cases for map_use_after_delete.cocci: the uses on the lines ending with
// a REPORT comment must be reported, nothing else. Based on
// contrib/coccinelle/tests/map_use_after_delete.c from cilium/tetragon#6007
// (commit 35fa01d3), rewritten with OBI's program macros.

struct value {
  int x;
};

// Reported.

SEC("uprobe/decl_init")
int GUARDED_PROG(decl_init, struct pt_regs *, ctx) {
  u64 k = 1;
  struct value *v = bpf_map_lookup_elem(&m, &k);
  if (!v) {
    return 0;
  }
  bpf_map_delete_elem(&m, &k);
  return v->x; // REPORT
}

static __always_inline int decl_const(u64 k) {
  const struct value *v = bpf_map_lookup_elem(&m, &k);
  if (!v) {
    return 0;
  }
  bpf_map_delete_elem(&m, &k);
  return v->x; // REPORT
}

static __always_inline int decl_cast(u64 k) {
  struct value *v = (struct value *)bpf_map_lookup_elem(&m, &k);
  if (!v) {
    return 0;
  }
  bpf_map_delete_elem(&m, &k);
  return v->x; // REPORT
}

static __always_inline int assign(u64 k) {
  struct value *v;
  v = bpf_map_lookup_elem(&m, &k);
  if (!v) {
    return 0;
  }
  bpf_map_delete_elem(&m, &k);
  return v->x; // REPORT
}

static __always_inline int assign_cast(u64 k) {
  struct value *v;
  v = (struct value *)bpf_map_lookup_elem(&m, &k);
  if (!v) {
    return 0;
  }
  bpf_map_delete_elem(&m, &k);
  return v->x; // REPORT
}

SEC("kprobe/passed_on")
int BPF_KPROBE_GUARDED(passed_on, struct sock *sk) {
  u64 k = 1;
  struct value *v = bpf_map_lookup_elem(&m, &k);
  if (!v) {
    return 0;
  }
  bpf_map_delete_elem(&m, &k);
  send_event(ctx, v); // REPORT
  return 0;
}

SEC("kprobe/no_args")
int BPF_KPROBE_GUARDED(no_args) {
  u64 k = 1;
  struct value *v = bpf_map_lookup_elem(&m, &k);
  if (!v) {
    return 0;
  }
  bpf_map_delete_elem(&m, &k);
  return v->x; // REPORT
}

static __always_inline int different_keys(u64 k1, u64 k2) {
  struct value *v = bpf_map_lookup_elem(&m, &k1);
  if (!v) {
    return 0;
  }
  bpf_map_delete_elem(&m, &k2);
  return v->x; // REPORT
}

static __always_inline int tested_then_read(u64 k) {
  struct value *v = bpf_map_lookup_elem(&m, &k);
  bpf_map_delete_elem(&m, &k);
  if (!v) {
    return 0;
  }
  return v->x; // REPORT
}

static __always_inline int copied_with_sizeof(u64 k, void *dst) {
  struct value *v = bpf_map_lookup_elem(&m, &k);
  if (!v) {
    return 0;
  }
  bpf_map_delete_elem(&m, &k);
  __builtin_memcpy(dst, v, sizeof(*v)); // REPORT
  return 0;
}

// Not reported.

static __always_inline int different_maps(u64 k) {
  struct value *v = bpf_map_lookup_elem(&m1, &k);
  if (!v) {
    return 0;
  }
  bpf_map_delete_elem(&m2, &k);
  return v->x;
}

static __always_inline int used_before_delete(u64 k) {
  struct value *v = bpf_map_lookup_elem(&m, &k);
  if (!v) {
    return 0;
  }
  const int x = v->x;
  bpf_map_delete_elem(&m, &k);
  return x;
}

static __always_inline int tested_after_delete(u64 k) {
  struct value *v = bpf_map_lookup_elem(&m, &k);
  bpf_map_delete_elem(&m, &k);
  if (!v) {
    return 0;
  }
  return v != 0;
}

static __always_inline int reassigned_after_delete(u64 k1, u64 k2) {
  struct value *v = bpf_map_lookup_elem(&m, &k1);
  if (!v) {
    return 0;
  }
  bpf_map_delete_elem(&m, &k1);
  v = bpf_map_lookup_elem(&m, &k2);
  if (!v) {
    return 0;
  }
  return v->x;
}

static __always_inline int sizeof_after_delete(u64 k) {
  struct value *v = bpf_map_lookup_elem(&m, &k);
  if (!v) {
    return 0;
  }
  bpf_map_delete_elem(&m, &k);
  return sizeof(*v);
}

static __always_inline int initialized_after_delete(u64 k) {
  struct value *v = bpf_map_lookup_elem(&m, &k);
  bpf_map_delete_elem(&m, &k);
  const bool found = v != 0;
  const u32 size = sizeof(v->x);
  return found ? size : 0;
}
