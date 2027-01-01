// Copyright The OpenTelemetry Authors
// Copyright Authors of Tetragon
// SPDX-License-Identifier: BSD-2-Clause
//
// Find map values used after deleting their map entry. Based on
// contrib/coccinelle/map_use_after_delete.cocci from cilium/tetragon#6007
// (commit 35fa01d3).
//
// On delete, a hash or LRU map gives the element back to its free list without
// waiting (and, since Linux 6.1, so do hash maps without preallocation), so the
// next update of the map can reuse it and overwrite it while it is still read.
// Use, or copy, the needed data before deleting the entry.
//
// A delete of the same map is reported whatever its key: whether the keys are
// the same often can't be told from the code, e.g. different expressions with
// the same value. After the delete, testing the pointer with !, == or != or as
// an if condition, using it in sizeof, or assigning it is not reported; any
// other use is, e.g. while (p), p < q, a test inside a larger condition, or an
// assignment to it whose right side has such a test, as in p = !q ? NULL : q.
//
// Only the direct shape is found: the lookup, the delete and the use in the
// same function, through the same variable. A delete inside a called function,
// or a use through a copy of the pointer, is not reported.

virtual report

@initialize:python@
@@
reported = set()

def report_use(p, pd, pu):
    key = (pu[0].file, pu[0].line, pu[0].column)
    if key not in reported:
        reported.add(key)
        coccilib.report.print_report(pu[0],
            "%s used after deleting its map entry on line %s" % (p, pd[0].line))

// Uses of a pointer that don't read the element it points to.
@cmp@
identifier p;
expression E;
position pos;
@@
// Alternatives are tried in order, and p = E would hide the others in an
// initializer such as n = sizeof(*p): keep it last.
(
 !p@pos
|
 p@pos == E
|
 p@pos != E
|
 E == p@pos
|
 E != p@pos
|
 sizeof(<+... p@pos ...+>)
|
 p@pos = E
)

@cmp_if@
identifier p;
statement S1, S2;
position pos;
@@
(
 if (p@pos) S1 else S2
|
 if (p@pos) S1
)

// p = bpf_map_lookup_elem(...), with or without a cast
@r_assign exists@
symbol bpf_map_lookup_elem, bpf_map_delete_elem;
type T2;
expression M, K1, K2, E;
identifier p;
position pd, pu != {cmp.pos, cmp_if.pos};
@@
(
 p = bpf_map_lookup_elem(M, K1)
|
 p = (T2)bpf_map_lookup_elem(M, K1)
)
... when != p = E
 bpf_map_delete_elem@pd(M, K2)
... when != p = E
 p@pu

// T *p = bpf_map_lookup_elem(...);, with or without a cast: spatch doesn't drop
// the cast in a declaration on its own
@r_decl exists@
symbol bpf_map_lookup_elem, bpf_map_delete_elem;
type T, T2;
expression M, K1, K2, E;
identifier p;
position pd, pu != {cmp.pos, cmp_if.pos};
@@
(
 T *p = bpf_map_lookup_elem(M, K1);
|
 T *p = (T2)bpf_map_lookup_elem(M, K1);
)
... when != p = E
 bpf_map_delete_elem@pd(M, K2)
... when != p = E
 p@pu

@script:python depends on report@
p << r_assign.p;
pd << r_assign.pd;
pu << r_assign.pu;
@@
report_use(p, pd, pu)

@script:python depends on report@
p << r_decl.p;
pd << r_decl.pd;
pu << r_decl.pu;
@@
report_use(p, pd, pu)
