# Unused BPF maps

Every map a header defines with `SEC(".maps")` ends up in each BPF object that
includes the header, even when none of that object's programs use it. The
compiler drops unused `static inline` functions, but not the maps. bpf2go then
gives the map a field in the generated objects struct, and loading the
collection creates it in the kernel.

An unused map costs memory on every node where its object loads. A per-CPU array
costs its value size times the number of possible CPUs. A `PinInternal` map is
shared by name only between the tracers that get the common event context (the
application tracers, plus the watcher and logger utility tracers), so there it
costs memory only when no other loaded tracer uses it. statsolly, rdns and netolly
each create their own copy.

## The check

`TestGeneratedObjectsHaveNoUnusedMaps`
([`pkg/internal/ebpf/convenience/unused_maps_test.go`](../pkg/internal/ebpf/convenience/unused_maps_test.go))
reads every generated `*_bpfel.o` under `pkg/`, for every architecture, and fails
when a map is not referenced by any program of its object. It runs with the
regular unit tests and needs the generated files (`make generate` or
`make docker-generate`). It loads nothing into the kernel.

What counts as a reference: any instruction of a program, including the
functions the program calls and the callbacks it passes to helpers such as
`bpf_loop`. cilium/ebpf links those into each program when it reads the object.

What it does not check:

- Whether a program runs: a map used only by a program that the configuration
  never loads, or that is loaded but never attached, still counts as used.
- Whether a reference is reachable at load time: code behind a load-time
  constant, such as `g_bpf_debug`, stays in the object, so its maps count as
  used. Only code the compiler removes, for example behind a compile-time
  constant, makes a map unused.
- Sections such as `.rodata` and `.bss`.
- Objects without programs. They exist to give Go a handle on shared maps and
  types.

## When the check fails

The message names the object, the map and the `unusedMapsAllowed` key. Usually
a header defines the map next to a helper that only some tracers call. Move the map, together with the code
that uses it, into a header that only those callers include. Then every other
object stops emitting it. Examples: `generictracer/msghdr_buf.h`,
`generictracer/python_exception_capture.h`, `pid/valid_pid.h`.

Add the map to `unusedMapsAllowed` instead only when it is unused on purpose, and
write the reason next to it. Examples: a prog array the loader fills at load
time, or a map only Go uses, such as the attach target of a test program. The
entries whose reason starts with `known leak:` predate the check; a new leak
should be fixed, not allowlisted.

When an allowlisted map becomes used, or its object goes away, the check fails
until the entry is removed, so the list cannot hide a fix.

The check reads the objects on disk, so stale ones give wrong results: a map you
already moved, or an object that no longer exists in the source tree. Run
`make clean-ebpf-generated-files`, then `make generate` (or
`make docker-generate`) for every architecture.
