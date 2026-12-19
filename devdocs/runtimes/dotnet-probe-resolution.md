# Resolving CoreCLR tracing entry points

`ResolveTraceProbes` locates `EventActivityIdControl` and `WriteEventData` in
stripped Linux CoreCLR libraries for .NET 6–10 on amd64 and arm64. It returns file
offsets for attaching uprobes.

## Registration layouts

CoreCLR retains method names in its native registration tables after stripping
the symbol table. The resolver finds each name and follows ELF relative
relocations to the corresponding function pointer:

| Runtime | Registration | Function pointer relative to the name pointer |
| --- | --- | --- |
| .NET 6 | `ECFunc`, using the bare method name | Previous 8-byte slot |
| .NET 7–10 | QCall `minipal::Entry`, using the `EventPipeInternal_` prefix | Next 8-byte slot |

The relocation type is `R_X86_64_RELATIVE` on amd64 and `R_AARCH64_RELATIVE` on
arm64. Each method must resolve to one target backed by an executable ELF load
segment. Missing or conflicting targets fail resolution and leave both offsets
unset.

File-backed libraries use `fastelf` to scan mapped sections without copying
them into a Go buffer. Non-native byte order, readers without a backing file,
and files too large to map use a reusable section buffer instead. Relocations
are decoded in the ELF file's declared byte order in both paths.

## Resource limits

The resolver uses the same 64 MiB ceiling as OBI's CPython ELF function-table
reader. Each call checks two limits before reading section contents:

- Allocated relocation and non-executable data sections total at most 64 MiB.
- The reusable section buffer and relocation and section indexes together
  reserve at most 64 MiB. The mapped path also requires the entire mapped file
  and indexes to fit within 64 MiB; otherwise it uses the buffered path.

The resource check covers these buffers, mappings, and indexes; parsed ELF
metadata and Go runtime overhead are outside that accounting. A library
exceeding either limit fails resolution.

## Checking a runtime build

Run the resolver test against the target's `libcoreclr.so`:

```sh
OBI_TEST_CORECLR=/path/to/libcoreclr.so go test ./pkg/internal/dotnet \
  -run '^TestResolveTraceProbesRuntimeBinary$' -v -count=1
```

Measure resolver allocations for the same file with:

```sh
OBI_TEST_CORECLR=/path/to/libcoreclr.so go test ./pkg/internal/dotnet \
  -run '^$' -bench '^BenchmarkResolveTraceProbes$' -benchtime=20x -count=1
```

The benchmark excludes opening the ELF file. Resource-limit regression tests and
the synthetic relocation benchmark are in
[trace_probes_test.go](../../pkg/internal/dotnet/trace_probes_test.go) and
[trace_probes_benchmark_test.go](../../pkg/internal/dotnet/trace_probes_benchmark_test.go).
