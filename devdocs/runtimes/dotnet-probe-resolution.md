# Resolving CoreCLR tracing entry points

`ResolveTraceProbes` locates `EventActivityIdControl` and `WriteEventData` in
stripped Linux CoreCLR libraries for .NET 6–8 on amd64 and arm64. It returns file
offsets for attaching uprobes.

## Registration layouts

CoreCLR retains method names in its native registration tables after stripping
the symbol table. The resolver finds each name and follows ELF relative
relocations to the corresponding function pointer:

| Runtime | Registration | Function pointer relative to the name pointer |
| --- | --- | --- |
| .NET 6 | `ECFunc`, using the bare method name | Previous 8-byte slot |
| .NET 7–8 | QCall `minipal::Entry`, using the `EventPipeInternal_` prefix | Next 8-byte slot |

The relocation type is `R_X86_64_RELATIVE` on amd64 and `R_AARCH64_RELATIVE` on
arm64. Each method must resolve to one target backed by an executable ELF load
segment. Missing or conflicting targets fail resolution and leave both offsets
unset.

## Resource limits

The resolver uses the same 64 MiB ceiling as OBI's CPython ELF function-table
reader. It checks two limits before reading section contents:

- Allocated relocation and non-executable data sections total at most 64 MiB.
- The reusable section buffer and relocation and section indexes together
  reserve at most 64 MiB.

The allocation check covers these buffers and indexes; parsed ELF metadata and
Go runtime overhead are outside that accounting. Lookups are serialized to keep
concurrent process discovery from multiplying the temporary allocations. A
library exceeding either limit fails resolution.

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
