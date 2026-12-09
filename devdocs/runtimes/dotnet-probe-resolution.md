# CoreCLR probe resolver resources

`ResolveTraceProbes` reads allocated ELF relocation and non-executable data
sections to locate the native EventPipe entry points in stripped CoreCLR builds.

The resolver accepts little-endian ELF64 shared libraries for amd64 and arm64.
It reads `R_X86_64_RELATIVE` or `R_AARCH64_RELATIVE` relocations according to the
ELF machine. Both architectures use the .NET 6 ECFunc and .NET 7–8 QCall
registration layouts; no symbol table is required.

Official arm64 binaries resolve to these file offsets:

| CoreCLR | Activity control | Event writing |
| --- | --- | --- |
| 6.0.36 | `0x321060` | `0x3212fc` |
| 7.0.20 | `0x303cbc` | `0x303f60` |
| 8.0.33 | `0x30ecb8` | `0x30eea0` |

Resolving offsets does not qualify runtime propagation. That requires loading and
attaching the probes on an arm64 kernel and checking exported parent chains.

## Budget

The resolver uses a 64 MiB aggregate input budget and a 64 MiB bulk allocation
budget. These are OBI resource policies, not CoreCLR or ELF format limits.
OBI's CPython function-table reader also uses a 64 MiB ELF input limit
(`maximumPythonFunctionTableSize`). That is a repository precedent, not evidence
that CoreCLR requires this amount of space.

Before reading section contents, the resolver checks both:

- The sum of the relevant sections' declared sizes is at most 64 MiB.
- The largest section's size, plus space for the section-range index and both
  relocation indexes, is at most 64 MiB.

Section reads reuse one buffer. Each relocation reserves a 16-byte address/value
entry and a 4-byte index into those entries. Each relevant section reserves one
pointer for overlap validation. Counts include non-relative relocation records,
so filtering cannot exceed the reservation. Ambiguity stops at the second distinct
executable target instead of growing a candidate set.

Overlapping allocated sections are rejected. The resolver sorts the relocations
once and uses binary searches for names and target addresses, avoiding a full
relocation-table scan for every matching string. Each relocation section is read
once; each eligible data section is read twice, once per requested entry point.
Lookups are serialized so concurrent process discovery has one active resolver.

The budget covers requested buffer and index payloads. It excludes the already
parsed ELF metadata, allocator rounding, small fixed allocations, and memory
awaiting garbage collection. It is not an OBI heap or RSS limit. A target exceeding
either budget is rejected before its section contents are read.

## Measurements

Measured on Linux amd64, AMD EPYC 7R32, Go 1.27.4, using official CoreCLR
6.0.36, 7.0.20, and 8.0.33 libraries. ELF opening is outside the measurement;
these are total allocations per lookup, not peak heap measurements.

| CoreCLR | Previous allocation | Bounded resolver allocation |
| --- | ---: | ---: |
| 6.0.36 | 3.21 MiB | 0.81 MiB |
| 7.0.20 | 4.72 MiB | 1.01 MiB |
| 8.0.33 | 4.56 MiB | 0.99 MiB |

The largest measured lookup uses about 1 MiB, leaving roughly 64 times that
allocation at the policy ceiling. This supports generous headroom for these
builds; it does not establish coverage of every custom CoreCLR build.

A synthetic ELF with a 64 MiB relative-relocation section previously allocated
about 401 MiB during lookup. It now exceeds the combined buffer/index budget and
is rejected before reading the section. A 32 MiB relocation section is accepted
and allocates about 58.7 MiB. The synthetic files deliberately have no QCall
registrations, so accepted scans finish with a missing-registration error.

Reproduce allocations and timing with:

```sh
OBI_TEST_CORECLR=/path/to/libcoreclr.so go test ./pkg/internal/dotnet \
  -run '^$' -bench '^BenchmarkResolveTraceProbes$' -benchtime=20x -count=1

go test ./pkg/internal/dotnet -run '^$' \
  -bench '^BenchmarkCLRRelocationLimit$' -benchtime=1x -count=1
```

The benchmark fixture is constructed before timing and allocation accounting.
The unit tests cover aggregate input, index reservations, overlapping sections,
and rejection before section reads.
