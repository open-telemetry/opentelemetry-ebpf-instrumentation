# Rust runtime instrumentation

OBI tracks spawned Tokio tasks on Linux amd64 and arm64 with stable rustc
1.97 or later. OBI reads the compiler version from the executable.
If the version string is absent, OBI can identify the compiler from a known
standard-library commit. The executable must retain the Tokio function symbols
used for poll and task creation or deallocation. Debug information is optional.

A worker can switch between unrelated tasks. OBI follows the task across polls
and copies its parent when it spawns another task. It checks alternative hooks
for optimized builds and keeps generic capture available when hooks are missing.
Threads that never poll a Tokio task, such as `std::thread` or rayon workers,
keep per-thread request tracking. A task spawned from such a thread inherits the
request that thread is serving.

## Enabling

Tokio task tracking is off by default. Enable it in Config v2:

```yaml
file_format: "1.0"
extensions:
  obi:
    version: "2.0"
    capture:
      runtimes:
        rust:
          enabled: true
```

The switch exists only in Config v2, and Config v2 does not read `OTEL_EBPF_*`
environment variables, so a Config v1 deployment has to migrate first: see the
[Config v1 to v2 migration guide](config/version-2.0/migration.md). When the
switch is off, OBI attaches no Tokio probe, shrinks the Rust maps to one entry
at load, and traces a Rust service like any other native binary.

## Tasks that outlive their request

A spawned task keeps the request it inherited until OBI sees that request
answered. With HTTP/1.1 this is the start of the response; an interim response
(`100 Continue`, `103 Early Hints`) sent in one write does not count. With
HTTP/2 this is the end of the response stream, or a reset of the stream, so the
calls of a streaming handler, which hyper runs in a task spawned per stream,
stay in the request's trace while it sends the body. After that, the task's
client calls and logs have no parent, so a long-lived task, such as the
connection task behind a shared `reqwest::Client`, never puts a later
request's calls in the first request's trace. Known limits:

- A pooled connection reused while the request that spawned it is still running
  still parents the new call with that request. With HTTP/2 the new call stays
  in that request's trace until its response stream ends.
- With HTTP/1.1, a task that calls after the response has started gets no
  parent, also while the response body is still being sent, as a task that
  produces a streamed body does.
- A task that is spawned and not awaited, and calls after the response, starts
  a new trace.
- A connection that hyper-util opens in the background for request X carries
  X's context while X is running.
- With HTTP/2, several request HEADERS read at once give every stream the last
  request.
- With HTTP/1.1, an interim response whose headers come in a later write ends
  the request. OBI already takes it as the response there for every runtime.
  hyper does not send it that way.
- A request that ends without a response (the client closes the connection
  before the response), or that a newer request replaces on its connection, is
  never seen to end. Its inherited tasks keep
  it as the parent of their calls for
  `capture.engine.transactions.max_duration` (5 minutes by default), and their
  logs can carry it longer.
- An HTTP/2 response stream whose end OBI misses (the connection closes
  without ending it, or the end comes after the frames OBI scans in one write)
  stays open. Its tasks put later calls in its trace, without a parent, for
  `capture.engine.transactions.max_duration`, and their logs carry it until OBI
  evicts the request from its live-request map.
- Only HTTP requests are followed this way. A task spawned while serving a
  request that OBI captured as generic TCP keeps that request for the same
  5 minutes.
- A task spawned by a task whose request has ended keeps an entry that says
  "no parent". Many such tasks can push a running request out of the task map.
  In a binary that links hyper, that request's next call is then matched by
  thread and can get another request as its parent.

## Log enrichment

When log enrichment and Tokio task tracking are both enabled for a Rust
service, OBI can add the current task’s trace and span IDs to logs written to
stdout or stderr. A task can yield and resume on another worker and still log
with the same context. OBI looks up the context when the write occurs, so a
logger that queues records for a dedicated writer thread loses the originating
task’s context.
See [trace-log correlation](trace-log-correlation.md#rust-tokio-task-polls).

## Rustls offset generation

The Rustls offset database measures the plaintext reader, cipher pointers,
input buffer for received plaintext (`received_plaintext`), TLS output buffer
(`sendable_tls`), and fixed client/server connection state.
`sendable_plaintext` is not measured. The separate encrypted input buffer used
by Rustls 0.22.1+ is measured too.

`make update-rust-offsets` discovers every stable patch in the latest four Rustls
minors, excluding yanked releases, and the latest stable Rust compiler. It measures
each Rustls version and feature variant once on amd64 and arm64 using that compiler,
and updates `configs/offsets/rust_versions.json`, the consolidated dependency snapshot
`configs/offsets/rust_dependencies.json`, and
`pkg/internal/ebpf/generictracer/rust_offsets.json`. The updater reads that database
once and skips architecture/version/feature combinations already recorded.
Runtime selection checks that the offsets it needs are available before using them. No separate measurement cache is needed.
`make update-offsets` includes this target. `make docker-update-rust-offsets`
provides the cross compilers in a container; the scheduled CI job runs the native
target with its build tools installed.
The CI update has a four-hour generation budget and saves completed measurements
and Cargo dependencies even after failure. A later run on the same checked-in
baseline restores that checkpoint and skips completed cases; incomplete updates
do not open a PR or prune the database. Logs include measurement timings.
`-clean-builds` bounds disk use by removing previous Rustls build products and
each generated fixture directory after its target measurements finish, including
already measured cases and failed or cancelled measurements. Dependency snapshots and saved
measurements remain available for the next run.
Generator source changes do not trigger rebuilds. Use `-force` to remeasure
recorded cases after an extractor or fixture correction; combine it with `-case`
and `-targets` to limit the work. `-refresh-locks` also remeasures selected cases.

The database stores each distinct type layout once. Runtime offset selection uses
architecture, Rustls version, and feature coverage independently of the compiler
version. Compiler records retain measurement provenance and identify executables
that retain only a compiler commit. Stable Rust 1.97+ support is checked separately.
A compiler upgrade alone does not rebuild existing measurements. Rustls patch releases are measured
individually because their private layouts can change within a minor release.
Conflicting measurements for the same architecture, library version, and feature
variant are rejected, including conflicts measured with different compilers.

The fixtures measure combinations of `tls12`, `quic` (before 0.22), and
`secret_extraction` (0.20.7 through 0.21). `std` is required for the buffered
reader in 0.23. New Rustls minors require an audit of feature-dependent fields.
Selection requires complete variant coverage and matching offsets across all
variants: executable source paths and cargo-auditable dependency versions do not
identify Cargo features. Ambiguous layouts disable Rustls private-layout probes;
Tokio tracking and generic tracing remain available.

Compiler-only entries remain available for Tokio even when Rustls offsets cannot
be selected. Customer executables need retained probe symbols and identifiable
versions, but do not need DWARF symbols.
