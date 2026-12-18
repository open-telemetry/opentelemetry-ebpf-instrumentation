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

Tokio task tracking and Rustls plaintext capture are off by default. Enable them in Config v2:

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
switch is off, OBI attaches no Rust probe, shrinks the Rust maps to one entry
at load, and traces a Rust service like any other native binary.

## Hyper HTTP request handoff

For pooled HTTP/1 clients, OBI copies the caller's context to the connection task
for each queued request. It records the shared queue address and next send counter
at Hyper `Sender::send` or `try_send` entry. At `Receiver::poll_recv` return, a
bumped receive counter identifies which request was taken.

If the Hyper receiver hook is unavailable (because of inlining), OBI tries these
backup receive hooks in order: Tokio `UnboundedReceiver::poll_recv`, `chan::Rx::recv`,
and finally `list::Rx::pop`. Each lower hook requires a matching HTTP/1
`Client::poll_msg` or `Dispatcher::poll_write` scope. Tokio `chan::Rx::drop` can
replace Hyper's receiver destruction hook. OBI attaches
one complete path per request/response type and rolls back a failed attachment
before trying the next path.

A sending task with no context takes the request that an ancestor of its thread
is serving. A `reqwest::blocking` client sends from a runtime thread of its own,
which the first request that uses the client starts, often from a
`spawn_blocking` closure. The sending thread's own request is not used: on a
Tokio worker it can belong to another task. A blocking client that outlives its
request takes whatever request that ancestor serves at the time of each send.
A copy whose request has ended stays expired and gets no parent.

This handoff applies only to HTTP/1's non-cloneable sender. HTTP/2's cloneable
senders can reserve positions concurrently and are not handled by these probes.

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

- With HTTP/2, a pooled connection reused while the request that spawned it is
  still running still parents the new call with that request. The new call stays
  in that request's trace until its response stream ends. For HTTP/1, the
  [Hyper HTTP request handoff](#hyper-http-request-handoff) copies the new
  caller's context for each queued request instead.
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

## Work that task tracking does not follow

OBI normally passes a request on when a task is created, and only where it has
a probe on that creation. The
[Hyper HTTP request handoff](#hyper-http-request-handoff) also passes context
to an existing HTTP/1 connection task for each queued request. In these other
cases the request does not follow the work, and a call can get no parent or the
request of another task:

- Work handed to a task that outlives the request, other than the supported
  HTTP/1 connection handoff: a call on a pooled HTTP/2 connection of a shared
  `reqwest::Client` that another request opened, or a job sent over a channel
  to a long-lived worker task. The hand-off is not a spawn, so the request does
  not reach that task. The call has no parent once the request that spawned the
  task has answered, and that request as its parent until then: see
  [Tasks that outlive their request](#tasks-that-outlive-their-request).
- A `std::thread` that a handler starts, or a thread pool started inside a
  request. The thread never polls a task, so its calls take the request that
  the thread that created it is serving at that moment.
- A `LocalSet` task, when an optimized build inlines both functions OBI could
  see it at: the task allocation, and the function that adds the task to its
  `LocalSet`, whose return value is the task. Every spawn on a `LocalSet`
  passes through both (`tokio::task::spawn_local`, which `actix_web::rt::spawn`
  also calls, and the `LocalSet::spawn_local` method), and the compiler emits
  them once per future type. A debug build is covered.
- A `spawn_blocking` closure, when an optimized build inlines both its task
  allocation and the function that submits the task to the blocking pool. That
  function is not generic: a call from another crate can inline it only with
  link-time optimization, a call from Tokio itself (a file operation, a DNS
  lookup, the start of a worker thread) in any optimized build.
- A runtime worker thread started while a request is served: the one
  `tokio::task::block_in_place` starts, or the workers of a runtime built in a
  handler. Tokio runs a worker as a blocking task, created on the calling
  thread like a `spawn_blocking` closure, so that task takes the caller's
  request. What the worker does between two task polls (a log line, a park
  callback, a future dropped at shutdown) points to that request until its
  response starts.

## Log enrichment

When log enrichment and Tokio task tracking are both enabled for a Rust
service, OBI can add the current task’s trace and span IDs to logs written to
stdout or stderr. A task can yield and resume on another worker and still log
with the same context. OBI looks up the context when the write occurs, so a
logger that queues records for a dedicated writer thread loses the originating
task’s context.
See [trace-log correlation](trace-log-correlation.md#rust-tokio-task-polls).

## Rustls plaintext capture

Rustls probes expose accepted plaintext writes and consumed plaintext reads to
the generic protocol decoders. The probes bind Rustls cipher
objects to sockets during encrypted I/O and refresh those bindings after packet
processing. On Rustls 0.22.1+, the deframer's initialized buffer can also identify
the socket that supplied encrypted input. Older versions rely on handshake writes.

Capture requires identifiable Rustls versions, matching recorded offsets across
feature variants, and retained symbols for binding.

The focused live test covers both TLS directions, both HTTP versions, current-
and multi-thread Tokio runtimes, keep-alive reuse, concurrent requests and
application headers with the socket injector enabled:

```sh
cargo build --locked --manifest-path internal/test/integration/components/rustls/Cargo.toml
go test -c -tags privileged_tests -o /tmp/obi-rustls.test ./pkg/internal/ebpf/generictracer
sudo env OBI_RUSTLS_TEST_BINARY="$PWD/internal/test/integration/components/rustls/target/debug/obi-rustls-test" \
  /tmp/obi-rustls.test -test.v -test.run '^TestRustlsPlaintextCapture$'
```

Use `cargo build --release` and `target/release/obi-rustls-test` to check optimized
symbol retention. The fixture's pinned dependency graph is independent of the
offset generator's fixtures.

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
`make update-offsets` includes this target. `make docker-update-rust-offsets`
provides the cross compilers in a container; the scheduled CI job runs the native
target with its build tools installed.
The CI update has a four-hour generation budget and saves completed measurements
and Cargo dependencies even after failure. A later run on the same checked-in
baseline restores that checkpoint and skips completed cases; incomplete updates
do not open a PR. Logs include measurement timings.
`-clean-builds` bounds disk use by removing previous Rustls build products and
each generated fixture directory after its target measurements finish, including
already measured cases and failed or cancelled measurements. Dependency snapshots and saved
measurements remain available for the next run.
Generator source changes do not trigger rebuilds. Use `-force` to remeasure
recorded cases after an extractor or fixture correction; combine it with `-case`
and `-targets` to limit the work. A forced measurement replaces the offsets
recorded for its architecture, Rustls version, and feature variant by any
compiler.

The database stores each distinct type layout once, keyed by architecture,
Rustls version, and feature coverage independently of the compiler version.
Compiler records retain measurements and identify executables
that retain only a compiler commit. Stable Rust 1.97+ support is checked separately.
On each pull request targeting `main` or a release branch, and on pushes to those
branches, CI builds the newest recorded Rustls release with the latest stable
rustc on amd64 and arm64. The canary uses the recorded dependency locks and
compares every measured field for each feature variant with the checked-in offsets.
A mismatch fails CI. Run the native check locally with:

```sh
rustup update stable --no-self-update
go test -tags=rust_offset_canary -run '^TestRustlsOffsetCanary$' -count=1 -v ./scripts/rust-offsets
```

The scheduled updater still measures each Rustls patch individually because
private layouts can change within a minor release.
Conflicting measurements for the same architecture, library version, and feature
variant are rejected, including conflicts measured with different compilers.
`-force` replaces the recorded offsets once per case and target, so compilers
measured later in the same run are still checked against the replacement.

The fixtures measure combinations of `tls12`, `quic` (before 0.22), and
`secret_extraction` (0.20.7 through 0.21). `std` is required for the buffered
reader in 0.23. New Rustls minors require an audit of feature-dependent fields.

## Testing wrong parents

A worker runs unrelated requests in turn, so a wrong parent only shows under
concurrent load. The `TestRustTokio*` suites in
`internal/test/integration/rust_tokio_test.go` send a burst of concurrent
requests for one request shape at a time: `tokio::spawn`, `spawn_blocking`, a
`std::thread`, a pooled client and others. Every request carries its own trace
ID and makes one backend call. The backend answers with the `traceparent` it
received, so the test sees which request’s trace each call carried.

No call may carry the trace of another request. The shapes task tracking covers
must also reach a floor of calls that carry their own request’s trace: 90% of
them. A local run reaches all of them, and the rest is room for a loaded CI
runner, where a call may lose its parent. The other shapes may leave a call in
a trace that no request sent. The test compares trace IDs only, so it does not
see the parent span of such a call. A shape that waits for a fix logs its
counts and is skipped: see
[Work that task tracking does not follow](#work-that-task-tracking-does-not-follow).

The pooled client runs twice. With one request at a time, no call may carry
another request’s trace; before OBI ended a copied request at its response,
every call on a reused connection did. Under concurrent load, a connection
opened while another request runs still gives a few such calls (see
[Tasks that outlive their request](#tasks-that-outlive-their-request)), so
that run only logs its counts.

`TestRustTokioMultiThread` runs axum on a multi-thread runtime and
`TestRustTokioCurrentThread` runs actix-web, which has one current-thread
runtime per worker. Their `Debug` variants run the same shapes against a debug
build, where none of the Tokio functions OBI attaches to is inlined. A shape
that fails only because of inlining is skipped in the release suite and gated
in the debug one. No shape needs that today. `spawn_local` is gated in both:
for its futures, the release build of the test server keeps the function that
adds a task to its `LocalSet` out of line. If a compiler or dependency update
inlines it, the release case fails and needs that skip.

The axum suites are skipped on a kernel without `bpf_loop` (before 5.17).
`axum::serve` first detects the HTTP version of a connection: hyper-util's
`auto` connection builder reads up to 24 bytes alone. OBI finds a
`traceparent` inside a later read only with its `bpf_loop` header scan: see
[HTTP/1 header scan window](context-propagation.md#http1-header-scan-window).
On such a kernel the first request of a connection to a service that uses
`axum::serve` starts a new trace instead of joining the caller's, when its
context comes only in the `traceparent` header.

The suites build their servers with one pinned rustc. The probes read Tokio's
arguments from fixed registers, so `TestRustTokioTaskInheritance` in
`pkg/internal/ebpf/generictracer` runs on every compiler of the `rust-context`
CI job, including the latest stable (command in that job). It makes one child
task per run, with `tokio::spawn`, `spawn_local` or `spawn_blocking`, and checks
that the poll probe finds the child under the address its creation probes
stored. For the last two it first looks for the function their creation hook
attaches to for the child: a compiler that inlines it fails the test, which
could otherwise pass on the allocation probe alone. It does not check
concurrent load or how a new compiler inlines the servers' code.

Run the suites with:

```sh
go test -v -run '^TestRustTokio' -timeout 30m ./internal/test/integration/
```
