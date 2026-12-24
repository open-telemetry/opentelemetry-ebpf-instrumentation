# AGENTS.md

## Purpose

This repository provides eBPF-based instrumentation for applications and integrates with OpenTelemetry.

Agents operating on this repository must produce small, correct, and reviewable changes that respect the existing architecture and development workflow.

For an overview of the data pipeline and component relationships, start with [devdocs/pipeline-map.md](devdocs/pipeline-map.md).
For Java agent changes, see [devdocs/java-agent-design.md](devdocs/java-agent-design.md) for runtime boundaries and development conventions.
If DeepWiki MCP is configured in the agent environment, agents may also consult the [DeepWiki repository page](https://deepwiki.com/open-telemetry/opentelemetry-ebpf-instrumentation) for additional architecture and codebase context.

When repository files do not fully answer a question, prefer these references:

- [eBPF reference documentation](https://docs.ebpf.io/linux/)
- [OpenTelemetry documentation and specifications](https://opentelemetry.io/docs/)

Prefer repository code and local documentation when there is any discrepancy with external references or summaries.

## Task-oriented starting points

- **Plan, implement, or review any PR:** read [VERSIONING.md](VERSIONING.md) and apply its compatibility and release rules; follow the [compatibility check](#compatibility-check) below.
- **Understand how data flows through OpenTelemetry eBPF Instrumentation (OBI):** start with [devdocs/pipeline-map.md](devdocs/pipeline-map.md), then follow the named components into `pkg/` and `pkg/internal/`.
- **Change or investigate network, application, or stats metrics:** read [devdocs/metrics.md](devdocs/metrics.md); for eBPF map and probe metrics, also read [devdocs/bpf-metrics-collection.md](devdocs/bpf-metrics-collection.md).
- **Work on a protocol or runtime:** check the relevant documentation under [devdocs/protocols/](devdocs/protocols/) or [devdocs/runtimes/](devdocs/runtimes/) and trace the implementation from there.
- **Change configuration:** follow the [Config v1 to v2 migration guide](devdocs/config/version-2.0/migration.md); Config v1 is frozen.
- **Work on eBPF code:** inspect the subsystem under `bpf/` and its loader under `pkg/internal/ebpf/`; do not edit generated bindings or `bpf/bpfcore/` files.
- **Use a coding agent:** read [devdocs/ai-tooling.md](devdocs/ai-tooling.md) for setup-specific notes. The repository rules in this file remain authoritative.

## Repository Layout

```
bpf/               eBPF C programs, maps, and shared headers
  bpfcore/         vmlinux.h and BPF core helpers
  common/          Shared headers (scratch_mem.h, pin_internal.h, …)
  maps/            Map definitions shared across programs
  <subsystem>/     One directory per eBPF program (generictracer, gotracer, tpinjector, …)
cmd/               Go binary entry points (obi, k8s-cache, …)
pkg/               Public Go packages
pkg/internal/      Internal Go packages; ebpf/ subdirectory holds per-subsystem loaders
internal/          Integration test infrastructure
  test/integration/ Integration tests
configs/           Example and default configuration files
```

Generated files (never edit manually):

- `*_bpfel.go`, `*_bpfeb.go` — Go bindings produced by `bpf2go` from eBPF C source
- `*_bpfel.o`, `*_bpfeb.o` — Compiled eBPF bytecode
- `bpf/bpfcore/` — Copied and auto-generated files; do not edit anything in this directory

Do not assume boundaries can be changed without explicit instruction.

## Rules

- Keep changes minimal and scoped to the task.
- Do not include unrelated edits, formatting changes, or cleanup.
- Follow existing code patterns and structure.
- Prefer consistency with surrounding code over stylistic changes.
- Do not introduce unnecessary abstractions.
- Refactors are allowed only when they are directly relevant to the task.

If the task is unclear or underspecified, ask for clarification before making changes.

## Compatibility check

Every PR must comply with [VERSIONING.md](VERSIONING.md), the source of truth
for stability and release rules, including the Collector receiver's separate
version line.

Before implementation and again before submitting or approving a PR:

1. Identify observable effects on the user-facing surfaces listed in the policy,
   including effects of internal refactors and dependency updates. For affected
   contracts, consult [TELEMETRY.md](TELEMETRY.md),
   [SUPPORT_MATRIX.md](SUPPORT_MATRIX.md), or the relevant configuration docs.
   Cite the documented classification or exclusion before treating a surface as
   unprotected.
2. Compare base and head behavior against the intended release's rules. Preserve
   compatibility or flag violations as blockers; do not silently expand the task
   to a major release or weaken the stability contract to accommodate a change.
3. Add the migration guidance, deprecation notices, release notes, and generated
   documentation required by the affected contract. For emitted telemetry, follow
   the [telemetry schema requirements](#telemetry-schema) below.
4. Include a concise compatibility assessment in the PR description: affected
   surfaces, stability evidence, required release level, and relevant validation.
   If no user-facing contract changes, explain why in one sentence. Validate
   changed behavior with relevant regression coverage; for documentation-only
   changes, follow the Markdown validation requirement below.

Do not declare a PR ready or approve it while a versioning violation or an
unresolved stability question remains.

## GitHub Communication

Write issue and pull request descriptions, reviews, and comments for human
readers. Keep them concise, specific, and easy to scan. Lead with the relevant
point, use short paragraphs or lists when helpful, and include only the context
needed to understand or act on the message. Do not post generated wall-of-text
reports, exhaustive restatements of the code, or a play-by-play of the work.

Keep bug reports and implementation discussions separate:

- Bug reports focus on the problem, observed and expected behavior, a minimal
  reproducer, and the root cause if known.
- Do not include detailed implementation proposals, patch walkthroughs, or
  speculative fixes in bug reports.
- Do not frame an issue in a way that presupposes a particular solution or
  biases contributors towards a specific implementation.
- Discuss implementation details in PRs, in the context of actual code.
- High-level design discussions for nontrivial or architectural changes remain
  appropriate, as described in [CONTRIBUTING.md](CONTRIBUTING.md#issues).

## Validation

Before proposing changes, ensure the repository generates required artifacts, passes validation, and compiles successfully.

Preferred validation targets:

- `make verify` for the main validation flow
- `make build` when generation and compilation are also required
- `make generate` or `make docker-generate` when any `.c` file in `bpf/` is added or modified

Use `make lint`, `make test`, and `make compile` for targeted iteration when a full validation run is unnecessary.

For Markdown-only changes, run `make lint-markdown`.

C code must be formatted and linted before proposing changes. Run `make install-hooks` to install pre-commit hooks that enforce this automatically, or run `make docker-clang-format` and `make docker-clang-tidy` manually to use the same LLVM version as CI (`make clang-format` and `make clang-tidy` use the local tools).

Run `make docker-coccicheck` when changing eBPF code or the Coccinelle rules in `scripts/coccinelle/`; it fails on any match of a rule.

Integration tests live in `internal/test/integration/`:

```
go test -v -run <TestName> -timeout 10m ./internal/test/integration/
```

Do not propose changes that fail local validation.

## Telemetry schema

OBI publishes an OpenTelemetry telemetry schema under `site/schemas/obi/` and
emits a `schema_url` on its telemetry. Cutting a new version and bumping the
emitted URL (`OBISchemaURL`) are automated at release prep (`make prerelease` runs
`make generate-schema-next`), and `make check-schema-files` guards their
consistency in CI.

Reference docs for what OBI emits are rendered from the same registry into
`site/docs/` by `make generate-schema-docs`, which `make prerelease` also runs so
each release ships docs matching its registry. Between releases, rerun it and
commit the result whenever the registry changes; it is not verified in CI.

The one step that is not automated: recording **renames** of emitted attributes or
metrics as schema transformations. If a change renames emitted telemetry, it must be
recorded so consumers can convert across versions —
record it under "Pending transformations" in `devdocs/telemetry-schema.md`, which
the release owner drains into the new version's block at release prep ("Releasing
a new version"). A change the schema format cannot express — dropping an attribute
or a metric, or anything specific to the Prometheus exporter — goes under "Pending
release notes" in the same file instead. Neither can be enforced mechanically today, so it is the
contributor's and release owner's responsibility.

## Code Guidelines

These rules apply to all code in the repository.

- Clarity is paramount. Code must be easy to read and reason about.
- Prefer simple, explicit logic over clever or compact code.
- Design code to be orthogonal. Changes in one area must not introduce side effects in unrelated parts of the system.
- Avoid overlapping responsibilities. Each component should do one thing and do it well.
- Prefer composition of small, independent pieces over tightly coupled logic.
- Do not introduce hidden coupling between components.
- Functions must be small and focused. Split large functions when needed.
- Maintain clear structure and naming. Prioritize readability over brevity.
- Prefer early returns when they improve readability and reduce indentation depth.
- Use vertical spacing to separate logical blocks and improve readability. Do not compress unrelated logic into a dense block of code.
- Do not use magic numbers. Name constants or derive sizes from existing types and objects when possible.
- Do not introduce new implementations when equivalent functionality already exists in the repository or its dependencies. Search for and reuse existing utilities, helpers, or patterns — including those provided by external libraries already in use. Extend or adapt existing code instead of duplicating functionality.

Comments must be minimal:

- Do not add comments that restate the code.
- Prefer clearer code over explanatory comments.
- Add comments only when they provide necessary context, explain non-obvious behavior, or document verifier, kernel, or ABI constraints.
- Do not write a doc comment for every function, type, or constant. Unexported identifiers need none unless the comment carries information the name and signature do not, such as a non-obvious contract, a reason, or a constraint. The Go convention of documenting every identifier applies to exported API only.
- A comment must add information beyond the identifier name and signature. The conventional Go doc prefix (`// Name returns …`) is fine when the rest says something non-obvious. Bad: `// skipDigits reports whether it skipped at least one digit.` Good: no comment, or one that states why.

## Go Guidelines

- Avoid unnecessary interfaces. Do not introduce interfaces unless they are needed for an existing design boundary, multiple implementations, or tests.
- Avoid over-abstraction. Prefer concrete types and straightforward code.
- Do not introduce new layers, wrappers, or indirection without a clear need.
- Respect existing package boundaries and responsibilities.

## eBPF / C Guidelines

- Apply modern C best practices with readability and maintainability as the priority.
- Prefer `const` correctness wherever possible.
- Use the narrowest appropriate integer type. Prefer unsigned types for sizes, counts, indexes, bitfields, and values that cannot be negative. Use signed types only when signed semantics are required.
- Prefer enums over macros for constants. Avoid macros unless they are strictly necessary.
- Use `sizeof(*ptr)` when it improves correctness and maintainability.
- Prefer deriving sizes with `sizeof` over introducing separate size constants when the size can be obtained directly from the object or type.
- Buffers and raw memory chunks must use `unsigned char *`, not `u8 *`.
- Initialize variables as locally as possible and keep their lifetime narrow.
- Maps that are not explicitly pinned for external use must default to `OBI_PIN_INTERNAL` (defined in `bpf/common/pin_internal.h`).
- Dependencies between eBPF C sources flow from tracers to common code, never the other way. Tracer-specific directories (`generictracer`, `gotracer`, `tpinjector`, …) may include from `bpf/common/`, `bpf/logger/`, `bpf/maps/`, `bpf/pid/`, and `bpf/shared/`; those shared directories must not include from a tracer-specific directory. Every map a header defines is emitted into each ELF that includes it, so a common header that pulls in a tracer's header adds that tracer's maps to unrelated tracers. If common code needs something that lives in a tracer, move the shared piece into common instead. Enforced by `make lint-bpf-includes` (`scripts/lint-bpf-includes.sh`).
- A map that no program of an object references must not be emitted into that object: keep a map in a header that only its users include. Enforced by `make lint-bpf-maps` (`tools/lint-bpf-maps`); see [devdocs/bpf-unused-maps.md](devdocs/bpf-unused-maps.md) for how to fix a failure and when an allowlist entry is right.
- Use `SCRATCH_MEM`, `SCRATCH_MEM_TYPED`, and `SCRATCH_MEM_SIZED` for scratch memory patterns instead of introducing ad hoc temporary buffers (defined in `bpf/common/scratch_mem.h`).
- For tail calls, prefer `bpf_tail_call_static(...)`. Define tail call program arrays in the eBPF C code unless there is a clear reason not to.
- Use `bpf_probe_read_kernel` for kernel memory, `bpf_probe_read_user` for user memory, and default to `bpf_probe_read` only when writing genuinely generic code that must handle both cases.
- OBI requires kernel 5.8 or higher with BTF enabled. RHEL-based distributions (RHEL8, CentOS 8, Rocky8, AlmaLinux8) are supported via kernel 4.18 with backported eBPF patches. Do not use helpers or features unavailable in the minimum supported kernel unless gated by a runtime check.
- Respect verifier limitations and kernel compatibility.
- Avoid patterns that increase verifier complexity or risk rejection.
- Keep programs simple and predictable.

## BPF debug logging

Unless the task specifies otherwise, add or refine debug logs in the BPF path
being changed only when they help diagnose a failure or explain an unusual
outcome. Preserve existing prints unless the task calls for changing them.

- Check callers, filtering, and how often the condition can occur. Log after
  the relevant PID, connection, or request checks. Keep routine successes,
  expected misses, and repeated failures on hot paths quiet.
- Include the operation and available context, such as the helper error,
  correlation ID, size, or offset. Reuse values already available and keep
  application payloads out of new logs.
- Follow [BPF print format](devdocs/bpf-print-format.md) and use the existing
  debug macros. Keep messages within the 80-byte record, including the function
  suffix and NUL, and use at most three format arguments.
