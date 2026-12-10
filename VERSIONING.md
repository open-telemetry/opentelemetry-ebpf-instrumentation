# Versioning

This document defines the versioning and stability policy for OpenTelemetry eBPF Instrumentation (OBI).

OBI follows [Semantic Versioning 2.0.0](https://semver.org/), subject to the
[security-related changes exception](#security-related-changes), and Go semantic
import versioning.

## Current status

Core OBI is on the `v1` release line. The compatibility and release rules below
apply to its stable user-facing surfaces:

- the `go.opentelemetry.io/obi` Go module
- the `obi` binary and published container image contents
- published container images corresponding to a release tag
- configuration files, configuration schema, flags, and environment variables
- build-time support for Go versions when consuming OBI as a Go module
- runtime support for kernels, libraries, runtimes, and other instrumented environments

[TELEMETRY.md](./TELEMETRY.md) defines the stable telemetry surface, including
its OTLP and Prometheus representations. Telemetry stability is determined by
the resolved registry, not by the core module's major version.
[SUPPORT_MATRIX.md](./SUPPORT_MATRIX.md) defines supported environments and
artifact platforms. Explicitly documented development or experimental surfaces
and exclusions retain their stated status; `v1` does not promote them to stable.

Users should pin to semver release tags and review release notes before
upgrading. The moving `latest` image tag is outside the compatibility contract.

## Release scope

The default policy is to keep the core OBI release line versioned together.

A release tag `vX.Y.Z` identifies one coherent core OBI release across:

- the root Go module
- release binaries
- release container images
- the generated configuration schema and documented configuration behavior

The Collector receiver is a separate Go module, `go.opentelemetry.io/obi/collector`,
with its own `v0` version line and tags of the form `collector/vX.Y.Z`. It depends
on the root module but is not part of the core OBI release line. The receiver's
package import path remains `go.opentelemetry.io/obi/collector`.

The first split receiver release is `collector/v0.15.0` and requires root
`v0.15.0`. Both modules need to be released together for existing receiver
users to upgrade with `go get -u`: root `v0.15.0` removes the package, and
`collector/v0.15.0` provides it at the same import path. RC tags on their own
do not make the new module discoverable through a plain `go get -u`.

## Version numbers before v1

This section applies to historical core OBI `v0` releases and modules still on
their own `v0` line, such as the Collector receiver. It does not apply to core
OBI `v1` releases.

For those `v0` releases:

- breaking changes are allowed in minor releases
- patch releases are for backward-compatible fixes, security fixes, documentation, packaging corrections, and similar low-risk changes
- pre-release tags such as `-rc1` may be used for release candidates

For `v0` releases:

- bump the minor version for incompatible changes to public packages, flags, config, defaults with user-visible behavioral impact, telemetry shape or naming, support expectations, or release artifact behavior
- bump the patch version for backward-compatible fixes only

## Compatibility and release rules after v1

These rules apply to the stable core OBI surfaces described under
[Current status](#current-status). The [telemetry corrections](#correctness-fixes)
and [security fixes](#security-related-changes) allowed below qualify both the
release and surface-specific rules within their stated limits.

### Major version bumps

A major version bump is required for any breaking change to a stable surface,
except for the [telemetry corrections](#correctness-fixes) and
[security fixes](#security-related-changes) allowed below. This includes:

- Go module API changes such as removing or renaming exported packages, functions, methods, types, fields, or constants, or changing their behavior incompatibly
- changes that require a new semantic import version path for `v2+`
- CLI changes such as removing or renaming commands, subcommands, flags, flag values, environment variables, or configuration locations, or changing their meaning incompatibly
- configuration changes such as removing or renaming fields, changing field types, changing serialized names, making validation stricter for previously valid configurations, or changing defaults in a way that changes behavior for existing valid configs
- emitted telemetry changes such as renaming or removing stable spans, metrics, resource attributes, span attributes, metric names, metric units, or attribute keys in ways that break queries, alerts, dashboards, or downstream processors
- binary and image contract changes such as materially changing invocation or packaging expectations, or changing the functional contract of a stable image tag
- support matrix changes that drop support for a previously supported kernel, distro, architecture, container environment, language runtime, or instrumented library version, unless that support was explicitly documented as Development-only or otherwise outside the compatibility contract

### Minor version bumps

A minor version bump is allowed for backward-compatible additions and behavior-preserving improvements to stable surfaces. This includes:

- adding new exported Go APIs
- adding new commands, flags, environment variables, and configuration fields that are optional
- adding new telemetry, attributes, or instrumentation coverage without changing the meaning of existing stable telemetry
- broadening the supported platform or runtime matrix
- adding new binaries or images without altering the contract of existing ones
- changing defaults only when the old behavior remains available and existing valid configurations continue to behave compatibly by default

### Patch version bumps

A patch version bump is allowed only for backward-compatible fixes that do not
require user migration, telemetry corrections described under
[Correctness fixes](#correctness-fixes), or security fixes meeting the
[security-related changes exception](#security-related-changes). This includes:

- bug fixes that preserve public contracts
- security fixes
- packaging or build fixes that do not change the stable artifact contract
- documentation-only changes
- dependency updates that do not create observable incompatibility in stable surfaces

### Correctness fixes

A correctness fix can change observable behavior, including for an unchanged
configuration, and remain patch-compatible when it corrects behavior outside
the documented stable contract while preserving all applicable guarantees. For
example, correcting span parentage can qualify when prior parent relationships
are unspecified by the stable contract and the fix brings emitted spans into
line with their documented semantics ([TELEMETRY.md](./TELEMETRY.md#compatibility-caveats)).

Telemetry bugs that violate the semantic-convention version OBI claims to
implement may be fixed in minor or patch releases, including when the fix changes
output for an unchanged configuration. For example, telemetry emitted by default
may be made opt-in when that version specifies it as opt-in. The fix must identify
the violated requirement and document the behavior change and any required user
action in the release notes. Changes introduced by adopting a newer
semantic-convention version follow the normal compatibility rules.

Apart from these telemetry corrections, changing a stable configuration default
so an unchanged, valid configuration behaves materially differently requires a
major release unless the [security-related changes exception](#security-related-changes)
applies. A compatible fix can add a rollback setting while preserving existing
configuration defaults.

An opt-out can mitigate an unexpected effect -
the applicable contract determines compatibility.
A compatible fix may offer its opt-out in Config v2 only.
Config v1 remains frozen, with its applicable guarantees intact;
deprecation likewise preserves applicable guarantees.

### Security-related changes

OBI adopts the OpenTelemetry client policy for
[security-related changes](https://opentelemetry.io/docs/specs/otel/versioning-and-stability/#security-related-changes).
A minor or patch release MAY include an incompatible security fix to
implementation behavior, configuration defaults or accepted values, or supported
runtime or dependency versions, even when the previous contract was documented.
This includes adopting such fixes from dependencies.

The fix MUST mitigate a concrete, identified security risk, and incompatibility
MUST be limited to what that mitigation requires. Performance improvements or
resource savings alone do not qualify. Security safeguards may affect emitted
telemetry, for example by limiting oversized values or dropping unsafe records.

Existing source compatibility guarantees, including SDK plugin interfaces, MUST
be preserved. OBI's [Go ABI policy](#go-module-api) remains unchanged. The fix MUST
follow OpenTelemetry's [error-handling requirements](https://opentelemetry.io/docs/specs/otel/error-handling/).
This exception MUST NOT be used to remove or rename public APIs, change API
signatures, remove or rename configuration parameters, redefine semantic
conventions, bypass signal deprecation or removal requirements, or introduce
unrelated incompatibilities.

Release notes MUST explain the risk and mitigation, identify affected behavior,
settings, and runtime or dependency requirements, compare the old and new
behavior and requirements, and describe required user actions. Include any newly
rejected input or configuration and any telemetry truncation or loss. Where safe
and feasible, maintainers SHOULD offer an override or another migration path.
Release notes MUST describe available migration paths and the security cost of
restoring earlier behavior. An override does not make an incompatible fix
backward compatible; this explicit exception permits it.

For example, the [Go OTLP exporter security fix](https://github.com/open-telemetry/opentelemetry-go/pull/9273)
makes an endpoint's `https://` scheme take precedence over a conflicting
`OTEL_EXPORTER_OTLP_INSECURE=true`, preventing plaintext transmission of telemetry
and authentication headers. Adopting it can stop exports to a plaintext-only
collector despite an unchanged configuration. It qualifies for this exception
when the release notes explain the transport change and migration options,
including the security implications of explicitly choosing plaintext.

### Surface-specific rules after v1

#### Go module API

OBI does not guarantee forward ABI compatibility for Go module consumers. Unless explicitly stated otherwise, compatibility guarantees for Go packages are source-level API guarantees, and consumers should expect to recompile against the version they use.

Allowed in minor releases:

- additive exported APIs
- implementation fixes
- internal refactors
- new packages

Not allowed before a major release:

- removing exported symbols
- adding methods to exported interfaces
- changing function signatures
- changing type semantics incompatibly
- moving packages incompatibly
- adding required dependencies that create import path or version conflicts for consumers

#### CLI and environment variables

Allowed in minor releases:

- new commands
- new optional flags
- new optional environment variables
- clearer output
- additive machine-readable fields

Not allowed before a major release:

- removing or renaming commands, flags, or environment variables
- changing exit code meaning
- changing stdout or stderr contracts relied on by automation
- changing defaults in a way that alters existing invocation behavior, except for
  [telemetry corrections](#correctness-fixes) and [security fixes](#security-related-changes)
  allowed above

#### Configuration file and schema

Allowed in minor releases:

- new optional fields
- relaxed validation
- new accepted enum values
- additive schema metadata

Not allowed before a major release:

- removing or renaming fields
- changing field meaning
- changing serialized names
- making validation stricter for previously valid configs
- changing defaults so an unchanged config produces materially different behavior,
  except for [telemetry corrections](#correctness-fixes) and
  [security fixes](#security-related-changes) allowed above

#### Emitted telemetry

[TELEMETRY.md](./TELEMETRY.md) is the source of truth for the stable v1 telemetry surface and identifies which registry entries and exporter representations receive these guarantees. The rules below apply only to that stable surface.
Telemetry corrections follow the [correctness-fix rules](#correctness-fixes).

Allowed in minor releases:

- new spans
- new metrics
- new optional attributes
- additive semantic detail that does not break existing queries or time series identity

Not allowed before a major release:

- renaming or removing stable telemetry
- changing attribute keys
- changing metric units
- changing aggregation meaning incompatibly
- adding attributes in a way that unexpectedly breaks apart existing stable time series

#### Binaries and release artifacts

Allowed in minor releases:

- additional packaged artifacts
- additive metadata
- implementation changes that preserve invocation and packaging expectations

Never allowed:

- removing a published stable artifact
- changing archive layout incompatibly
- changing required runtime assumptions incompatibly
- making the same named artifact behave as a different product

#### Container images

Allowed in minor releases:

- base image refreshes
- security updates
- additive labels or metadata
- compatible startup improvements

Never allowed:

- changing entrypoint or command behavior incompatibly
- removing stable semver image tags; this does not apply to the moving `latest` tag, which is not stable and is not part of the compatibility contract
- changing image contents in ways that break documented usage for the same contract

#### Support matrix

Allowed in minor releases:

- adding support for new kernels, distros, runtimes, architectures, and instrumented libraries

Not allowed before a major release:

- removing previously supported environments from a stable support matrix, except where this policy explicitly carves out security or upstream end-of-life exceptions

#### Go version support for module consumers

Allowed in minor releases:

- adding support for newer Go versions
- dropping support for a Go minor version that is no longer supported by the Go project, provided maintainers give advance notice before the release that removes that support

Not allowed before a major release:

- dropping support for a Go version that is still supported by the Go project, unless that version was explicitly outside the OBI compatibility contract

## Special cases

The following areas require explicit care because users may otherwise assume stronger guarantees than OBI can realistically provide:

- eBPF and runtime coupling: kernel behavior, symbol layouts, JIT or runtime internals, and third-party library changes can affect instrumentation without any Go API change
- Go version support for module consumers is a build-time compatibility concern and is distinct from runtime support for the shipped binaries and container images
- support matrix changes: dropping an old kernel, distro, container runtime, language runtime, or library version may be a breaking change
- auto-instrumentation defaults: changing default enabled instrumentation, attribute sets, or span or metric naming can be breaking from the user's point of view
- generated configuration artifacts: changes to `devdocs/config` and configuration validation are part of the public surface when configuration is stable
- image tags: `latest` is a moving, non-stable tag and is not part of the compatibility contract; the semver release tag is

## Deprecation

Once a surface is stable, deprecations MUST be documented before removal. Publicly stable artifacts and stable image tags MUST NOT be removed once published.

Deprecation notices, migration guides, and telemetry schema transformations do
not waive the release rules for breaking changes to stable surfaces.
