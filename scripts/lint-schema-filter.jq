# Filters `weaver registry check` JSON diagnostics down to the ones that must
# fail `make lint-schema`, removing only the expected findings below.
#
# 1. UnstableFileFormat we accept UnstableFileFormat for "definition/2" due to the migration process.
#
# 2. DeprecatedIncludeUnreferencedWarning: weaver 0.25 deprecated the
#    `--include-unreferenced` flag. OBI no longer relies on it — the emitted
#    metrics, spans, and resource entities now reference every override and
#    marker group, so nothing drops from resolution and live-check runs
#    without the flag. `--future` can still surface the deprecation notice, so
#    it is filtered defensively.
#
# 3. V1DependencyUsesV1Path: weaver 0.29 warns when a definition/2 registry
#    depends on a definition/1 registry and falls back to the V1 resolution
#    path under `--v2`. OBI pins upstream semconv v1.41.0 (which predates
#    definition/2), and `--future` promotes the warning to an error. Scoped to
#    the pinned upstream schema URL so unexpected V1 dependencies still fail.
#
# Any other diagnostic — including a duplicate attribute or metric, which the
# definition/2 registry no longer produces for its overrides — is kept and fails
# the lint. Covered by scripts/lint_schema_filter_test.go.
map(select(
  (
    (
      (.error.FailToResolveDefinition? // null) as $fail
      | ($fail.UnstableFileFormat? // null) as $unstable
      | $fail != null
        and $unstable != null
        and $unstable.file_format == "definition/2"
    )
    or
    (
      (.error.DeprecatedIncludeUnreferencedWarning? // null) != null
    )
    or
    (
      (.error.V1DependencyUsesV1Path? // null) as $v1dep
      | $v1dep != null
        and $v1dep.schema_url == "https://opentelemetry.io/schemas/1.41.0"
    )
  ) | not
))
