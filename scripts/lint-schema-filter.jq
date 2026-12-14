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
# The pinned upstream registries still use older manifest and group formats.
# Only accept their known migration diagnostics at dependency paths.
# Every other diagnostic, including a duplicate attribute or metric, fails lint.
# See scripts/lint_schema_filter_test.go for the accepted and rejected cases.
def upstream_path:
  type == "string" and startswith(".deps/upstream-");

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
      .error.FailToResolveDefinition?
      | ((.MissingManifestFileFormat.path | upstream_path)
        or (.MissingRequirementLevelWarning.path_or_url | upstream_path)
        or (.InvalidAttributeWarning.path_or_url | upstream_path))
    )
    or
    (
      (.error.DeprecatedIncludeUnreferencedWarning? // null) != null
    )
  ) | not
))
