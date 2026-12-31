#!/usr/bin/env bash
# Copyright The OpenTelemetry Authors
# SPDX-License-Identifier: Apache-2.0

set -Eeuo pipefail

: "${ARCH:?ARCH is required}"
: "${COMPARE_OUTCOME?COMPARE_OUTCOME must be set}"
: "${GITHUB_STEP_SUMMARY:?GITHUB_STEP_SUMMARY is required}"
: "${GITHUB_OUTPUT:?GITHUB_OUTPUT is required}"

report="${1:-testoutput/compatibility.json}"
report_valid=false
{
  printf '## Go API compatibility: linux/%s\n\n' "$ARCH"
  printf 'The public root-module Go API is checked. New incompatibilities and incomplete comparisons fail CI. Inherited findings do not fail the PR assessment.\n\n'
  if [[ ! -s "$report" ]]; then
    printf '**INCOMPLETE:** no report was produced; check prerequisite jobs and logs.\n'
  elif ! jq -e '.format_version == 2 and (.findings | type == "array") and (.existing_findings | type == "array") and (.unclassified_changes | type == "array") and (.existing_unclassified_changes | type == "array") and (.baselines | type == "array") and (.required_release | IN("patch", "minor", "major", "incomplete"))' "$report" >/dev/null; then
    printf '**INCOMPLETE:** the report is malformed; check the comparison logs.\n'
  else
    report_valid=true
    jq -r '
      "Minimum Go API release class: **\(.required_release)**\n",
      (if .error == null and ((.findings | length) + (.unclassified_changes | length)) == 0
       then "No incompatible or unresolved public Go API changes introduced by this PR."
       else "Introduced findings: **\(.findings | length)** incompatibility entries and **\(.unclassified_changes | length)** unresolved entries."
       end),
      "Inherited findings: **\(.existing_findings | length)** incompatibility entries and **\(.existing_unclassified_changes | length)** unresolved entries.",
      (if .error != null
       then "\n**INCOMPLETE:** the comparison could not be completed.\n\n\(.error)"
       else empty
       end)
    ' "$report"
  fi
} >> "$GITHUB_STEP_SUMMARY"
if [[ "$COMPARE_OUTCOME" != success ]]; then
  printf '::error::Go API comparison failed or did not complete. See the report and logs.\n'
fi
if [[ "$COMPARE_OUTCOME" == success && "$report_valid" == true ]] && jq -e '.error == null and (.baselines | length > 0)' "$report" >/dev/null; then
  printf 'verified=true\n' >> "$GITHUB_OUTPUT"
fi
