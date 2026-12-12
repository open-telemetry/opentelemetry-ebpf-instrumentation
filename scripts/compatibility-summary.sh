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
surface='Go API'
coverage='Only the public root-module Go API is checked.'
if [[ "${COMPAT_COMMAND_INPUTS:-false}" == true ]]; then
  surface='Command input'
  coverage='Only flag declarations and direct OTEL_* reads in shipped command source are checked. Configuration-backed inputs and CLI behavior are not checked.'
fi
{
  printf '## %s compatibility: linux/%s (advisory)\n\n' "$surface" "$ARCH"
  printf '%s Enforcement is not enabled.\n\n' "$coverage"
  if [[ ! -s "$report" ]]; then
    printf '**INCOMPLETE:** no report was produced; check prerequisite jobs and logs.\n'
  elif ! jq -e '.format_version == 2 and (.findings | type == "array") and (.existing_findings | type == "array") and (.unclassified_changes | type == "array") and (.existing_unclassified_changes | type == "array") and (.baselines | type == "array") and (.required_release | IN("patch", "minor", "major", "incomplete"))' "$report" >/dev/null; then
    printf '**INCOMPLETE:** the report is malformed; check the comparison logs.\n'
  elif jq -e '.error != null' "$report" >/dev/null; then
    printf '**INCOMPLETE:** the comparison could not be completed.\n\n'
    jq -r '.error' "$report"
  else
    report_valid=true
    jq -r --arg surface "$surface" '
      "Minimum \($surface) release class: **\(.required_release)**\n",
      (if (.findings | length) == 0
       then "No incompatible \($surface | ascii_downcase) changes introduced by this PR."
       else "**Incompatible changes introduced: \(.findings | length)**. See the report for affected declarations."
       end)
    ' "$report"
  fi
} >> "$GITHUB_STEP_SUMMARY"
if [[ "$COMPARE_OUTCOME" != success ]]; then
  printf '::warning::%s compatibility is advisory; the comparison is incomplete or this PR introduces an incompatibility. See the report and logs.\n' "$surface"
fi
if [[ "$report_valid" == true ]] && jq -e '.error == null and (.baselines | length > 0)' "$report" >/dev/null; then
  printf 'verified=true\n' >> "$GITHUB_OUTPUT"
fi
