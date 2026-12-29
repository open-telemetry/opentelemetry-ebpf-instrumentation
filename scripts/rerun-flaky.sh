#!/usr/bin/env bash
# Copyright The OpenTelemetry Authors
# SPDX-License-Identifier: Apache-2.0

# CI Supervisor: evaluate failed workflow runs and rerun flaky failures.
# Called by .github/workflows/supervisor_rerun-flaky.yml
#
# Required environment variables:
#   GH_TOKEN       - GitHub token with actions:write and contents:read
#   RUN_ID         - The workflow run ID that failed
#   WORKFLOW_ID    - The triggering workflow ID
#   WORKFLOW_NAME  - The workflow name, independent of the run-name template
#   WORKFLOW_PATH  - The triggering workflow file in the repository
#   REPO           - The owner/repo string (e.g. open-telemetry/opentelemetry-ebpf-instrumentation)

set -euo pipefail

MAX_ATTEMPTS=2
# The hosted runner limit is also the default when timeout-minutes is omitted.
MAX_JOB_MINUTES=360
# GitHub allows five minutes for cancellation cleanup before forcing termination.
CANCELLATION_GRACE_SECONDS=$((5 * 60))
# Bound untrusted API input to the maximum portable signed 32-bit integer.
MAX_PORTABLE_SIGNED_INT=2147483647

if [[ ! "$RUN_ID" =~ ^[1-9][0-9]*$ ]]; then
  echo "Invalid GitHub run ID." >&2
  exit 1
fi

echo "Evaluating run ${RUN_ID} -- workflow: ${WORKFLOW_NAME}"

# --- Get run details ---
RUN_JSON=$(gh run view "$RUN_ID" --repo "$REPO" --json attempt,jobs,name)
if ! PARSED_RUN=$(jq -Rser --argjson max_portable_int "$MAX_PORTABLE_SIGNED_INT" '
  # A missing or inconsistent clock cannot establish a timeout.
  def timestamp:
    . as $value | fromdateiso8601
    | if . > 0 and todateiso8601 == $value then . else error("invalid timestamp") end;
  # Post-job cleanup can finish after the limit even when the step stopped early.
  def elapsed:
    if .conclusion == "cancelled" and .status == "completed" then
      try (
        (.startedAt | timestamp) as $start
        | (.completedAt | timestamp) as $end
        | ([.steps[]? | select(.conclusion == "cancelled") | .completedAt | timestamp] | min // $end) as $stop
        | ($stop - $start), ($end - $start)
      ) catch (0, 0)
    else 0, 0 end;

  . as $run_json
  # Validate the token before fromjson rounds it on jq 1.6.
  | ($run_json
    | capture("^\\s*\\{\\s*\"attempt\"\\s*:\\s*[1-9][0-9]*([eE][+]?[0-9]+)?\\s*,"))
  | ($run_json | fromjson)
  | if ((.attempt | type) == "number"
        and .attempt >= 1
        and .attempt <= $max_portable_int
        and (.attempt | floor) == .attempt
        and (.name | type) == "string"
        and (.jobs | type) == "array"
        and all(.jobs[];
          (.name | type) == "string"
          and (.name | length > 0 and (test("[[:cntrl:]]") | not))
          and (.conclusion | type) == "string"
          and (.conclusion != "cancelled"
            or ((.databaseId | type) == "number"
              and .databaseId >= 1
              and (.databaseId | floor) == .databaseId))))
      then
        (.attempt | floor | tostring),
        (.jobs[]
          | select(.conclusion == "failure" or .conclusion == "timed_out" or .conclusion == "cancelled")
          | [.name, .conclusion, elapsed]
          | @tsv)
      else
        error("invalid run response")
      end
' <<<"$RUN_JSON"); then
  echo "Invalid GitHub run response." >&2
  exit 1
fi

RUN_DETAILS=()
while IFS= read -r line; do
  RUN_DETAILS+=("$line")
done <<<"$PARSED_RUN"
ATTEMPT=${RUN_DETAILS[0]}
echo "Current attempt: ${ATTEMPT}"

# --- Check attempt limit first ---
if [ "$ATTEMPT" -ge "$MAX_ATTEMPTS" ]; then
  echo "Skipping re-run: Maximum re-run attempts reached (attempt ${ATTEMPT} of ${MAX_ATTEMPTS})"
  exit 0
fi

if [[ -z "$WORKFLOW_NAME" || ! "$WORKFLOW_PATH" =~ ^\.github/workflows/[a-zA-Z0-9_-]+\.yml$ ]]; then
  echo "Invalid GitHub workflow." >&2
  exit 1
fi

RUN_CONTEXT=""
load_run_context() {
  [[ -z "$RUN_CONTEXT" ]] || return 0
  RUN_CONTEXT=$(gh api "repos/${REPO}/actions/runs/${RUN_ID}")
  if ! RUN_EVENT=$(jq -ser --arg id "$RUN_ID" --arg repo "$REPO" --arg workflow_id "$WORKFLOW_ID" \
    --arg path "$WORKFLOW_PATH" --argjson attempt "$ATTEMPT" '
    if length == 1 and (.[0] |
      (.id | type) == "number" and (.id | tostring) == $id and .repository.full_name == $repo
      and (.workflow_id | type) == "number" and (.workflow_id | tostring) == $workflow_id
      and .path == $path
      and .run_attempt == $attempt and .status == "completed"
      and (.conclusion == "failure" or .conclusion == "timed_out" or .conclusion == "cancelled")
      and (.event == "pull_request" or .event == "push" or .event == "workflow_dispatch"))
    then .[0].event
    else error("invalid run event")
    end
  ' <<<"$RUN_CONTEXT"); then
    echo "Invalid GitHub run event response." >&2
    exit 1
  fi
}

# Local calls share the caller's commit. For PRs, head_sha identifies the
# branch tip checked before retrying and cannot establish the merge revision.
workflow_revision() {
  jq -er --arg prefix "$REPO/.github/workflows/" '
    if .event == "pull_request" then
      [.referenced_workflows[]?
        | select(.path | startswith($prefix))
        | (.path | ltrimstr($prefix) | capture("^[a-zA-Z0-9_-]+\\.yml@(?<rev>.+)\\z").rev) as $rev
        # GitHub can put the SHA in path and the merge ref in a separate field.
        | (.ref // $rev) as $ref
        | select($ref | test("^refs/pull/[0-9]+/merge\\z"))
        | if $rev == .sha or $rev == $ref then .sha else error("inconsistent workflow revision") end]
      | unique | select(length == 1) | .[0]
    else .head_sha end
    | strings | select(test("^[0-9a-fA-F]{40}\\z"))
  ' <<<"$RUN_CONTEXT"
}

# Never check out or execute the run's files. Keep untrusted YAML out of
# expressions and preserve the type and spelling of timeout-minutes.
workflow_jobs() {
  local sha=$1 path=$2 expected_name=${3:-}
  gh api "repos/${REPO}/contents/${path}?ref=${sha}" -H 'Accept: application/vnd.github.raw+json' |
    yq -o=json -I=0 '{
      "name": .name,
      "keys": keys,
      "ids": (.jobs | keys),
      "jobs": [.jobs | select(tag == "!!map") | to_entries[] | {
        "keys": (.value | keys),
        "name": (.value.name // .key),
        "uses": .value.uses,
        "matrix": (.value.strategy.matrix != null),
        "integer": (.value.timeout-minutes | tag == "!!int"),
        "minutes": (.value.timeout-minutes | to_string)
      }]
    }' - |
    jq -cse --arg expected "$expected_name" '
      def unambiguous: length == (unique | length) and index("<<") == null;
      if length == 1 and ($expected == "" or .[0].name == $expected)
        and (.[0].keys | unambiguous) and (.[0].ids | unambiguous)
        and all(.[0].jobs[];
          (.keys | unambiguous)
          and (.name | type == "string" and length > 0 and (test("[[:cntrl:]\\\\]") | not)))
      then .[0].jobs
      else error("invalid workflow") end
    '
}

# PR CI prefixes reusable jobs with the caller. Only read local definitions
# for callers represented in this run, at the same revision as the caller.
read_job_limits() {
  local sha jobs prefix path called
  sha=$(workflow_revision) || return 1
  jobs=$(workflow_jobs "$sha" "$WORKFLOW_PATH" "$WORKFLOW_NAME") || return 1
  jq -c '.[] | select(.keys | index("uses") == null)' <<<"$jobs"
  while IFS=$'\t' read -r prefix path; do
    [[ "$PARSED_RUN" == *$'\n'"$prefix / "* ]] || continue
    called=$(workflow_jobs "$sha" "$path") || continue
    jq -c --arg prefix "$prefix / " '
      .[] | select(.keys | index("uses") == null) | .name = ($prefix + .name)
    ' <<<"$called"
  done < <(jq -r '
    .[] | select(.uses | type == "string" and test("^[.$]/\\.github/workflows/[a-zA-Z0-9_-]+\\.yml\\z"))
    | [.name, .uses[2:]] | @tsv
  ' <<<"$jobs")
}

# GitHub can report a job timeout as a cancellation. Elapsed time establishes
# that the job reached its configured limit. The cause remains unknown.
reached_job_limit() {
  local name=$1 stopped=$2 finished=$3 limit
  limit=$(jq -ser --arg name "$name" --argjson max_minutes "$MAX_JOB_MINUTES" '
    # Quote literal names. Only matrix substitutions may match arbitrary text.
    def literal_parts:
      if .matrix and (.name | contains("${{") | not) then [(.name + " ("), ")"]
      else [.name | splits("\\$\\{\\{ *matrix\\.[a-zA-Z0-9_.-]+ *\\}\\}")]
      end;

    # Select the most specific match first. An unknown limit must not fall
    # back to the generic shard pattern.
    [.[] | .parts = literal_parts
      | ("\\A\\Q" + (.parts | join("\\E.*\\Q")) + "\\E\\z") as $regex
      | select($name | test($regex))]
    | group_by(.parts | join("*") | length) | last | select(length == 1) | .[0]
    | if (.keys | index("timeout-minutes") == null) then $max_minutes
      elif .integer and (.minutes | test("^[1-9][0-9]{0,2}\\z")) then (.minutes | tonumber)
      else empty end
    | select(. <= $max_minutes) | . * 60
  ' <<<"$JOB_LIMITS") || return 1
  (( stopped >= limit && finished >= stopped &&
     finished <= limit + CANCELLATION_GRACE_SECONDS ))
}

# --- Scan this workflow's failed jobs ---
VERDICT="rerun"
REASON=""
FOUND_FAILURE=0
JOB_LIMITS=""

for ((index = 1; index < ${#RUN_DETAILS[@]}; index++)); do
  IFS=$'\t' read -r job_name conclusion stopped finished <<<"${RUN_DETAILS[$index]}"
  # The aggregate also fails on intentional cancellations.
  if [ "$WORKFLOW_NAME" = "PR CI" ] && [ "$job_name" = "Required checks" ]; then
    continue
  fi
  if [ "$conclusion" = "cancelled" ]; then
    (( stopped > 0 && finished >= stopped )) || continue
    if [ -z "$RUN_CONTEXT" ]; then
      load_run_context
      JOB_LIMITS=$(read_job_limits 2>/dev/null) || JOB_LIMITS=""
    fi
    [[ -n "$JOB_LIMITS" ]] || continue
    reached_job_limit "$job_name" "$stopped" "$finished" || continue
  fi
  FOUND_FAILURE=1
  # Unrecoverable: lint/clang-format/clang-tidy failures are deterministic
  # and won't be fixed by re-running. The Lint workflow is dedicated to
  # these so any failure under it is unrecoverable. PR checks hosts the
  # clang-format/clang-tidy jobs so match those by job name there.
  job_workflow="$WORKFLOW_NAME"
  if [ "$WORKFLOW_NAME" = "PR CI" ]; then
    job_workflow="${job_name%% / *}"
  fi
  if [ "$job_workflow" = "Lint" ] \
     || { [ "$job_workflow" = "PR checks" ] \
          && grep -qiE "lint|clang" <<<"$job_name"; }; then
    if [ "$VERDICT" != "skip" ]; then
      VERDICT="skip"
      REASON="Lint/format job failed in '${WORKFLOW_NAME}' -- static analysis/style failure, re-run will not help"
    fi
  fi
done

if [ "$FOUND_FAILURE" -eq 0 ]; then
  echo "No failed or timed-out jobs found. Exiting."
  exit 0
fi

# --- Take action ---
if [ "$VERDICT" = "rerun" ]; then
  load_run_context
  if [ "$RUN_EVENT" = "pull_request" ] || [ "$RUN_EVENT" = "push" ]; then
    if ! RUN_REF=$(jq -ser '
      if (.[0].head_sha | type) == "string"
        and (.[0].head_sha | test("^[0-9a-fA-F]{40}$"))
        and (.[0].head_repository.full_name | type) == "string"
        and (.[0].head_repository.full_name | test("^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_.-]+$"))
        and (.[0].head_repository.full_name | split("/")[1] | . != "." and . != "..")
        and (.[0].head_branch | type) == "string"
        and (.[0].head_branch | length) > 0
        and (.[0].head_branch | explode | all(. > 32 and . != 127))
      then .[0] | [.head_sha, .head_repository.full_name, .head_branch] | @tsv
      else error("invalid run ref")
      end
    ' <<<"$RUN_CONTEXT"); then
      echo "Invalid GitHub run ref response." >&2
      exit 1
    fi
    IFS=$'\t' read -r RUN_SHA HEAD_REPO HEAD_BRANCH <<<"$RUN_REF"
    if ! git check-ref-format "refs/heads/${HEAD_BRANCH}"; then
      echo "Invalid GitHub head branch." >&2
      exit 1
    fi
    HEAD_BRANCH_URI=$(jq -rn --arg branch "$HEAD_BRANCH" '$branch | @uri')
    HEAD_REF=$(gh api "repos/${HEAD_REPO}/git/ref/heads/${HEAD_BRANCH_URI}")
    if ! CURRENT_SHA=$(jq -ser '
      if length == 1 and .[0].object.type == "commit"
        and (.[0].object.sha | type) == "string"
        and (.[0].object.sha | test("^[0-9a-fA-F]{40}$"))
      then .[0].object.sha
      else error("invalid head ref")
      end
    ' <<<"$HEAD_REF"); then
      echo "Invalid GitHub head ref response." >&2
      exit 1
    fi
    if [ "$RUN_SHA" != "$CURRENT_SHA" ]; then
      echo "Skipping re-run: run ${RUN_ID} is no longer the head of ${HEAD_REPO}:${HEAD_BRANCH}"
      exit 0
    fi
  fi
  echo "Re-running failed jobs for run ${RUN_ID}..."
  gh api --method POST "repos/${REPO}/actions/runs/${RUN_ID}/rerun-failed-jobs"
else
  echo "Skipping re-run: ${REASON}"
fi
