#!/usr/bin/env bash
# Copyright The OpenTelemetry Authors
# SPDX-License-Identifier: Apache-2.0

# CI Supervisor: evaluate failed workflow runs and rerun flaky failures.
# Called by .github/workflows/supervisor_rerun-flaky.yml
#
# Required environment variables:
#   GH_TOKEN       - GitHub token with actions:write
#   RUN_ID         - The workflow run ID that failed
#   WORKFLOW_ID    - The triggering workflow ID
#   WORKFLOW_NAME  - The workflow name, independent of the run-name template
#   WORKFLOW_PATH  - The triggering workflow file in the repository
#   REPO           - The owner/repo string (e.g. open-telemetry/opentelemetry-ebpf-instrumentation)

set -euo pipefail

MAX_ATTEMPTS=2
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

REPO_ROOT="$(dirname "${BASH_SOURCE[0]}")/.."
if [[ ! "$WORKFLOW_PATH" =~ ^\.github/workflows/[a-zA-Z0-9_-]+\.yml$ ]] ||
   ! yq -e '.name == strenv(WORKFLOW_NAME)' "$REPO_ROOT/$WORKFLOW_PATH" >/dev/null; then
  echo "Invalid GitHub workflow." >&2
  exit 1
fi

# PR CI prefixes each reusable job with its caller. Resolve only local calls
# from the trusted checkout, relative to the repository root.
read_job_limits() {
  cd "$REPO_ROOT" || return
  yq -r '
    .jobs | to_entries[] |
    (.value.name // .key) as $prefix |
    (
      select(.value.uses == null),
      (.value.uses | select(. != null and test("^[.$]/\\.github/workflows/[a-zA-Z0-9_-]+\\.yml$")) |
       load(sub("^[.$]/", "")) | .jobs | to_entries[] |
       .value.name = ($prefix + " / " + (.value.name // .key)))
    ) |
    .name = (.value.name // .key) |
    (select(.value.strategy.matrix != null and (.name | contains("${{") | not)) | .name) += " (*)" |
    [(.name | sub("\\$\\{\\{ matrix\\.[a-zA-Z0-9_.-]+ \\}\\}", "*")), .value.timeout-minutes // 360] | @tsv
  ' "$WORKFLOW_PATH"
}

# GitHub can report a job timeout as a cancellation. Elapsed time establishes
# that the job reached its configured limit. The cause remains unknown.
reached_job_limit() {
  local name=$1 stopped=$2 finished=$3 pattern minutes limit=0 longest=0
  while IFS=$'\t' read -r pattern minutes; do
    # Specific build jobs can also match the generic shard pattern.
    # shellcheck disable=SC2053 # Only the trusted workflow supplies the glob.
    if [[ "$name" == $pattern && ${#pattern} -gt $longest ]]; then
      [[ "$minutes" =~ ^[1-9][0-9]*$ ]] || return 1
      longest=${#pattern}
      limit=$((minutes * 60))
    fi
  done <<<"$JOB_LIMITS"
  (( limit > 0 && stopped >= limit && finished >= stopped &&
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
    if [ -z "$JOB_LIMITS" ]; then
      JOB_LIMITS=$(read_job_limits)
    fi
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
