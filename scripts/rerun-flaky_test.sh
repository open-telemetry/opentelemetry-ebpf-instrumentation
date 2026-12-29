#!/usr/bin/env bash
# Copyright The OpenTelemetry Authors
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
SCRIPT_UNDER_TEST="${SCRIPT_DIR}/rerun-flaky.sh"
TEST_DIR=$(mktemp -d)
FAKE_BIN="${TEST_DIR}/bin"
GH_LOG="${TEST_DIR}/gh.log"
GH_FIXTURE="${TEST_DIR}/run.json"
GH_METADATA_FIXTURE="${TEST_DIR}/metadata.json"
GH_REF_FIXTURE="${TEST_DIR}/ref.json"
WORKFLOW_FIXTURES="${SCRIPT_DIR}/.."
current_sha=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
old_sha=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
merge_sha=cccccccccccccccccccccccccccccccccccccccc
default_metadata='{ "event":"pull_request", "head_sha":"'"$current_sha"'", "head_branch":"feature", "head_repository":{"full_name":"fork/obi"}, "pull_requests":[] }'
default_ref='{ "object":{"type":"commit","sha":"'"$current_sha"'"} }'

cleanup() {
  rm -rf -- "$TEST_DIR"
}
trap cleanup EXIT

mkdir -p -- "$FAKE_BIN"
cat >"${FAKE_BIN}/gh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

{
  printf 'gh'
  printf ' %q' "$@"
  printf '\n'
} >>"$GH_LOG"

case "${1:-} ${2:-}" in
  "run view")
    expected=(run view "$RUN_ID" --repo "$REPO" --json attempt,jobs,name)
    action=view
    ;;
  "api repos/${REPO}/actions/runs/${RUN_ID}")
    expected=(api "$2")
    action=metadata
    ;;
  "api repos/${REPO}/contents/.github/workflows/"*)
    file=${2#repos/"$REPO"/contents/.github/workflows/}
    file=${file%%\?*}
    [[ "$file" =~ ^[a-zA-Z0-9_-]+\.yml$ ]] || exit 90
    expected=(api "repos/${REPO}/contents/.github/workflows/${file}?ref=${GH_WORKFLOW_SHA}" -H 'Accept: application/vnd.github.raw+json')
    action=workflow
    ;;
  "api ${GH_REF_ENDPOINT:-}")
    expected=(api "$2")
    action=ref
    ;;
  "api --method")
    expected=(api --method POST "repos/${REPO}/actions/runs/${RUN_ID}/rerun-failed-jobs")
    action=rerun
    ;;
  *)
    printf 'Unexpected gh arguments: %s\n' "$*" >&2
    exit 90
    ;;
esac

actual=("$@")
if (( $# != ${#expected[@]} )); then
  printf 'Unexpected gh arguments: %s\n' "$*" >&2
  exit 90
fi
for ((index = 0; index < ${#expected[@]}; index++)); do
  if [[ "${actual[$index]}" != "${expected[$index]}" ]]; then
    printf 'Unexpected gh arguments: %s\n' "$*" >&2
    exit 90
  fi
done

case "$action" in
  view)
    if (( GH_VIEW_STATUS != 0 )); then
      exit "$GH_VIEW_STATUS"
    fi
    cat -- "$GH_FIXTURE"
    ;;
  rerun)
    exit "$GH_RERUN_STATUS"
    ;;
  metadata)
    (( GH_METADATA_STATUS == 0 )) || exit "$GH_METADATA_STATUS"
    cat -- "$GH_METADATA_FIXTURE"
    ;;
  workflow)
    cat -- "$GH_WORKFLOW_FIXTURES/.github/workflows/$file"
    ;;
  ref)
    (( GH_REF_STATUS == 0 )) || exit "$GH_REF_STATUS"
    cat -- "$GH_REF_FIXTURE"
    ;;
esac
EOF
chmod +x "${FAKE_BIN}/gh"

fail() {
  printf 'FAIL: %s: %s\n' "$1" "$2" >&2
  exit 1
}

run_case() {
  local name="$1"
  local workflow="$2"
  local fixture="$3"
  local expected_status="$4"
  local expected_calls="$5"
  local expected_output="$6"
  local view_status="${7:-0}"
  local rerun_status="${8:-0}"
  local output=""
  local status=0
  local calls=""
  local file

  printf '%s\n' "$fixture" >"$GH_FIXTURE"
  case "$workflow" in
    "PR CI") file=pull_request_ci.yml ;;
    "PR checks") file=pull_request.yml ;;
    "Unit tests") file=unit_tests.yml ;;
    "Integration tests") file=pull_request_integration_tests.yml ;;
    "BPF verifier") file=bpf_verifier.yml ;;
    "Lint") file=lint.yml ;;
    *) file=unexpected.yml ;;
  esac
  jq --arg workflow "$workflow" --arg file "$file" '
    {id:12345, workflow_id:6789, repository:{full_name:"open-telemetry/obi"}, name:$workflow,
     path:(".github/workflows/" + $file), status:"completed", conclusion:"failure", run_attempt:1}
    + .' <<<"${RUN_METADATA_FIXTURE:-$default_metadata}" >"$GH_METADATA_FIXTURE"
  printf '%s\n' "${HEAD_REF_FIXTURE:-$default_ref}" >"$GH_REF_FIXTURE"
  : >"$GH_LOG"

  set +e
  output=$(env \
    PATH="${FAKE_BIN}:${PATH}" \
    GH_LOG="$GH_LOG" \
    GH_FIXTURE="$GH_FIXTURE" \
    GH_METADATA_FIXTURE="$GH_METADATA_FIXTURE" \
    GH_REF_FIXTURE="$GH_REF_FIXTURE" \
    GH_WORKFLOW_FIXTURES="$WORKFLOW_FIXTURES" \
    GH_WORKFLOW_SHA="${WORKFLOW_SHA:-$current_sha}" \
    GH_METADATA_STATUS="${METADATA_STATUS:-0}" \
    GH_REF_STATUS="${REF_STATUS:-0}" \
    GH_REF_ENDPOINT="${REF_ENDPOINT:-repos/fork/obi/git/ref/heads/feature}" \
    GH_VIEW_STATUS="$view_status" \
    GH_RERUN_STATUS="$rerun_status" \
    GH_TOKEN=test-token \
    RUN_ID=12345 \
    WORKFLOW_ID=6789 \
    WORKFLOW_NAME="$workflow" \
    WORKFLOW_PATH="${EVENT_PATH:-.github/workflows/$file}" \
    REPO=open-telemetry/obi \
    bash "$SCRIPT_UNDER_TEST" 2>&1)
  status=$?
  set -e

  calls=$(<"$GH_LOG")
  [[ "$calls" == "$expected_calls" ]] || \
    fail "$name" "unexpected gh calls: ${calls}"
  [[ "$calls" != *" cancel "* ]] || \
    fail "$name" "unexpected cancellation: ${calls}"
  if (( status != expected_status )); then
    fail "$name" "expected status ${expected_status}, got ${status}: ${output}"
  fi
  if [[ -n "$expected_output" && "$output" != *"$expected_output"* ]]; then
    fail "$name" "missing output '${expected_output}': ${output}"
  fi

  printf 'PASS: %s\n' "$name"
}

assert_rejected_call_is_logged() {
  local expected='gh run cancel 12345 --repo open-telemetry/obi'
  local status=0
  local calls=""

  : >"$GH_LOG"
  set +e
  env \
    PATH="${FAKE_BIN}:${PATH}" \
    GH_LOG="$GH_LOG" \
    RUN_ID=12345 \
    REPO=open-telemetry/obi \
    gh run cancel 12345 --repo open-telemetry/obi >/dev/null 2>&1
  status=$?
  set -e

  calls=$(<"$GH_LOG")
  (( status == 90 )) || fail "fake cancel audit" "expected status 90, got ${status}"
  [[ "$calls" == "$expected" ]] || \
    fail "fake cancel audit" "rejected call was not logged exactly: ${calls}"

  printf 'PASS: fake cancel audit\n'
}

view_call='gh run view 12345 --repo open-telemetry/obi --json attempt\,jobs\,name'
metadata_call='gh api repos/open-telemetry/obi/actions/runs/12345'
ref_call='gh api repos/fork/obi/git/ref/heads/feature'
head_calls="${metadata_call}"$'\n'"${ref_call}"
rerun_command='gh api --method POST repos/open-telemetry/obi/actions/runs/12345/rerun-failed-jobs'
rerun_call="${view_call}"$'\n'"${head_calls}"$'\n'"${rerun_command}"

workflow_call() {
  printf 'gh api %q -H %q' "repos/open-telemetry/obi/contents/.github/workflows/$1.yml?ref=${2:-$current_sha}" \
    'Accept: application/vnd.github.raw+json'
}

run_calls="$view_call"$'\n'"$metadata_call"
integration_calls="$run_calls"$'\n'"$(workflow_call pull_request_integration_tests)"
ci_calls="$run_calls"$'\n'"$(workflow_call pull_request_ci "$merge_sha")"
unified_calls="$ci_calls"$'\n'"$(workflow_call pull_request_integration_tests "$merge_sha")"
retry_calls="$ref_call"$'\n'"$rerun_command"
push_metadata="$(jq '.event = "push" | .head_branch = "main" | .head_repository.full_name = "open-telemetry/obi"' <<<"$default_metadata")"
push_ref_call='gh api repos/open-telemetry/obi/git/ref/heads/main'
push_calls="$metadata_call"$'\n'"$push_ref_call"
push_retry_calls="$push_ref_call"$'\n'"$rerun_command"

# Job 151705160794 reached its 20-minute limit and concluded as cancelled.
cancelled_job='{"name":"Pre-pull base images (amd64)","databaseId":151705160794,"status":"completed","conclusion":"cancelled","startedAt":"2026-12-14T14:05:20Z","completedAt":"2026-12-14T14:25:35Z"}'
cancelled_run='{"attempt":1,"name":"Integration tests","jobs":['"$cancelled_job"']}'

run_case "clean success" "Unit tests" \
  '{"attempt":1,"name":"Unit tests","jobs":[{"name":"unit","conclusion":"success"}]}' \
  0 "$view_call" "No failed or timed-out jobs found"
run_case "ordinary failure" "Unit tests" \
  '{"attempt":1,"name":"Unit tests","jobs":[{"name":"unit","conclusion":"failure"}]}' \
  0 "$rerun_call" "Re-running failed jobs"
run_case "timeout" "Integration tests" \
  '{"attempt":1,"name":"Integration tests","jobs":[{"name":"integration","conclusion":"timed_out"}]}' \
  0 "$rerun_call" "Re-running failed jobs"
run_case "mixed outcomes" "Integration tests" \
  '{"attempt":1,"name":"Integration tests","jobs":[{"name":"setup","conclusion":"success"},{"name":"test","conclusion":"failure"},{"name":"cleanup","conclusion":"cancelled","databaseId":777}]}' \
  0 "$rerun_call" "Re-running failed jobs"

RUN_METADATA_FIXTURE="$(jq '.conclusion = "cancelled"' <<<"$push_metadata")"
REF_ENDPOINT=repos/open-telemetry/obi/git/ref/heads/main
run_case "job hit its timeout" "Integration tests" "$cancelled_run" \
  0 "$integration_calls"$'\n'"$push_retry_calls" "Re-running failed jobs"
for change in '.startedAt = null' '.startedAt = "bad"' '.startedAt = "2026-02-30T14:05:20Z"' \
  '.status = "in_progress"' '.completedAt = "2026-12-14T14:05:10Z"' \
  '.steps = [{conclusion:"cancelled",completedAt:"bad"}]' \
  '.steps = [{conclusion:"cancelled",completedAt:"2026-12-14T14:25:36Z"}]'; do
  run_case "invalid cancellation timing: $change" "Integration tests" \
    "$(jq ".jobs[0]$change" <<<"$cancelled_run")" \
    0 "$view_call" "No failed or timed-out jobs found"
done
for change in '.completedAt = "2026-12-14T14:25:19Z"' '.completedAt = "2026-12-14T14:30:21Z"' \
  '.name = "unknown"' '.name = "Build matrix"'; do
  run_case "unconfirmed timeout: $change" "Integration tests" \
    "$(jq ".jobs[0]$change" <<<"$cancelled_run")" \
    0 "$integration_calls" "No failed or timed-out jobs found"
done
run_case "cleanup after early cancellation crosses the job limit" "Integration tests" \
  "$(jq '.jobs[0].steps = [{conclusion:"cancelled",completedAt:"2026-12-14T14:25:19Z"},
    {conclusion:"success",completedAt:"2026-12-14T14:25:34Z"}]' <<<"$cancelled_run")" \
  0 "$integration_calls" "No failed or timed-out jobs found"
run_case "cancelled step reaches the limit before cleanup" "Integration tests" \
  "$(jq '.jobs[0].steps = [{conclusion:"cancelled",completedAt:"2026-12-14T14:25:33Z"}]' <<<"$cancelled_run")" \
  0 "$integration_calls"$'\n'"$push_retry_calls" "Re-running failed jobs"
run_case "timeout text is ignored on an early cancellation" "Integration tests" \
  "$(jq '.jobs[0] |= (.completedAt = "2026-12-14T14:06:20Z"
    | .steps = [{name:"The job has exceeded the maximum execution time of 20m0s",conclusion:"cancelled"}])' <<<"$cancelled_run")" \
  0 "$view_call" "No failed or timed-out jobs found"
(
  WORKFLOW_FIXTURES="$TEST_DIR/run"
  mkdir -p "$WORKFLOW_FIXTURES/.github/workflows"
  run_case "missing run workflow cannot fall back to supervisor" "Integration tests" "$cancelled_run" \
    0 "$integration_calls" "No failed or timed-out jobs found"
  cp "$SCRIPT_DIR/../.github/workflows/pull_request_integration_tests.yml" "$WORKFLOW_FIXTURES/.github/workflows/"
  printf 'jobs: [\n' >"$WORKFLOW_FIXTURES/.github/workflows/unrelated.yml"
  run_case "unrelated workflow cannot break timeout detection" "Integration tests" "$cancelled_run" \
    0 "$integration_calls"$'\n'"$push_retry_calls" "Re-running failed jobs"
  workflow="$WORKFLOW_FIXTURES/.github/workflows/pull_request_integration_tests.yml"
  yq -i '.name = "Other workflow"' "$workflow"
  run_case "run workflow name must match the event" "Integration tests" "$cancelled_run" \
    0 "$integration_calls" "No failed or timed-out jobs found"
  printf 'name: Integration tests\njobs: {all: {name: "*", timeout-minutes: 20}}\n' >"$workflow"
  run_case "workflow job names are not shell globs" "Integration tests" "$cancelled_run" \
    0 "$integration_calls" "No failed or timed-out jobs found"
  printf 'name: Integration tests\njobs: {prep: {name: "Pre-pull base images (amd64)", timeout-minutes: 361}}\n' >"$workflow"
  run_case "timeout beyond the hosted runner limit" "Integration tests" \
    "$(jq '.jobs[0].completedAt = "2026-12-14T20:06:20Z"' <<<"$cancelled_run")" \
    0 "$integration_calls" "No failed or timed-out jobs found"
)
for change in '.head_sha = null' '.head_sha = "main"' '.head_sha += "\n"'; do
  RUN_METADATA_FIXTURE="$(jq "$change" <<<"$push_metadata")" \
    run_case "no immutable workflow revision: $change" "Integration tests" "$cancelled_run" \
    0 "$run_calls" "No failed or timed-out jobs found"
done
unset RUN_METADATA_FIXTURE REF_ENDPOINT

EVENT_PATH=.github/workflows/lint.yml run_case "event path differs from run" "Integration tests" "$cancelled_run" \
  1 "$run_calls" "Invalid GitHub run event response"
for path in .github/workflows/../workflows/pull_request_integration_tests.yml '.github/workflows/lint.yml?ref=main'; do
  EVENT_PATH="$path" run_case "invalid event workflow path: $path" "Integration tests" "$cancelled_run" \
    1 "$view_call" "Invalid GitHub workflow"
done
run_case "retry cap for cancellations" "Integration tests" \
  "$(jq '.attempt = 2' <<<"$cancelled_run")" \
  0 "$view_call" "Maximum re-run attempts reached"
run_case "cancelled job without id" "Integration tests" \
  '{"attempt":1,"name":"Integration tests","jobs":[{"name":"shard-1","conclusion":"cancelled"}]}' \
  1 "$view_call" "Invalid GitHub run response"
run_case "lint workflow failure" "Lint" \
  '{"attempt":1,"name":"Lint","jobs":[{"name":"licenses","conclusion":"failure"}]}' \
  0 "$view_call" "Skipping re-run"
run_case "PR clang failure" "PR checks" \
  '{"attempt":1,"name":"PR checks","jobs":[{"name":"clang-format","conclusion":"failure"},{"name":"build","conclusion":"failure"}]}' \
  0 "$view_call" "Skipping re-run"
run_case "PR lint failure" "PR checks" \
  '{"attempt":1,"name":"PR checks","jobs":[{"name":"golangci-lint","conclusion":"failure"}]}' \
  0 "$view_call" "Skipping re-run"
run_case "PR ordinary failure" "PR checks" \
  '{"attempt":1,"name":"PR checks","jobs":[{"name":"build","conclusion":"failure"}]}' \
  0 "$rerun_call" "Re-running failed jobs"
run_case "unified integration failure" "PR CI" \
  '{"attempt":1,"name":"PR CI","jobs":[{"name":"Integration tests / test","conclusion":"failure"},{"name":"Required checks","conclusion":"failure"}]}' \
  0 "$rerun_call" "Re-running failed jobs"
run_case "unified cancellation does not retry the failed aggregate" "PR CI" \
  '{"attempt":1,"name":"PR CI","jobs":[{"name":"Integration tests / test","conclusion":"cancelled","databaseId":777},{"name":"Required checks","conclusion":"failure"}]}' \
  0 "$view_call" "No failed or timed-out jobs found"
unified_run=$(jq '.name = "PR CI" | .jobs[0].name = "Integration tests / shard-1 (15 tests) (arm64)"
  | .jobs[0].completedAt = "2026-12-14T14:50:20Z"
  | .jobs += [{"name":"Required checks","conclusion":"failure"}]' <<<"$cancelled_run")
run_case "missing PR merge revision cannot fall back to the branch head" "PR CI" "$unified_run" \
  0 "$run_calls" "No failed or timed-out jobs found"
WORKFLOW_SHA="$merge_sha"
RUN_METADATA_FIXTURE=$(jq --arg sha "$merge_sha" --arg other "$old_sha" '.referenced_workflows = [
  {path:"open-telemetry/obi/.github/workflows/pull_request_integration_tests.yml@\($sha)",sha:$sha,ref:"refs/pull/42/merge"},
  {path:"other/obi/.github/workflows/other.yml@\($other)",sha:$other,ref:"refs/pull/42/merge"},
  {path:"open-telemetry/obi/.github/workflows/../other.yml@\($other)",sha:$other,ref:"refs/pull/42/merge"}
]' <<<"$default_metadata")
run_case "unified timeout still retries" "PR CI" "$unified_run" \
  0 "$unified_calls"$'\n'"$retry_calls" "Re-running failed jobs"
run_case "specific Rust budget takes precedence over shard wildcard" "PR CI" \
  "$(jq '.jobs[0].name = "Integration tests / Rust context (stable, arm64)"' <<<"$unified_run")" \
  0 "$unified_calls" "No failed or timed-out jobs found"
(
  supervisor="$TEST_DIR/supervisor"
  WORKFLOW_FIXTURES="$TEST_DIR/trigger"
  SCRIPT_UNDER_TEST="$supervisor/scripts/rerun-flaky.sh"
  mkdir -p "$supervisor/scripts" "$supervisor/.github/workflows" "$WORKFLOW_FIXTURES/.github/workflows"
  cp "$SCRIPT_DIR/rerun-flaky.sh" "$SCRIPT_UNDER_TEST"
  caller=.github/workflows/pull_request_ci.yml
  integration=.github/workflows/pull_request_integration_tests.yml
  cat >"$supervisor/$caller" <<'EOF'
name: PR CI
jobs:
  integration:
    name: Integration tests
    uses: $/.github/workflows/pull_request_integration_tests.yml
EOF
  yq '.jobs.integration.uses = "./.github/workflows/pull_request_integration_tests.yml"' \
    "$supervisor/$caller" >"$WORKFLOW_FIXTURES/$caller"
  integration_fixture() {
    cat <<EOF
name: Integration tests
jobs:
  prep-images:
    name: Pre-pull base images (\${{ matrix.platform.arch }})
    timeout-minutes: $1
    strategy:
      matrix:
        platform: [{arch: amd64}]
EOF
  }
  integration_fixture 20 >"$supervisor/$integration"
  integration_fixture 45 >"$WORKFLOW_FIXTURES/$integration"
  prep_run=$(jq '.jobs[0].name = "Integration tests / Pre-pull base images (amd64)"' <<<"$unified_run")
  early_run=$(jq '.jobs[0].completedAt = "2026-12-14T14:25:25Z"' <<<"$prep_run")
  run_case "PR CI skips cancellation at 20m05s despite the supervisor's 20m limit" "PR CI" "$early_run" \
    0 "$unified_calls" "No failed or timed-out jobs found"
  run_case "PR CI retries at the triggering workflow limit of 45m" "PR CI" "$prep_run" \
    0 "$unified_calls"$'\n'"$retry_calls" "Re-running failed jobs"

  HEAD_REF_FIXTURE="$(jq --arg sha "$old_sha" '.object.sha = $sha' <<<"$default_ref")" \
    run_case "PR timeout still checks the branch head before retrying" "PR CI" "$prep_run" \
    0 "$unified_calls"$'\n'"$ref_call" "no longer the head"
  RUN_METADATA_FIXTURE="$(jq --arg sha "$old_sha" '.referenced_workflows[0].sha = $sha' <<<"$RUN_METADATA_FIXTURE")" \
    run_case "merge SHA differs from workflow path" "PR CI" "$prep_run" \
    0 "$run_calls" "No failed or timed-out jobs found"
  RUN_METADATA_FIXTURE="$(jq --arg sha "$old_sha" '.referenced_workflows += [
    {path:"open-telemetry/obi/.github/workflows/other.yml@refs/pull/42/merge",sha:$sha}
  ]' <<<"$RUN_METADATA_FIXTURE")" \
    run_case "conflicting workflow revisions" "PR CI" "$prep_run" \
    0 "$run_calls" "No failed or timed-out jobs found"

  for value in '45.0' '"45"' '18446744073709551661' 'null' "\${{ matrix.timeout }}" $'45\n    timeout-minutes: 45'; do
    integration_fixture "$value" >"$WORKFLOW_FIXTURES/$integration"
    cat >>"$WORKFLOW_FIXTURES/$integration" <<'EOF'
  shard:
    name: ${{ matrix.description }} (${{ matrix.arch }})
    timeout-minutes: 45
EOF
    run_case "invalid timeout cannot use the shard limit: $(printf '%q' "$value")" "PR CI" "$prep_run" \
      0 "$unified_calls" "No failed or timed-out jobs found"
  done
  printf 'jobs: [\n' >"$WORKFLOW_FIXTURES/$integration"
  run_case "invalid reusable YAML cannot fall back to supervisor" "PR CI" "$early_run" \
    0 "$unified_calls" "No failed or timed-out jobs found"
  run_case "unresolved cancellation does not suppress explicit timeout" "PR CI" \
    "$(jq '.jobs += [{name:"Integration tests / build",conclusion:"timed_out"}]' <<<"$early_run")" \
    0 "$unified_calls"$'\n'"$retry_calls" "Re-running failed jobs"
  for uses in './.github/workflows/../outside.yml' '$/.github/workflows/other.yml?ref=main' 'other/obi/.github/workflows/ci.yml@main'; do
    USES="$uses" yq '.jobs.integration.uses = strenv(USES)' "$supervisor/$caller" >"$WORKFLOW_FIXTURES/$caller"
    run_case "reject non-local reusable path: $uses" "PR CI" "$prep_run" \
      0 "$ci_calls" "No failed or timed-out jobs found"
  done
)
unset RUN_METADATA_FIXTURE WORKFLOW_SHA

run_case "unified aggregate failure alone does not retry" "PR CI" \
  '{"attempt":1,"name":"PR CI","jobs":[{"name":"Required checks","conclusion":"failure"}]}' \
  0 "$view_call" "No failed or timed-out jobs found"
run_case "standalone job named Required checks still retries" "Unit tests" \
  '{"attempt":1,"name":"Unit tests","jobs":[{"name":"Required checks","conclusion":"failure"}]}' \
  0 "$rerun_call" "Re-running failed jobs"
run_case "unified lint failure" "PR CI" \
  '{"attempt":1,"name":"PR CI","jobs":[{"name":"Lint / licenses","conclusion":"failure"},{"name":"Required checks","conclusion":"failure"}]}' \
  0 "$view_call" "Skipping re-run"
run_case "unified clang failure" "PR CI" \
  '{"attempt":1,"name":"PR CI","jobs":[{"name":"PR checks / clang-tidy","conclusion":"failure"},{"name":"Required checks","conclusion":"failure"}]}' \
  0 "$view_call" "Skipping re-run"
run_case "retry cap" "Unit tests" \
  '{"attempt":2,"name":"Unit tests","jobs":[{"name":"unit","conclusion":"failure"}]}' \
  0 "$view_call" "Maximum re-run attempts reached"
run_case "irrelevant conclusions" "Unit tests" \
  '{"attempt":1,"name":"Unit tests","jobs":[{"name":"unit","conclusion":"cancelled","databaseId":777},{"name":"queued","conclusion":"skipped"}]}' \
  0 "$view_call" "No failed or timed-out jobs found"
run_case "multiple run documents" "Unit tests" \
  $'{"attempt":1,"name":"Unit tests","jobs":[]}\n{"attempt":1,"name":"Unit tests","jobs":[]}' \
  1 "$view_call" "Invalid GitHub run response"
run_case "exponential attempt" "Unit tests" \
  '{"attempt":1e100,"name":"Unit tests","jobs":[{"name":"unit","conclusion":"failure"}]}' \
  1 "$view_call" "Invalid GitHub run response"
run_case "bounded exponential attempt" "Unit tests" \
  '{"attempt":1e3,"name":"Unit tests","jobs":[{"name":"unit","conclusion":"failure"}]}' \
  0 "$view_call" "Maximum re-run attempts reached"
run_case "fractional attempt rounded by jq" "Unit tests" \
  '{"attempt":1.0000000000000001,"name":"Unit tests","jobs":[{"name":"unit","conclusion":"failure"}]}' \
  1 "$view_call" "Invalid GitHub run response"
run_case "malformed JSON" "Unit tests" '{"attempt":' \
  1 "$view_call" ""
run_case "malformed jobs" "Unit tests" \
  '{"attempt":1,"name":"Unit tests","jobs":null}' \
  1 "$view_call" ""
run_case "malformed job" "Unit tests" \
  '{"attempt":1,"name":"Unit tests","jobs":[{"name":"unit","conclusion":null}]}' \
  1 "$view_call" ""
run_case "malformed workflow name" "Unit tests" \
  '{"attempt":1,"name":null,"jobs":[{"name":"unit","conclusion":"failure"}]}' \
  1 "$view_call" ""
run_case "missing attempt" "Unit tests" \
  '{"name":"Unit tests","jobs":[{"name":"unit","conclusion":"failure"}]}' \
  1 "$view_call" ""
run_case "view API failure" "Unit tests" '{}' \
  22 "$view_call" "" 22
run_case "rerun API failure" "Unit tests" \
  '{"attempt":1,"name":"Unit tests","jobs":[{"name":"unit","conclusion":"failure"}]}' \
  23 "$rerun_call" "Re-running failed jobs" 0 23
assert_rejected_call_is_logged

failed_run='{"attempt":1,"name":"Integration tests","jobs":[{"name":"shard-6","conclusion":"failure"}]}'
RUN_METADATA_FIXTURE="$(jq --arg sha "$old_sha" '.head_sha = $sha' <<<"$default_metadata")" \
  run_case "stale fork failure" "Integration tests" "$failed_run" \
  0 "$view_call"$'\n'"$head_calls" "no longer the head"
RUN_METADATA_FIXTURE="$(jq --arg sha "$old_sha" '.head_sha = $sha' <<<"$default_metadata")" \
  run_case "stale run with failed and cancelled shards" "Integration tests" \
  '{"attempt":1,"name":"Integration tests","jobs":[{"name":"shard-6","conclusion":"failure"},{"name":"shard-11","conclusion":"cancelled","databaseId":777}]}' \
  0 "$view_call"$'\n'"$head_calls" "no longer the head"

RUN_METADATA_FIXTURE="$push_metadata" REF_ENDPOINT=repos/open-telemetry/obi/git/ref/heads/main \
  run_case "current main push" "Integration tests" "$failed_run" \
  0 "$view_call"$'\n'"$push_calls"$'\n'"$rerun_command" "Re-running failed jobs"
RUN_METADATA_FIXTURE="$(jq --arg sha "$old_sha" '.head_sha = $sha' <<<"$push_metadata")" \
  REF_ENDPOINT=repos/open-telemetry/obi/git/ref/heads/main \
  run_case "stale main push" "Integration tests" "$failed_run" \
  0 "$view_call"$'\n'"$push_calls" "no longer the head"
RUN_METADATA_FIXTURE="$(jq '.event = "workflow_dispatch"' <<<"$default_metadata")" \
  run_case "manual workflow keeps retry behavior" "Integration tests" "$failed_run" \
  0 "$view_call"$'\n'"$metadata_call"$'\n'"$rerun_command" "Re-running failed jobs"
RUN_METADATA_FIXTURE='{"event":"workflow_dispatch","head_branch":null,"head_repository":null,"head_sha":null}' \
  run_case "manual workflow without branch metadata" "Integration tests" "$failed_run" \
  0 "$view_call"$'\n'"$metadata_call"$'\n'"$rerun_command" "Re-running failed jobs"
RUN_METADATA_FIXTURE='{"event":"workflow_dispatch","name":"BPF verifier @ feature"}' \
  run_case "manual verifier with a custom run name" "BPF verifier" \
  '{"attempt":1,"name":"BPF verifier @ feature","jobs":[{"name":"Kernel 6.12","conclusion":"failure"}]}' \
  0 "$view_call"$'\n'"$metadata_call"$'\n'"$rerun_command" "Re-running failed jobs"
for change in '.id = 54321' '.repository.full_name = "other/obi"' '.workflow_id = 9876' \
  '.path = ".github/workflows/lint.yml"' '.run_attempt = 2' '.status = "queued"' \
  '.conclusion = "action_required"' '.event = "unknown"'; do
  RUN_METADATA_FIXTURE="$(jq "$change" <<<"$default_metadata")" \
    run_case "unexpected metadata: $change" "Integration tests" "$failed_run" \
    1 "$view_call"$'\n'"$metadata_call" "Invalid GitHub run event response"
done
for invalid_event in '{}' '{"event":null}' '{"event":1}' '{"event":""}' \
  "$default_metadata"$'\n'"$default_metadata"; do
  RUN_METADATA_FIXTURE="$invalid_event" \
    run_case "malformed event" "Integration tests" "$failed_run" \
    1 "$view_call"$'\n'"$metadata_call" "Invalid GitHub run event response"
done
RUN_METADATA_FIXTURE="$(jq '.head_branch = "feature/retry"' <<<"$default_metadata")" \
  REF_ENDPOINT=repos/fork/obi/git/ref/heads/feature%2Fretry \
  run_case "branch containing a slash" "Integration tests" "$failed_run" \
  0 "$view_call"$'\n'"$metadata_call"$'\n''gh api repos/fork/obi/git/ref/heads/feature%2Fretry'$'\n'"$rerun_command" "Re-running failed jobs"
METADATA_STATUS=22 run_case "metadata API failure" "Integration tests" "$failed_run" \
  22 "$view_call"$'\n'"$metadata_call" ""
REF_STATUS=22 run_case "head API failure or deleted branch" "Integration tests" "$failed_run" \
  22 "$view_call"$'\n'"$head_calls" ""
for invalid_metadata in '{"event":"pull_request"}' \
  "$(jq '.head_repository = null' <<<"$default_metadata")" \
  "$(jq '.head_repository.full_name = "../outside/repo"' <<<"$default_metadata")" \
  "$(jq '.head_repository.full_name = "../repo"' <<<"$default_metadata")" \
  "$(jq '.head_repository.full_name = "owner/.."' <<<"$default_metadata")" \
  "$(jq '.head_sha = "not-a-sha"' <<<"$default_metadata")" \
  "$(jq '.head_branch = "bad\nbranch"' <<<"$default_metadata")" \
  "$(jq '.head_branch = null' <<<"$default_metadata")" \
  "$(jq '.event = "push" | .head_branch = null' <<<"$default_metadata")"; do
  RUN_METADATA_FIXTURE="$invalid_metadata" \
    run_case "malformed metadata" "Integration tests" "$failed_run" \
    1 "$view_call"$'\n'"$metadata_call" "Invalid GitHub run ref response"
done
RUN_METADATA_FIXTURE="$(jq '.head_branch = "../../outside"' <<<"$default_metadata")" \
  run_case "invalid branch ref" "Integration tests" "$failed_run" \
  1 "$view_call"$'\n'"$metadata_call" "Invalid GitHub head branch"
HEAD_REF_FIXTURE='{"object":{"type":"tag","sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}' \
  run_case "unexpected head ref" "Integration tests" "$failed_run" \
  1 "$view_call"$'\n'"$head_calls" "Invalid GitHub head ref response"
