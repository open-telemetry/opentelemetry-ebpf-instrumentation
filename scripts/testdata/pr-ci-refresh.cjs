// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

const assert = require('node:assert/strict');
const {test} = require('node:test');

const AsyncFunction = Object.getPrototypeOf(async function() {}).constructor;
const execute = new AsyncFunction('github', 'context', process.env.PR_CI_REFRESH_SCRIPT);
const repository = {id: 12, owner: {login: 'contributor'}};
const sha = 'a'.repeat(40);
const source = {head_repository: repository, head_sha: sha, head_branch: 'change'};
const main = {number: 1, head: {repo: repository, sha}, base: {ref: 'main'}};
const release = {...main, number: 2, base: {ref: 'release-1.0'}};
const gate = {
  id: 100, path: '.github/workflows/pull_request_ci.yml',
  head_repository: repository, head_branch: 'change', pull_requests: [],
  display_title: 'PR CI for #1', status: 'completed', run_attempt: 1,
  run_started_at: '2026-12-03T01:00:00Z',
};
const releaseGate = {...gate, id: 101, display_title: 'PR CI for #2'};
const retry = {
  id: 90, path: '.github/workflows/unit_tests.yml',
  head_repository: repository, head_branch: 'change',
  status: 'completed', run_attempt: 2, updated_at: '2026-12-03T01:10:00Z',
};

async function refresh({pulls = [main], runs = [gate, retry], event = source} = {}) {
  const rerunIDs = [];
  const github = {
    rest: {
      pulls: {list: 'pulls'},
      actions: {
        listWorkflowRunsForRepo: 'runs',
        reRunWorkflow: async ({owner, repo, run_id}) => {
          assert.equal(owner, 'base');
          assert.equal(repo, 'repo');
          rerunIDs.push(run_id);
        },
      },
    },
    paginate: async (method, args) => {
      assert.equal(args.owner, 'base');
      assert.equal(args.repo, 'repo');
      assert.equal(args.per_page, 100);
      if (method === 'pulls') {
        assert.equal(args.state, 'open');
        assert.equal(args.head, 'contributor:change');
        return pulls;
      }
      assert.equal(method, 'runs');
      assert.equal(args.event, 'pull_request');
      assert.equal(args.head_sha, event.head_sha);
      return runs;
    },
  };
  await execute(github, {repo: {owner: 'base', repo: 'repo'}, payload: {workflow_run: event}});
  return rerunIDs;
}

const cases = [
  ['fork gate identified by its PR run title', {}, [100]],
  ['both PRs sharing the head revision', {pulls: [main, release], runs: [releaseGate, retry, gate]}, [100, 101]],
  ['latest gate selected separately for each PR', {pulls: [main, release], runs: [gate, releaseGate, retry, {...gate, id: 102}]}, [102, 101]],
  ['running gate does not prevent another PR refresh', {pulls: [main, release], runs: [{...gate, status: 'in_progress'}, releaseGate, retry]}, [101]],
  ['missing gate does not prevent another PR refresh', {pulls: [main, release], runs: [releaseGate, retry]}, [101]],
  ['retry predates only one gate', {pulls: [main, release], runs: [gate, {...releaseGate, run_started_at: '2026-12-03T01:11:00Z'}, retry]}, [100]],
  ['retry during gate exit is caught on completion', {event: {...source, name: 'PR CI', run_attempt: 1}}, [100]],
  ['refreshed gates cannot trigger each other', {
    pulls: [main, release], runs: [
      {...gate, run_attempt: 2, run_started_at: '2026-12-03T01:11:00Z', updated_at: '2026-12-03T01:12:00Z'},
      {...releaseGate, run_attempt: 2, run_started_at: '2026-12-03T01:12:00Z', updated_at: '2026-12-03T01:13:00Z'}, retry,
    ],
  }, []],
  ['legacy same-repository gate uses PR association', {runs: [{...gate, display_title: 'A commit title', pull_requests: [{number: 1}]}, retry]}, [100]],
  ['explicit PR title takes precedence over shared PR associations', {pulls: [main, release], runs: [
    {...gate, pull_requests: [{number: 1}, {number: 2}]},
    {...releaseGate, pull_requests: [{number: 1}, {number: 2}]}, retry,
  ]}, [100, 101]],
  ['shared legacy gate is rerun only once', {pulls: [main, release], runs: [
    {...gate, display_title: 'A commit title', pull_requests: [{number: 1}, {number: 2}]}, retry,
  ]}, [100]],
  ['unidentified fork gate is not guessed', {runs: [{...gate, display_title: 'A commit title'}, retry]}, []],
  ['closed PR', {pulls: []}, []],
  ['outdated PR revision', {pulls: [{...main, head: {...main.head, sha: 'b'.repeat(40)}}]}, []],
  ['other fork at the same SHA', {pulls: [{...main, head: {...main.head, repo: {id: 99}}}]}, []],
  ['deleted fork', {pulls: [{...main, head: {...main.head, repo: null}}]}, []],
  ['other base branch', {pulls: [{...main, base: {ref: 'other'}}]}, []],
  ['other fork run', {runs: [{...gate, head_repository: {id: 99}}, retry]}, []],
  ['other branch run at the same SHA', {runs: [{...gate, head_branch: 'other'}, retry]}, []],
  ['newer unidentified run does not hide matching gates', {pulls: [main, release], runs: [gate, releaseGate, {...gate, id: 103, display_title: 'PR CI for #3'}, retry]}, [100, 101]],
  ['initial attempt is not a retry', {runs: [gate, {...retry, run_attempt: 1}]}, []],
  ['unfinished retry', {runs: [gate, {...retry, status: 'in_progress'}]}, []],
  ['same-second completion does not loop', {runs: [{...gate, run_started_at: retry.updated_at}, retry]}, []],
  ['successful retry refreshes failed gate', {runs: [{...gate, conclusion: 'failure'}, {...retry, conclusion: 'success'}]}, [100]],
  ['failed retry refreshes successful gate', {runs: [{...gate, conclusion: 'success'}, {...retry, conclusion: 'failure'}]}, [100]],
];

for (const [name, input, expected] of cases) {
  test(name, async () => assert.deepEqual(await refresh(input), expected));
}
