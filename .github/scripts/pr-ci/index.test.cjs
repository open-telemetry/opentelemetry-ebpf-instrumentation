// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const YAML = require('yaml');
const aggregate = require('./index.cjs');

const directory = path.resolve(__dirname, '../../workflows');
const gate = YAML.parse(fs.readFileSync(path.join(directory, 'pull_request_ci.yml'), 'utf8'));
const steps = gate.jobs.aggregate.steps;
const names = steps.find(step => step.id === 'aggregate').env.REQUIRED_WORKFLOWS.trim().split('\n');
const definitions = new Map(fs.readdirSync(directory).filter(file => file.endsWith('.yml')).map(file => {
  const content = fs.readFileSync(path.join(directory, file), 'utf8');
  return [`.github/workflows/${file}`, content];
}));
const pr = { number: 1, state: 'open', head: { sha: 'head' }, base: { ref: 'main', sha: 'base' }, changed_files: 1 };
const unit = (id, overrides = {}) => ({
  id, workflow_id: 1, name: 'Unit tests', status: 'completed', conclusion: 'success',
  run_attempt: 1, head_sha: 'head', pull_requests: [pr], html_url: `https://example.com/runs/${id}`,
  ...overrides,
});

function evaluate(runs, prs = [pr], expected = new Map([[1, ['Unit tests']]])) {
  let completed;
  const failures = [];
  aggregate.evaluate(runs, prs, expected, {
    info() {}, setOutput(name, value) { completed = value; }, setFailed(message) { failures.push(message); },
  });
  return { completed, failures };
}

test('workflow filters follow GitHub path and branch patterns', () => {
  for (const [value, patterns, expected] of [
    ['pkg/foo.go', ['**.go'], true],
    ['foo.go', ['**.go'], true],
    ['pkg/.hidden.go', ['**.go'], true],
    ['pkg/foo.go', ['*.go'], false],
    ['pkg/a.md', ['pkg/**', '!**/*.md'], false],
    ['pkg/a.md', ['pkg/**', '!**/*.md', 'pkg/a.md'], true],
    ['a/Dockerfile.test', ['**/*Dockerfile*'], true],
    ['release-1.0', ['main', 'release-*'], true],
    ['release-1/test', ['release-*'], false],
  ]) assert.equal(aggregate.matches(value, patterns), expected, `${value}: ${patterns}`);
  assert.throws(() => aggregate.matches('foo.go', ['[a-z].go']), /Unsupported/);
});

test('all selected workflow definitions have supported PR filters', () => {
  const found = new Set();
  for (const content of definitions.values()) {
    const workflow = YAML.parse(content);
    if (!names.includes(workflow.name)) continue;
    found.add(workflow.name);
    aggregate.applies(workflow, pr, ['pkg/example.go']);
  }
  assert.deepEqual(found, new Set(names));
  assert.deepEqual(new Set(gate.on.workflow_run.workflows), found);
});

test('branch and path exclusions can confirm a workflow is unnecessary', () => {
  const workflow = { on: { pull_request: { branches: ['main'], paths: ['pkg/**', '!**/*.md'] } } };
  assert.equal(aggregate.applies(workflow, pr, ['pkg/foo.go']), true);
  assert.equal(aggregate.applies(workflow, pr, ['pkg/foo.md']), false);
  assert.equal(aggregate.applies(workflow, { base: { ref: 'release-1' } }, ['pkg/foo.go']), false);
  assert.equal(aggregate.applies({ on: { pull_request: null } }, pr, []), true);
  assert.equal(aggregate.applies(undefined, pr, []), false);
  assert.throws(() => aggregate.applies({ on: { pull_request: { types: ['opened'] } } }, pr, []), /Unsupported/);
});

test('a successful trigger cannot satisfy a missing Unit tests workflow', () => {
  const result = evaluate([unit(1, { name: 'PR CI trigger' })]);
  assert.equal(result.completed, false);
  assert.deepEqual(result.failures, []);
});

test('a running workflow keeps the gate pending', () => {
  assert.equal(evaluate([unit(1, { status: 'in_progress', conclusion: null })]).completed, false);
});

test('a failed workflow blocks the gate', () => {
  assert.equal(evaluate([unit(1, { conclusion: 'failure' })]).failures.length, 1);
});

test('a new run supersedes a failure for the same PR and workflow', () => {
  assert.deepEqual(evaluate([unit(1, { conclusion: 'failure' }), unit(2)]), { completed: true, failures: [] });
});

test('a reopened PR uses only the current base revision', () => {
  const old = { ...pr, base: { ref: 'main', sha: 'old-base' } };
  assert.deepEqual(evaluate([unit(1, { conclusion: 'failure', pull_requests: [old] }), unit(2)]),
    { completed: true, failures: [] });
  assert.equal(evaluate([unit(1, { pull_requests: [old] })]).completed, false);
});

test('a passing PR cannot hide another PR failure or missing workflow on the same head', () => {
  const second = { ...pr, number: 2, base: { ref: 'release-1', sha: 'release-base' } };
  const expected = new Map([[1, ['Unit tests']], [2, ['Unit tests']]]);
  const failed = unit(2, { conclusion: 'failure', pull_requests: [second] });
  assert.equal(evaluate([unit(1), failed], [pr, second], expected).failures.length, 1);
  assert.equal(evaluate([unit(1)], [pr, second], expected).completed, false);
});

test('closed PRs do not leave identified failures blocking an open PR', () => {
  assert.deepEqual(evaluate([unit(1, { conclusion: 'failure', pull_requests: [{ ...pr, number: 9 }] }), unit(2)]),
    { completed: true, failures: [] });
});

test('unidentified fork failures remain blocking even with newer successes', () => {
  const result = evaluate([
    unit(1, { pull_requests: [], conclusion: 'cancelled' }), unit(2, { pull_requests: [] }),
  ]);
  assert.equal(result.failures.length, 1);
  assert.equal(evaluate([unit(1, { pull_requests: [] })]).completed, true);
});

test('unidentified runs cannot prove completeness for PRs sharing a head', () => {
  const second = { ...pr, number: 2 };
  assert.equal(evaluate([unit(1, { pull_requests: [] })], [pr, second],
    new Map([[1, ['Unit tests']], [2, ['Unit tests']]])).completed, false);
});

async function fixture({ files = ['pkg/example.go'], runs, source, changedFiles = files.length, failContent = false } = {}) {
  const current = { ...pr, changed_files: changedFiles };
  const visible = runs || names.map((name, index) => unit(index + 1, { name, workflow_id: index + 1 }));
  const event = source || visible[0];
  let completed;
  const failures = [];
  const routes = { associated: {}, files: {}, runs: {} };
  const github = {
    rest: {
      repos: {
        listPullRequestsAssociatedWithCommit: routes.associated,
        async getContent(args) {
          assert.equal(args.ref, 'base');
          if (failContent) throw new Error('API unavailable');
          return { data: { content: Buffer.from(definitions.get(args.path)).toString('base64'), encoding: 'base64' } };
        },
      },
      pulls: { get: async () => ({ data: current }), listFiles: routes.files },
      actions: { listWorkflowRunsForRepo: routes.runs },
    },
    async paginate(route) {
      if (route === routes.associated) return [current];
      if (route === routes.files) return files.map(file => typeof file === 'string' ? { filename: file } : file);
      if (route === routes.runs) return structuredClone(visible);
      throw new Error('Unexpected route');
    },
  };
  process.env.REQUIRED_WORKFLOWS = names.join('\n');
  await aggregate({ github, context: { repo: { owner: 'obi', repo: 'obi' }, payload: { workflow_run: event } },
    core: { info() {}, setFailed(message) { failures.push(message); }, setOutput(name, value) { completed = value; } } });
  return { completed, failures };
}

test('actual workflow definitions allow a complete passing set', async () => {
  assert.deepEqual(await fixture(), { completed: true, failures: [] });
});

test('actual workflow filters exclude unrelated checks for documentation', async () => {
  const runs = names.filter(name => ['PR CI trigger', 'Markdown', 'GitHub Actions Security Analysis with zizmor 🌈'].includes(name))
    .map((name, index) => unit(index + 1, { name, workflow_id: index + 1 }));
  assert.equal((await fixture({ files: ['README.md'], runs })).completed, true);
});

test('missing applicable workflows keep a trigger-only run pending', async () => {
  assert.equal((await fixture({ runs: [unit(1, { name: 'PR CI trigger' })] })).completed, false);
});

test('missing Unit tests stays pending even when every other workflow passes', async () => {
  const runs = names.filter(name => name !== 'Unit tests').map((name, index) => unit(index + 1, { name, workflow_id: index + 1 }));
  assert.equal((await fixture({ runs })).completed, false);
});

test('the completion event refreshes stale API data after a successful retry', async () => {
  const runs = names.map((name, index) => unit(index + 1, { name, workflow_id: index + 1 }));
  runs[0].conclusion = 'failure';
  assert.deepEqual(await fixture({ runs, source: { ...runs[0], run_attempt: 2, conclusion: 'success' } }),
    { completed: true, failures: [] });
});

test('an older event cannot overwrite a newer retry', async () => {
  const runs = names.map((name, index) => unit(index + 1, { name, workflow_id: index + 1, run_attempt: 2 }));
  assert.deepEqual(await fixture({ runs, source: { ...runs[0], run_attempt: 1, conclusion: 'failure' } }),
    { completed: true, failures: [] });
});

test('renaming a Go file to documentation still requires Go validation', async () => {
  assert.equal((await fixture({
    files: [{ filename: 'README.md', previous_filename: 'pkg/old.go' }],
    runs: [unit(1, { name: 'PR CI trigger' })],
  })).completed, false);
});

test('large complete diffs can pass when all possible workflows passed', async () => {
  assert.equal((await fixture({ files: Array(301).fill('pkg/foo.go') })).completed, true);
});

test('truncated files and API failures fail closed', async () => {
  await assert.rejects(fixture({ changedFiles: 2 }), /path-filter file set/);
  await assert.rejects(fixture({ failContent: true }), /API unavailable/);
  await assert.rejects(fixture({ source: unit(9999) }), /complete set/);
});

const AsyncFunction = Object.getPrototypeOf(async function () {}).constructor;
for (const [result, completed, expected] of [
  ['success', 'true', 'success'], ['success', 'false', 'pending'],
  ['success', '', 'pending'], ['failure', 'true', 'error'], ['cancelled', '', 'error'],
]) {
  test(`the workflow publishes ${expected} for ${result}/${completed}`, async () => {
    const statuses = [];
    const github = { rest: { repos: { createCommitStatus: async status => statuses.push(status) } } };
    const context = { repo: { owner: 'obi', repo: 'obi' }, payload: { workflow_run: unit(1) }, serverUrl: 'https://github.com', runId: 1 };
    process.env.RESULT = result;
    process.env.COMPLETED = completed;
    await new AsyncFunction('github', 'context', steps[0].with.script)(github, context);
    await new AsyncFunction('github', 'context', steps.at(-1).with.script)(github, context);
    assert.equal(statuses.length, 2);
    assert.equal(statuses[0].state, 'pending');
    assert.equal(statuses[1].state, expected);
    assert.ok(statuses.every(status => status.context === 'Required checks' && status.sha === 'head'));
  });
}
