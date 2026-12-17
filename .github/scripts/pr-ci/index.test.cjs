// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const requiredChecks = require('./index.cjs');

function fixture(selected = ['unit'], results = {}) {
  return {
    select: { result: 'success', outputs: { workflows: JSON.stringify(selected) } },
    security: { result: 'success' },
    compatibility: { result: 'skipped' },
    unit: { result: 'success' },
    integration: { result: 'skipped' },
    ...Object.fromEntries(Object.entries(results).map(([name, result]) => [name, { result }])),
  };
}

test('passing selected workflows and intentional skips satisfy the gate', () => {
  assert.deepEqual(requiredChecks(fixture()), []);
});

test('documentation can skip Compatibility, unit and integration tests', () => {
  assert.deepEqual(requiredChecks(fixture([], { unit: 'skipped' })), []);
});

for (const name of ['unit', 'compatibility']) {
  for (const result of ['failure', 'cancelled', 'skipped', 'in_progress', undefined]) {
    test(`selected ${name} cannot report ${result}`, () => {
      assert.deepEqual(requiredChecks(fixture([name], { [name]: result })), [`${name}: ${result}`]);
    });
  }
  test(`missing selected ${name} cannot satisfy the gate`, () => {
    const needs = fixture([name]);
    delete needs[name];
    assert.throws(() => requiredChecks(needs), /Invalid required workflow selection/);
  });
}

test('selected Compatibility succeeds when its workflow passes', () => {
  assert.deepEqual(requiredChecks(fixture(['compatibility'], { compatibility: 'success' })), []);
});

test('the unconditional security dependency must be present and successful', () => {
  for (const result of ['failure', 'cancelled', 'skipped']) {
    assert.deepEqual(requiredChecks(fixture([], { security: result })), [`security: ${result}`]);
  }
  const needs = fixture();
  delete needs.security;
  assert.deepEqual(requiredChecks(needs), ['Missing required dependency: security']);
});

for (const result of ['failure', 'cancelled', 'skipped']) {
  test(`workflow selection reporting ${result} fails the gate`, () => {
    assert.deepEqual(requiredChecks(fixture([], { select: result })),
      ['Required workflow selection did not succeed']);
  });
}

test('missing or malformed selection outputs cannot silently skip tests', () => {
  for (const value of [undefined, '', 'null', '{}', '[1]', '["unknown"]']) {
    const needs = fixture();
    needs.select.outputs.workflows = value;
    assert.throws(() => requiredChecks(needs));
  }
});

test('gate changes require every dependency to succeed', () => {
  assert.deepEqual(requiredChecks(fixture(['all'])), ['compatibility: skipped', 'integration: skipped']);
  assert.deepEqual(requiredChecks(fixture(['all'], { integration: 'success', compatibility: 'success' })), []);
});

test('any observed dependency failure blocks the gate', () => {
  assert.deepEqual(requiredChecks(fixture([], { integration: 'failure' })), ['integration: failure']);
});

test('a successful retry clears the dependency failure', () => {
  assert.deepEqual(requiredChecks(fixture(['unit'], { unit: 'failure' })), ['unit: failure']);
  assert.deepEqual(requiredChecks(fixture(['unit'], { unit: 'success' })), []);
});

test('the gate explicitly needs every validation job in the workflow', () => {
  const directory = path.resolve(__dirname, '../..');
  const workflow = fs.readFileSync(path.join(directory, 'workflows/pull_request_ci.yml'), 'utf8');
  const jobs = [...workflow.split('\njobs:\n')[1].matchAll(/^  ([\w-]+):$/gm)]
    .map(match => match[1]);
  const gate = workflow.split('\n  required-checks:\n')[1];
  const dependencies = gate.match(/    needs:\n((?:      - [\w-]+\n)+)/)[1]
    .trim().split('\n').map(line => line.trim().slice(2));
  assert.deepEqual(new Set(dependencies),
    new Set(jobs.filter(name => !['required-checks', 'weaver-coverage'].includes(name))));
  assert.match(gate, /if: always\(\)/);

  const filters = fs.readFileSync(path.join(directory, 'pr-ci-paths.yml'), 'utf8');
  const names = [...filters.matchAll(/^([\w-]+):$/gm)].map(match => match[1]);
  assert.deepEqual(new Set(names),
    new Set(['all', ...jobs.filter(name =>
      !['select', 'security', 'required-checks', 'weaver-coverage'].includes(name))]));
  assert.match(workflow, /types: \[opened, synchronize, reopened, edited\]/);
  assert.match(workflow, /run: node --test \.github\/scripts\/pr-ci\/\*\.test\.cjs/);
  assert.doesNotMatch(workflow, /workflow_run:|statuses: write/);
});

test('Compatibility enforces the Go API assessment for selected PR revisions', t => {
  const directory = path.resolve(__dirname, '../..');
  const workflow = fs.readFileSync(path.join(directory, 'workflows/pull_request_ci.yml'), 'utf8');
  const job = workflow.split('\n  compatibility:\n')[1].split(/\n  [\w-]+:\n/)[0];
  assert.match(job, /uses: \$\/\.github\/workflows\/compatibility.yml/);
  assert.match(job, /^    needs: select$/m);
  assert.ok(job.includes("if: contains(fromJSON(needs.select.outputs.workflows), 'all') || contains(fromJSON(needs.select.outputs.workflows), 'compatibility')"));
  assert.ok(job.includes('ref: ${{ github.sha }}'));
  assert.ok(job.includes("target_ref: ${{ format('{0}^1', github.sha) }}"));

  const child = fs.readFileSync(path.join(directory, 'workflows/compatibility.yml'), 'utf8');
  assert.doesNotMatch(child, /^  pull_request:/m);
  assert.match(child, /  push:\n    branches: \[main\]/);
  const comparison = child.split('\n      - name: Compare public Go API\n')[1]
    .split('\n      - name:')[0];
  assert.doesNotMatch(comparison, /continue-on-error:/);
  const assessment = child.split('\n  go-api:\n')[1];
  assert.doesNotMatch(assessment, /^    continue-on-error:/m);
  for (const name of ['Summarize Go API result', 'Upload comparison report']) {
    const step = assessment.split(`\n      - name: ${name}\n`)[1].split('\n      - name:')[0];
    assert.match(step, /if: always\(\)/);
  }

  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pr-ci-compatibility-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  fs.writeFileSync(path.join(root, 'Makefile'),
    'check-compat:\n' +
    '\t@mkdir -p testoutput\n' +
    '\t@echo \'{"api_reports_generated":true}\' > testoutput/compatibility.json\n' +
    '\t@exit $$COMPARISON_EXIT_CODE\n');
  const run = comparison.split('        run: |\n')[1].replace(/^ {10}/gm, '');
  for (const code of [0, 1, 2]) {
    const result = spawnSync('bash', ['-eo', 'pipefail', '-c', run], {
      cwd: root, encoding: 'utf8', env: { ...process.env, COMPARISON_EXIT_CODE: String(code) },
    });
    assert.ifError(result.error);
    assert.equal(result.signal, null);
    assert.equal(result.status === 0, code === 0, result.stderr);
    assert.equal(JSON.parse(fs.readFileSync(path.join(root, 'testoutput/compatibility.json'))).api_reports_generated, true);
    const conclusion = result.status === 0 ? 'success' : 'failure';
    assert.deepEqual(requiredChecks(fixture(['compatibility'], { compatibility: conclusion })),
      code === 0 ? [] : ['compatibility: failure']);
  }
});


test('called workflows isolate PR concurrency by parent run ID', () => {
  const directory = path.resolve(__dirname, '../..');
  const workflow = fs.readFileSync(path.join(directory, 'workflows/pull_request_ci.yml'), 'utf8');
  const called = [...workflow.matchAll(/^    uses: \$\/(\.github\/workflows\/[^\n]+)$/gm)]
    .map(match => match[1]);
  assert.ok(called.length > 0);
  for (const file of called) {
    const child = fs.readFileSync(path.resolve(directory, '..', file), 'utf8');
    const group = child.match(/^  group: (.+)$/m)?.[1];
    assert.ok(group?.endsWith("-${{ github.event_name == 'pull_request' && github.run_id || 'standalone' }}"),
      `${file} must isolate its concurrency group to the parent PR run`);
    if (file.endsWith('/check_gh_actions_security.yml')) {
      assert.match(child, /uses: zizmorcore\/zizmor-action@[a-f0-9]{40}/);
      assert.doesNotMatch(child, /uses: .*\.github\/workflows\//);
    }
  }
});
