// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

const fs = require('node:fs');
const path = require('node:path');
const YAML = require('yaml');
const { minimatch } = require('minimatch');

function matches(value, patterns) {
  let included = false;
  for (const pattern of patterns) {
    const negative = pattern.startsWith('!');
    let glob = negative ? pattern.slice(1) : pattern;
    // GitHub's **.go also matches nested files; minimatch requires a globstar segment.
    if (glob.startsWith('**.')) glob = `**/*${glob.slice(2)}`;
    if (/[^a-zA-Z0-9_./* -]/.test(glob)) {
      throw new Error(`Unsupported workflow filter: ${pattern}`);
    }
    if (minimatch(value, glob, { dot: true, nonegate: true, nocomment: true })) {
      included = !negative;
    }
  }
  return included;
}

function applies(workflow, pr, files) {
  if (!workflow || !Object.hasOwn(workflow.on, 'pull_request')) return false;
  const filters = workflow.on.pull_request || {};
  const supported = new Set(['branches', 'branches-ignore', 'paths', 'paths-ignore']);
  for (const key of Object.keys(filters)) {
    if (!supported.has(key)) throw new Error(`Unsupported PR filter: ${key}`);
  }
  if (filters.branches && !matches(pr.base.ref, filters.branches)) return false;
  if (filters['branches-ignore'] && matches(pr.base.ref, filters['branches-ignore'])) return false;
  if (filters.paths) return files.some(file => matches(file, filters.paths));
  if (filters['paths-ignore']) return files.some(file => !matches(file, filters['paths-ignore']));
  return true;
}

function identity(run) {
  return run.pull_requests?.length === 1 ? run.pull_requests[0] : undefined;
}

function evaluate(runs, prs, expected, core) {
  const latest = new Map();
  for (const run of runs) {
    const pr = identity(run);
    if (pr) {
      const current = prs.find(current => current.number === pr.number);
      if (!current || current.base.sha !== pr.base.sha ||
          (pr.base.ref && current.base.ref !== pr.base.ref)) continue;
    }
    // Historical runs without identity cannot safely supersede one another.
    const key = pr ? `${run.workflow_id}:${pr.number}` : `run:${run.id}`;
    if (!latest.has(key) || run.id > latest.get(key).id) latest.set(key, run);
  }

  const selected = [...latest.values()];
  const missing = [];
  for (const pr of prs) {
    for (const name of expected.get(pr.number)) {
      if (!selected.some(run => run.name === name &&
          (identity(run)?.number === pr.number || (!identity(run) && prs.length === 1)))) {
        missing.push(`PR #${pr.number}: ${name}`);
      }
    }
  }
  for (const name of missing) core.info(`Waiting for ${name}`);
  const passing = new Set(['success', 'neutral', 'skipped']);
  for (const run of selected) {
    core.info(`${run.name}: ${run.status} ${run.conclusion || ''} ${run.html_url}`);
    if (run.status === 'completed' && !passing.has(run.conclusion)) {
      core.setFailed(`Required workflow did not pass: ${run.html_url}`);
    }
  }
  core.setOutput('completed', prs.length > 0 && missing.length === 0 &&
    selected.every(run => run.status === 'completed'));
}

module.exports = async function aggregate({ github, context, core }) {
  const source = context.payload.workflow_run;
  const required = new Set(process.env.REQUIRED_WORKFLOWS.trim().split('\n'));
  const directory = path.resolve(__dirname, '../../workflows');
  const paths = new Map();
  for (const file of fs.readdirSync(directory).filter(file => /\.ya?ml$/.test(file))) {
    const workflow = YAML.parse(fs.readFileSync(path.join(directory, file), 'utf8'));
    if (required.has(workflow.name)) paths.set(workflow.name, `.github/workflows/${file}`);
  }
  if (paths.size !== required.size) throw new Error('Cannot locate all required workflow definitions');

  const associated = await github.paginate(github.rest.repos.listPullRequestsAssociatedWithCommit, {
    ...context.repo, commit_sha: source.head_sha, per_page: 100,
  });
  const prs = [];
  for (const pr of associated) {
    if (pr.state !== 'open' || pr.head.sha !== source.head_sha ||
        !matches(pr.base.ref, ['main', 'release-*'])) continue;
    const { data: current } = await github.rest.pulls.get({ ...context.repo, pull_number: pr.number });
    if (current.state === 'open' && current.head.sha === source.head_sha) prs.push(current);
  }

  const expected = new Map();
  const definitions = new Map();
  for (const pr of prs) {
    const files = await github.paginate(github.rest.pulls.listFiles, {
      ...context.repo, pull_number: pr.number, per_page: 100,
    });
    if (files.length !== pr.changed_files) {
      throw new Error(`Cannot confirm GitHub's path-filter file set for PR #${pr.number}`);
    }
    // Use all paths conservatively when GitHub's 300-file scheduling limit applies.
    const changedPaths = files.flatMap(file => [file.filename, file.previous_filename].filter(Boolean));
    const names = [];
    for (const [name, file] of paths) {
      const key = `${pr.base.sha}:${file}`;
      if (!definitions.has(key)) {
        let workflow;
        try {
          const { data } = await github.rest.repos.getContent({
            ...context.repo, path: file, ref: pr.base.sha,
          });
          workflow = YAML.parse(Buffer.from(data.content, data.encoding).toString('utf8'));
        } catch (error) {
          if (error.status !== 404) throw error;
        }
        definitions.set(key, workflow);
      }
      const workflow = definitions.get(key);
      if (workflow && workflow.name !== name) throw new Error(`Required workflow renamed: ${file}`);
      if (applies(workflow, pr, changedPaths)) names.push(name);
    }
    expected.set(pr.number, names);
  }

  const runs = await github.paginate(github.rest.actions.listWorkflowRunsForRepo, {
    ...context.repo, event: 'pull_request', head_sha: source.head_sha, per_page: 100,
  });
  const sourceIndex = runs.findIndex(run => run.id === source.id && required.has(run.name));
  if (sourceIndex < 0 || runs.length >= 1000) {
    throw new Error('Cannot confirm a complete set of workflow runs');
  }
  const current = runs[sourceIndex];
  if (source.run_attempt > current.run_attempt ||
      (source.run_attempt === current.run_attempt && source.status === 'completed')) {
    runs[sourceIndex] = source;
  }
  evaluate(runs.filter(run => required.has(run.name)), prs, expected, core);
};

module.exports.matches = matches;
module.exports.applies = applies;
module.exports.evaluate = evaluate;
