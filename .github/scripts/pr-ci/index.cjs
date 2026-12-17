// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

module.exports = function requiredChecks(needs) {
  if (needs.select?.result !== 'success') {
    return ['Required workflow selection did not succeed'];
  }
  const selected = JSON.parse(needs.select.outputs.workflows);
  if (!Array.isArray(selected) || selected.some(name =>
    typeof name !== 'string' || (name !== 'all' && !Object.hasOwn(needs, name)))) {
    throw new Error('Invalid required workflow selection');
  }
  const required = new Set(['select', 'security', ...selected]);
  if (required.has('all') || ['integration', 'k8s', 'oats'].some(name => required.has(name))) {
    required.add('weaver-coverage');
  }
  const failures = [];
  for (const name of required) {
    if (name !== 'all' && !Object.hasOwn(needs, name)) {
      failures.push(`Missing required dependency: ${name}`);
    }
  }
  for (const [name, job] of Object.entries(needs)) {
    if (job.result === 'success') continue;
    if (job.result === 'skipped' && !required.has('all') && !required.has(name)) continue;
    failures.push(`${name}: ${job.result}`);
  }
  return failures;
};
