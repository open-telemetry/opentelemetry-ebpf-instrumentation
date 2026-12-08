// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const path = require('node:path');

for (const scenario of ['cached', 'late']) {
  test(`Redis callback handoff preserves behavior (${scenario} module load)`, () => {
    const stdout = execFileSync(process.execPath, [path.join(__dirname, 'scenario_redis_pubsub.js'), scenario], {encoding: 'utf8'});
    assert.equal(JSON.parse(stdout).records, 8);
  });
}
