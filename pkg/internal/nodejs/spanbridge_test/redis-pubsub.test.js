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

for (const client of ['ioredis', 'node-redis']) {
  for (const load of ['cached', 'late']) {
    for (const manual of ['on', 'off']) {
      test(`Redis callback context: ${client}, ${load}, manual spans ${manual}`, () => {
        const stdout = execFileSync(process.execPath, [path.join(__dirname, 'scenario_redis_context.js'), client, load, manual], {encoding: 'utf8'});
        assert.equal(JSON.parse(stdout).processing, 4);
        const lifecycle = execFileSync(process.execPath, [path.join(__dirname, 'scenario_redis_lifecycle.js'), client, load, manual], {encoding: 'utf8'});
        assert.equal(JSON.parse(lifecycle).calls, 3);
      });
    }
  }
}

test('buffered socket writes keep only an unambiguous consumer parent', () => {
  const stdout = execFileSync(process.execPath, [path.join(__dirname, 'scenario_buffered_writes.js')], {encoding: 'utf8'});
  assert.equal(JSON.parse(stdout).completed, 3);
});
