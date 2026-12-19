// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

const fs = require('fs');
const path = require('path');
const { EventEmitter } = require('events');
const assert = require('node:assert/strict');
const scenario = process.argv[2];
const late = scenario === 'late';
const clients = () => ({
  DataHandler: require('ioredis/built/DataHandler').default,
  PubSub: require('@redis/client/dist/lib/client/pub-sub').PubSub,
});
let modules = late ? undefined : clients();
const records = [];
const exists = fs.existsSync;
let transportThrows = false;
fs.existsSync = (file, ...args) => {
  if (typeof file === 'string' && file.startsWith('/dev/null/obi-span/')) {
    records.push(JSON.parse(file.slice('/dev/null/obi-span/'.length)));
    if (transportThrows) throw new Error('transport unavailable');
    return false;
  }
  return exists(file, ...args);
};
const script = fs.readFileSync(path.join(__dirname, '..', 'spancontext.js'), 'utf8') + ';\n' + fs.readFileSync(path.join(__dirname, '..', 'redis_pubsub.js'), 'utf8');
eval(script);
eval(script);
modules ||= clients();

for (const client of ['ioredis', 'node-redis']) {
  const messages = [];
  let fail = false;
  const error = new Error('listener failed');
  const listener = (...args) => {
    if (fail) throw error;
    const until = process.hrtime.bigint() + 2000000n;
    while (process.hrtime.bigint() < until) {}
    messages.push(args);
  };
  let dispatch, remove;
  if (client === 'ioredis') {
    const handler = Object.create(modules.DataHandler.prototype);
    handler.redis = new EventEmitter();
    handler.redis.condition = {subscriber: true};
    handler.redis.on('message', listener);
    handler.redis.on('pmessage', listener);
    dispatch = (reply) => handler.handleSubscriberReply(reply);
    remove = () => handler.redis.removeAllListeners();
  } else {
    const pubsub = new modules.PubSub();
    pubsub.listeners.CHANNELS.set('orders.eu', {strings: new Set([listener]), buffers: new Set()});
    pubsub.listeners.PATTERNS.set('orders.*', {strings: new Set([listener]), buffers: new Set()});
    dispatch = (reply) => pubsub.handleMessageReply(reply);
    remove = () => {pubsub.listeners.CHANNELS.clear();pubsub.listeners.PATTERNS.clear();};
  }
  const reply = (...parts) => parts.map(x => Buffer.from(x));
  const before = records.length;
  assert.equal(dispatch(reply('message', 'orders.eu', '')), true);
  assert.equal(dispatch(reply('pmessage', 'orders.*', 'orders.eu', 'a\x00b')), true);
  assert.equal(messages.length, 2);
  assert.equal(records.length - before, 2);
  assert.deepEqual(records.slice(before).map(r => r.redis.channel), ['orders.eu', 'orders.eu']);
  assert.deepEqual(records.slice(before).map(r => r.redis.bodySize), [0, 3]);
  for (const rec of records.slice(before)) {
    assert.equal(rec.name, 'process');
    assert.ok(BigInt(rec.durNs) >= 2000000n);
    assert.equal(rec.redis.failed, false);
    assert.equal(rec.psid, undefined);
  }
  transportThrows = true;
  assert.doesNotThrow(() => dispatch(reply('message', 'orders.eu', 'ok')));
  fail = true;
  assert.throws(() => dispatch(reply('message', 'orders.eu', 'fail')), e => e === error);
  assert.equal(records.at(-1).redis.failed, true);
  transportThrows = false;
  fail = false;
  remove();
  const after = records.length;
  dispatch(reply('message', 'orders.eu', 'unhandled'));
  assert.equal(records.length, after);
}
console.log(JSON.stringify({records: records.length}));
