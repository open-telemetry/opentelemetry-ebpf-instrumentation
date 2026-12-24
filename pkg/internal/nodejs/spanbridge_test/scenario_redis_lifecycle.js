// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

'use strict';
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const hooks = require('async_hooks');
const Module = require('module');
const { EventEmitter } = require('events');
const [client, load, manual] = process.argv.slice(2);
let activeHooks = 0;
const createHook = hooks.createHook;
hooks.createHook = callbacks => {
  const hook = createHook(callbacks);
  if (!callbacks.before && !callbacks.after) return hook;
  const enable = hook.enable.bind(hook);
  const disable = hook.disable.bind(hook);
  let enabled = false;
  hook.enable = () => { if (!enabled) activeHooks++; enabled = true; return enable(); };
  hook.disable = () => { if (enabled) activeHooks--; enabled = false; return disable(); };
  return hook;
};
const records = [];
const overrides = [];
const exists = fs.existsSync;
fs.existsSync = (file, ...args) => {
  if (file.startsWith('/dev/null/obi-span/')) {
    records.push(JSON.parse(file.slice('/dev/null/obi-span/'.length)));
    return false;
  }
  if (file.startsWith('/dev/null/obi-mspan/')) {
    overrides.push(file);
    return false;
  }
  return exists(file, ...args);
};
const inject = name => eval(fs.readFileSync(path.join(__dirname, '..', name + '.js'), 'utf8'));
const modules = () => client === 'ioredis'
  ? require('ioredis/built/DataHandler').default
  : require('@redis/client/dist/lib/client/pub-sub').PubSub;
let Client = load === 'cached' ? modules() : undefined;
const originalLoad = Module._load;
inject('spancontext');
if (manual === 'on') inject('spanbridge');
inject('redis_pubsub');
assert.equal(activeHooks, 0, 'injection alone must not enable a context hook');
Client ||= modules();
assert.equal(activeHooks, 0, 'loading a Redis client must not enable a context hook');
const shared = globalThis[Symbol.for('otel-ebpf-instrumentation.span-context')];
const redis = globalThis[Symbol.for('otel-ebpf-instrumentation.redis-pubsub')];
let dispatch, prototype, method;
let calls = 0;
let pending;
const listener = () => {
  calls++;
  pending = new Promise(resolve => setTimeout(() => {
    // Disabling Redis must also retire context inherited by pending work.
    const span = shared.contextManager.active().getValue(Symbol.for('OpenTelemetry Context Key SPAN'));
    if (span) assert.equal(span._contextEnabled(), false);
    resolve();
  }, 1));
};
if (client === 'ioredis') {
  prototype = Client.prototype;
  method = 'handleSubscriberReply';
  const handler = Object.create(prototype);
  handler.redis = new EventEmitter();
  handler.redis.condition = {subscriber: true};
  handler.redis.on('message', listener);
  dispatch = () => handler.handleSubscriberReply(['message', 'orders', 'hello'].map(value => Buffer.from(value)));
} else {
  prototype = Client.prototype;
  method = 'handleMessageReply';
  const pubsub = new Client();
  pubsub.listeners.CHANNELS.set('orders', {strings: new Set([listener]), buffers: new Set()});
  dispatch = () => pubsub.handleMessageReply(['message', 'orders', 'hello'].map(value => Buffer.from(value)));
}
(async () => {
  const wrapped = prototype[method];
  const applicationWrapper = function (...args) { return Reflect.apply(wrapped, this, args); };
  prototype[method] = applicationWrapper;
  dispatch();
  assert.equal(activeHooks, 1);
  assert.equal(records.length, 1);
  // Reinjection with Redis disabled but manual spans enabled keeps shared
  // context available, while restoring the Redis methods and loader.
  shared.configure(true);
  redis.disable();
  assert.equal(activeHooks, 0, 'unused manual-span support must not keep the hook enabled');
  assert.equal(prototype[method], applicationWrapper, "preserve wrappers installed by the application");
  if (manual === 'off') assert.equal(Module._load, originalLoad);
  const overrideCount = overrides.length;
  await pending;
  assert.equal(overrides.length, overrideCount);
  dispatch();
  await pending;
  assert.equal(records.length, 1);
  shared.configure(false);
  assert.equal(activeHooks, 0);
  shared.configure(true);
  inject('redis_pubsub');
  dispatch();
  assert.equal(records.length, 2);
  redis.disable();
  await pending;
  shared.configure(false);
  assert.equal(activeHooks, 0);
  assert.equal(calls, 3);
  process.stdout.write(JSON.stringify({calls}));
})().catch(err => { console.error(err); process.exitCode = 1; });
