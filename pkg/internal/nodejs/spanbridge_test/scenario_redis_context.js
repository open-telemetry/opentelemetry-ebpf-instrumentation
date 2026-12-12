// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

'use strict';
const fs = require('fs');
const path = require('path');
const assert = require('node:assert/strict');
const { EventEmitter } = require('events');
const net = require('net');
const probeSocket = Symbol('probe-socket');
let delayedWrite;
let delayWrite = false;
const nativeWrite = net.Socket.prototype._writeGeneric;
net.Socket.prototype._writeGeneric = function (...args) {
  if (!this[probeSocket]) return Reflect.apply(nativeWrite, this, args);
  if (delayWrite) { delayedWrite = args; return true; }
  const sc = current().spanContext();
  if (delayedWrite && delayedWrite[3] === args[3]) args[3]();
  if (!transportThrows) {
    assert.equal(override, '+' + sc.traceId + sc.spanId);
  }
  return true;
};
const [client, load, manual] = process.argv.slice(2);
const modules = () => client === 'ioredis'
  ? require('ioredis/built/DataHandler').default
  : require('@redis/client/dist/lib/client/pub-sub').PubSub;
let Client = load === 'cached' ? modules() : undefined;
const records = [];
let override;
let transportThrows = false;
const exists = fs.existsSync;
fs.existsSync = (file, ...args) => {
  if (typeof file === 'string' && file.startsWith('/dev/null/obi-mspan/')) {
    const value = file.slice('/dev/null/obi-mspan/'.length);
    if (transportThrows) throw new Error('transport unavailable');
    override = value === '-' ? undefined : value;
    return false;
  }
  if (typeof file === 'string' && file.startsWith('/dev/null/obi-span/')) {
    records.push(JSON.parse(file.slice('/dev/null/obi-span/'.length)));
    if (transportThrows) throw new Error('transport unavailable');
    return false;
  }
  return exists(file, ...args);
};
const inject = (name) => {
  eval(fs.readFileSync(path.join(__dirname, '..', name), 'utf8').replace('= false; /*OBI_TRACES_ENABLED*/', '= true; /*OBI_TRACES_ENABLED*/'));
};
inject('fdextractor.js');
globalThis[Symbol.for('otel-ebpf-instrumentation.fdextractor')].requestFd = () => 42;
inject('spancontext.js');
inject('redis_pubsub.js');
if (manual === 'on') inject('spanbridge.js');
// Re-injection must preserve scopes without wrapping dispatch twice.
inject('spancontext.js');
inject('redis_pubsub.js');
Client ||= modules();
const shared = globalThis[Symbol.for('otel-ebpf-instrumentation.span-context')];
const SPAN_KEY = Symbol.for('OpenTelemetry Context Key SPAN');
const current = () => shared.contextManager.active().getValue(SPAN_KEY);
const tracer = manual === 'on' ? require('@opentelemetry/api').trace.getTracer('app') : undefined;
const socket = new net.Socket();
socket[probeSocket] = true;
const pending = [];
const seen = new Map();
const failure = new Error('listener failed');
const listener = (...args) => {
  const body = String(args[client === 'ioredis' ? 1 : 0]);
  const span = current();
  const sc = span.spanContext();
  assert.equal(span._rootTrace, true);
  if (!transportThrows) assert.equal(override, '+' + sc.traceId + sc.spanId);
  assert.notEqual(sc.traceId, '1'.repeat(32));
  // A queued socket write must refresh context even if no before-hook fired.
  override = '+' + '9'.repeat(48);
  assert.equal(socket._writeGeneric(false, 'request', 'utf8', () => {}), true);
  seen.set(body, sc);
  if (body === 'explode') throw failure;
  const child = (name) => {
    if (!tracer) return;
    const child = tracer.startSpan(name);
    assert.equal(child.spanContext().traceId, sc.traceId);
    child.end();
  };
  child('sync-' + body);
  pending.push((async () => {
    await Promise.resolve();
    assert.equal(current(), span);
    if (!transportThrows) assert.equal(override, '+' + sc.traceId + sc.spanId);
    await new Promise(resolve => setTimeout(resolve, body === 'one' ? 15 : 5));
    assert.equal(current(), span);
    if (!transportThrows) assert.equal(override, '+' + sc.traceId + sc.spanId);
    child('async-' + body);
  })());
};
let dispatch;
if (client === 'ioredis') {
  const handler = Object.create(Client.prototype);
  handler.redis = new EventEmitter();
  handler.redis.condition = {subscriber: true};
  handler.redis.on('message', listener);
  dispatch = body => handler.handleSubscriberReply(['message', 'orders.eu', body].map(value => Buffer.from(value)));
} else {
  const pubsub = new Client();
  pubsub.listeners.CHANNELS.set('orders.eu', {strings: new Set([listener]), buffers: new Set()});
  dispatch = body => pubsub.handleMessageReply(['message', 'orders.eu', body].map(value => Buffer.from(value)));
}

async function run() {
  const queued = {traceId: '3'.repeat(32), spanId: '4'.repeat(16)};
  const connecting = {traceId: '5'.repeat(32), spanId: '6'.repeat(16)};
  let completed = false;
  shared.withRootSpan(queued, () => {
    delayWrite = true;
    socket._writeGeneric(false, 'queued request', 'utf8', () => {
      assert.equal(current().spanContext(), queued);
      completed = true;
    });
  });
  delayWrite = false;
  shared.withRootSpan(connecting, () => {
    socket._writeGeneric(...delayedWrite);
    assert.equal(current().spanContext(), connecting);
  });
  assert.equal(completed, true);
  delayedWrite = undefined;
  const outer = {_spanContext: {traceId: '1'.repeat(32), spanId: '2'.repeat(16)}};
  shared.registerSpan(outer);
  const outside = new Promise(resolve => setTimeout(() => {
    assert.equal(current(), undefined);
    assert.equal(override, undefined);
    resolve();
  }, 25));
  shared.contextManager.with(shared.ROOT_CONTEXT.setValue(SPAN_KEY, outer), () => {
    for (const body of ['one', 'two']) {
      assert.equal(dispatch(body), true);
      assert.equal(current(), outer);
      assert.equal(override, '0042' + outer._spanContext.traceId + outer._spanContext.spanId);
    }
    assert.throws(() => dispatch('explode'), err => err === failure);
    assert.equal(current(), outer);
    assert.equal(override, '0042' + outer._spanContext.traceId + outer._spanContext.spanId);
  });
  assert.equal(current(), undefined);
  assert.equal(override, undefined);
  assert.notEqual(seen.get('one').traceId, seen.get('two').traceId);
  transportThrows = true;
  assert.doesNotThrow(() => dispatch('transport'));
  transportThrows = false;
  await Promise.all([...pending, outside]);
  const processing = records.filter(record => record.redis);
  assert.equal(processing.length, 4);
  for (const [body, sc] of seen) {
    const record = processing.find(record => record.sid === sc.spanId);
    assert.ok(record, body);
    assert.equal(record.tid, sc.traceId);
    assert.equal(record.psid, undefined);
    assert.equal(record.redis.failed, body === 'explode');
  }
  if (tracer) {
    const children = records.filter(record => !record.redis);
    assert.equal(children.length, 6);
    for (const child of children) {
      const sc = seen.get(child.name.split('-')[1]);
      assert.equal(child.tid, sc.traceId);
      assert.equal(child.psid, sc.spanId);
      assert.equal(child.rootTrace, true);
    }
  }
  socket.destroy();
  process.stdout.write(JSON.stringify({processing: processing.length}));
}
run().catch(err => {
  process.stderr.write(String(err.stack || err));
  process.exitCode = 1;
});
