// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

'use strict';
const assert = require('node:assert/strict');
const fs = require('fs');
const net = require('net');
const path = require('path');
const probe = Symbol('probe');
const generic = net.Socket.prototype._writeGeneric;
let shared;
let override;
const exists = fs.existsSync;
fs.existsSync = (file, ...args) => {
  if (file.startsWith('/dev/null/obi-mspan/')) {
    override = file.endsWith('/-') ? undefined : file.slice('/dev/null/obi-mspan/'.length);
    return false;
  }
  return exists(file, ...args);
};
const calls = [];
const callbacks = [];
net.Socket.prototype._writeGeneric = function (writev, data, encoding, cb) {
  if (!this[probe]) return Reflect.apply(generic, this, arguments);
  const span = shared.contextManager.active().getValue(Symbol.for('OpenTelemetry Context Key SPAN'));
  const trace = span && span.spanContext().traceId;
  calls.push({data: writev ? data.map(entry => String(entry.chunk)) : String(data), trace});
  assert.equal(override, span ? '+' + trace + span.spanContext().spanId : undefined);
  callbacks.push(cb);
};
for (const name of ['fdextractor', 'spancontext']) {
  eval(fs.readFileSync(path.join(__dirname, '..', name + '.js'), 'utf8').replace('= false; /*OBI_TRACES_ENABLED*/', '= true; /*OBI_TRACES_ENABLED*/'));
}
shared = globalThis[Symbol.for('otel-ebpf-instrumentation.span-context')];
const scope = (id, fn) => shared.withRootSpan({traceId: id.repeat(32), spanId: id.repeat(16)}, fn);
const socket = () => {
  const result = new net.Socket({highWaterMark: 1});
  result[probe] = true;
  return result;
};
const flush = () => { while (callbacks.length) callbacks.shift()(); };
const mixed = socket();
let completed = 0;
for (const id of ['a', 'b', 'c']) scope(id, () => {
  assert.equal(mixed.write(id, () => completed++), false, 'preserve backpressure');
});
assert.deepEqual(calls, [{data: 'a', trace: 'a'.repeat(32)}]);
flush();
assert.deepEqual(calls, [{data: 'a', trace: 'a'.repeat(32)}, {data: ['b', 'c'], trace: undefined}]);
assert.equal(completed, 3, 'call each write callback once');
assert.equal(override, undefined);

// The first native write's completion must not become the parent of a later
// write made outside any instrumented scope.
calls.length = 0;
const outside = socket();
scope('a', () => outside.write('a'));
outside.write('outside');
flush();
assert.deepEqual(calls, [{data: 'a', trace: 'a'.repeat(32)}, {data: 'outside', trace: undefined}]);

calls.length = 0;
const same = socket();
scope('d', () => {
  same.cork();
  same.write('one');
  same.end('two');
});
flush();
assert.deepEqual(calls, [{data: ['one', 'two'], trace: 'd'.repeat(32)}], 'keep native batching within one scope');

calls.length = 0;
const before = socket();
before.cork();
before.write('outside');
scope('e', () => before.write('inside'));
before.uncork();
flush();
assert.deepEqual(calls, [{data: ['outside', 'inside'], trace: undefined}]);

calls.length = 0;
const invalid = socket();
scope('f', () => {
  assert.throws(() => invalid.write({}), TypeError);
  invalid.write('valid');
});
flush();
assert.deepEqual(calls, [{data: 'valid', trace: 'f'.repeat(32)}]);
for (const stream of [mixed, outside, same, before, invalid]) stream.destroy();
process.stdout.write(JSON.stringify({completed}));
