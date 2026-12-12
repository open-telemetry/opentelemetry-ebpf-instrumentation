// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

(() => {
  'use strict';

  const key = Symbol.for('otel-ebpf-instrumentation.redis-pubsub');
  if (globalThis[key]) {
    globalThis[key].enable();
    return;
  }
  const fs = require('fs');
  const crypto = require('crypto');
  const Module = require('module');
  let patched = new WeakSet();
  const restore = [];
  let enabled = false;
  let generation = 0;
  let loadHook;
  let previousLoad;

  const messageInfo = (reply) => {
    if (!Array.isArray(reply)) return;
    const kind = String(reply[0]);
    const pattern = kind === 'pmessage';
    if ((!pattern && kind !== 'message') || reply.length !== (pattern ? 4 : 3)) return;
    const channel = reply[pattern ? 2 : 1];
    const body = reply[pattern ? 3 : 2];
    if ((!Buffer.isBuffer(channel) && typeof channel !== 'string') ||
        (!Buffer.isBuffer(body) && typeof body !== 'string')) return;
    const text = channel.toString();
    if (Buffer.byteLength(text) > 256) return;
    if (Buffer.isBuffer(channel) && !Buffer.from(text).equals(channel)) return;
    return {channel: text, bodySize: Buffer.byteLength(body), pattern};
  };

  const invoke = (original, receiver, args, info) => {
    const activeGeneration = generation;
    let spanContext;
    try {
      spanContext = {
        traceId: crypto.randomBytes(16).toString('hex'),
        spanId: crypto.randomBytes(8).toString('hex'),
        traceFlags: 1,
      };
    } catch (_) {
      return Reflect.apply(original, receiver, args);
    }
    const context = globalThis[Symbol.for('otel-ebpf-instrumentation.span-context')];
    return context.withRootSpan(spanContext, () => {
      const start = process.hrtime.bigint();
      let failed = false;
      try {
        return Reflect.apply(original, receiver, args);
      } catch (err) {
        failed = true;
        throw err;
      } finally {
        const duration = process.hrtime.bigint() - start;
        try {
          const record = {
            v: 1, name: 'process',
            tid: spanContext.traceId, sid: spanContext.spanId,
            durNs: String(duration),
            redis: {channel: info.channel, bodySize: info.bodySize, failed},
          };
          if (enabled && generation === activeGeneration) fs.existsSync('/dev/null/obi-span/' + JSON.stringify(record));
        } catch (_) {
          // Instrumentation must preserve listener return values and exceptions.
        }
      }
    }, () => enabled && generation === activeGeneration);
  };

  const patch = (filename, exported) => {
    const patchedGeneration = generation;
    const normalized = filename.replace(/\\/g, '/');
    if (normalized.endsWith('/ioredis/built/DataHandler.js')) {
      const prototype = exported && exported.default && exported.default.prototype;
      if (!prototype || patched.has(prototype)) return;
      const original = prototype.handleSubscriberReply;
      if (typeof original !== 'function') return;
      const wrapped = function (...args) {
        if (!enabled || generation !== patchedGeneration) return Reflect.apply(original, this, args);
        let info;
        try {
          if (this.redis.condition && this.redis.condition.subscriber) {
            info = messageInfo(args[0]);
            if (info) {
              const event = info.pattern ? 'pmessage' : 'message';
              if (!this.redis.listenerCount(event) && !this.redis.listenerCount(event + 'Buffer')) info = undefined;
            }
          }
        } catch (_) { info = undefined; }
        return info ? invoke(original, this, args, info) : Reflect.apply(original, this, args);
      };
      prototype.handleSubscriberReply = wrapped;
      restore.push(() => {
        if (prototype.handleSubscriberReply === wrapped) prototype.handleSubscriberReply = original;
      });
      patched.add(prototype);
    } else if (normalized.endsWith('/@redis/client/dist/lib/client/pub-sub.js')) {
      const prototype = exported && exported.PubSub && exported.PubSub.prototype;
      if (!prototype || patched.has(prototype)) return;
      const original = prototype.handleMessageReply;
      if (typeof original !== 'function') return;
      const wrapped = function (...args) {
        if (!enabled || generation !== patchedGeneration) return Reflect.apply(original, this, args);
        let info;
        try {
          info = messageInfo(args[0]);
          if (info) {
            const sets = this.listeners[info.pattern ? 'PATTERNS' : 'CHANNELS'].get(String(args[0][1]));
            if (!sets || (!sets.buffers.size && !sets.strings.size)) info = undefined;
          }
        } catch (_) { info = undefined; }
        return info ? invoke(original, this, args, info) : Reflect.apply(original, this, args);
      };
      prototype.handleMessageReply = wrapped;
      restore.push(() => {
        if (prototype.handleMessageReply === wrapped) prototype.handleMessageReply = original;
      });
      patched.add(prototype);
    }
  };

  const enable = () => {
    if (enabled) return;
    enabled = true;
    for (const [filename, entry] of Object.entries(require.cache)) {
      try { patch(filename, entry.exports); } catch (_) {}
    }
    if (loadHook) return;
    const load = Module._load;
    const wrapped = function (request, parent) {
      const exported = Reflect.apply(load, this, arguments);
      try {
        if (enabled && typeof request === 'string' && /(?:DataHandler|pub-sub)(?:\.js)?$/.test(request)) {
          patch(Module._resolveFilename(request, parent), exported);
        }
      } catch (_) {}
      return exported;
    };
    previousLoad = load;
    loadHook = wrapped;
    Module._load = wrapped;
  };
  globalThis[key] = {
    enable,
    disable() {
      enabled = false;
      generation++;
      globalThis[Symbol.for('otel-ebpf-instrumentation.span-context')]?.deactivate('redis');
      for (const undo of restore.splice(0).reverse()) undo();
      if (Module._load === loadHook) {
        Module._load = previousLoad;
        loadHook = undefined;
        previousLoad = undefined;
      }
      patched = new WeakSet();
    },
  };
  enable();
})();
