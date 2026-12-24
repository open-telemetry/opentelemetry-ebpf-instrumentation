// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

(() => {
  'use strict';
  const key = Symbol.for('otel-ebpf-instrumentation.span-context');
  if (globalThis[key]) {
    globalThis[key].rehook();
    return;
  }
  const fs = require('fs');
  const debug = (message, error) => {
    if (!process.env.OTEL_EBPF_NODEJS_DEBUG) return;
    try { console.error('[obi-span-context] ' + message, error); } catch (_) {}
  };
  const { AsyncLocalStorage, createHook } = require('async_hooks');
  const SPAN_KEY = Symbol.for('OpenTelemetry Context Key SPAN');
  const SOCKET_WRITE_CALLBACK = 3;
  const requestFd = () => {
    const store = globalThis[Symbol.for('otel-ebpf-instrumentation.fdextractor')];
    return store && typeof store.requestFd === 'function' ? store.requestFd() : -1;
  };
  let overrideEmitted = false;
  const emitOverride = (span) => {
    const sc = span._spanContext;
    const fd = requestFd();
    // '+' preserves a consumer trace instead of adopting the socket's request.
    const prefix = span._rootTrace ? '+' : fd >= 0 && fd <= 9999 ? String(fd).padStart(4, '0') : '';
    try {
      fs.existsSync('/dev/null/obi-mspan/' + prefix + sc.traceId + sc.spanId);
      overrideEmitted = true;
    } catch (_) {}
  };
  const emitPop = () => {
    try { fs.existsSync('/dev/null/obi-mspan/-'); } catch (_) {}
    overrideEmitted = false;
  };
  // --- minimal context implementation --------------------------------------

  class Context {
    constructor(entries) {
      this._entries = entries || new Map();
    }
    getValue(key) {
      return this._entries.get(key);
    }
    setValue(key, value) {
      const m = new Map(this._entries);
      m.set(key, value);
      return new Context(m);
    }
    deleteValue(key) {
      const m = new Map(this._entries);
      m.delete(key);
      return new Context(m);
    }
  }

  const ROOT_CONTEXT = new Context();
  const spans = new WeakSet();
  const writeCallbacks = new WeakMap();
  const writeScopes = new WeakMap();
  const als = new AsyncLocalStorage();

  const activeSpan = (ctx) => {
    if (!ctx || typeof ctx.getValue !== 'function') return undefined;
    const s = ctx.getValue(SPAN_KEY);
    return enabled && spans.has(s) && (!s._contextEnabled || s._contextEnabled()) ? s : undefined;
  };

  const contextManager = {
    active() {
      return als.getStore() || ROOT_CONTEXT;
    },
    with(context, fn, thisArg, ...args) {
      const ctx = context || ROOT_CONTEXT;
      const outer = als.getStore() || ROOT_CONTEXT;
      // Consumer and manual spans share the same scope and restore its caller.
      const innerSpan = activeSpan(ctx);
      const outerSpan = activeSpan(outer);
      if (innerSpan) enableHook(innerSpan._contextOwner || 'manual');
      return als.run(ctx, () => {
        if (innerSpan) emitOverride(innerSpan);
        else if (outerSpan) emitPop();
        try {
          return fn.call(thisArg, ...args);
        } finally {
          // Synchronous exit: restore the outer active span, or pop if
          // there is none. The async-continuation case (a callback that runs
          // after this returns) is re-applied by the before-hook below.
          if (innerSpan || outerSpan) {
            const restore = activeSpan(outer);
            if (restore) emitOverride(restore);
            else emitPop();
          }
        }
      });
    },
    bind(context, target) {
      if (typeof target === 'function') {
        const self = this;
        return function (...args) {
          return self.with(context, target, this, ...args);
        };
      }
      return target;
    },
    enable() {
      return this;
    },
    disable() {
      return this;
    },
  };

  // Runs after fdextractor's request refresh. Reapply the span inherited by
  // this callback; pop on exit so an unrelated callback cannot inherit it.
  let mspanHook;
  let enabled = true;
  const owners = new Set();
  let hookEnabled = false;
  let hookDepth = 0;
  let hookFailed = false;
  const failHook = (err) => {
    hookFailed = true;
    hookDepth = 0;
    if (overrideEmitted) {
      overrideEmitted = false;
      emitPop();
    }
    try {
      if (mspanHook) mspanHook.disable();
    } catch (_) {
      // the hookFailed guard has already neutered both callbacks
    }
    debug('context hook failed; disabling it', err);
  };
  const disableHook = () => {
    if (mspanHook) mspanHook.disable();
    hookEnabled = false;
    hookDepth = 0;
    if (overrideEmitted) emitPop();
    als.disable();
  };
  const enableHook = (owner) => {
    if (!enabled) return;
    owners.add(owner);
    if (hookFailed || hookEnabled) return;
    try {
      if (!mspanHook) mspanHook = createHook({
        before() {
          if (hookFailed) return;
          hookDepth++;
          try {
            const span = activeSpan(als.getStore());
            if (span) {
              emitOverride(span);
              overrideEmitted = true;
            }
          } catch (err) {
            // never let the hook throw into the app
            failHook(err);
          }
        },
        after() {
          if (hookFailed) return;
          if (hookDepth > 0) hookDepth--;
          try {
            if (hookDepth === 0 && overrideEmitted) {
              emitPop();
              overrideEmitted = false;
            }
          } catch (err) {
            // never let the hook throw into the app
            failHook(err);
          }
        },
      });
      mspanHook.enable();
      hookEnabled = true;
    } catch (err) {
      hookFailed = true;
      debug('failed to install context hook', err);
    }
  };

  globalThis[key] = {
    ROOT_CONTEXT, contextManager, emitPop,
    registerSpan(span) { spans.add(span); },
    refresh() {
      const span = activeSpan(als.getStore());
      if (span) emitOverride(span);
      else if (overrideEmitted) emitPop();
    },
    queueSocketWrite(socket, write, args) {
      const ctx = contextManager.active();
      let queue = writeScopes.get(socket);
      if (!queue && !activeSpan(ctx)) return Reflect.apply(write, socket, args);
      if (!queue) {
        // Earlier buffered writes may predate the first instrumented scope.
        queue = {entries: (socket.writableBuffer || []).map(() => ({ctx: ROOT_CONTEXT})), pending: 0};
        writeScopes.set(socket, queue);
      }
      const entry = {ctx};
      queue.entries.push(entry);
      try {
        return Reflect.apply(write, socket, args);
      } catch (err) {
        const index = queue.entries.indexOf(entry);
        if (index >= 0) queue.entries.splice(index, 1);
        if (queue.entries.length === 0 && queue.pending === 0) writeScopes.delete(socket);
        throw err;
      }
    },
    writeSocket(socket, write, args) {
      const callback = args[SOCKET_WRITE_CALLBACK];
      let ctx = writeCallbacks.get(callback);
      if (!ctx) {
        const queue = writeScopes.get(socket);
        const count = args[0] ? args[1].length : 1;
        const entries = queue ? queue.entries.splice(0, count) : [];
        ctx = entries.length ? entries[0].ctx : contextManager.active();
        const parent = activeSpan(ctx);
        if (entries.some(entry => activeSpan(entry.ctx) !== parent)) ctx = ROOT_CONTEXT;
      }
      if (typeof callback === 'function' && !writeCallbacks.has(callback)) {
        const queue = writeScopes.get(socket);
        if (queue) queue.pending++;
        const wrapped = function (...values) {
          writeCallbacks.delete(wrapped);
          try {
            return Reflect.apply(callback, this, values);
          } finally {
            if (queue && --queue.pending === 0 && queue.entries.length === 0) writeScopes.delete(socket);
          }
        };
        writeCallbacks.set(wrapped, ctx);
        args[SOCKET_WRITE_CALLBACK] = wrapped;
      }
      return contextManager.with(ctx, () => {
        this.refresh();
        return Reflect.apply(write, socket, args);
      });
    },
    withRootSpan(spanContext, fn, contextEnabled) {
      const span = {
        _spanContext: spanContext,
        _rootTrace: true,
        _contextOwner: 'redis',
        _contextEnabled: contextEnabled,
        spanContext() { return spanContext; },
      };
      spans.add(span);
      return contextManager.with(ROOT_CONTEXT.setValue(SPAN_KEY, span), fn);
    },
    configure(value) {
      enabled = value;
      if (!enabled) {
        owners.clear();
        disableHook();
      }
    },
    deactivate(owner) {
      owners.delete(owner);
      if (owners.size === 0) disableHook();
    },
    rehook() {
      if (!hookEnabled || hookFailed) return;
      mspanHook.disable();
      mspanHook.enable();
    },
  };
})();
