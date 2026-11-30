// SPDX-License-Identifier: MIT
import { createHash } from 'node:crypto';
import { types } from 'node:util';

export const DENIED = Object.freeze({ status: 'denied' });
export const digest = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');
export const etag = value => `"${digest(value)}"`;
export const id = value => typeof value === 'string' && value.length <= 64 &&
  /^[a-zA-Z0-9]/.test(value) && !/[^a-zA-Z0-9._-]/.test(value);
export const integer = (value, min, max) => Number.isSafeInteger(value) && value >= min && value <= max;
export const string = (value, max) => typeof value === 'string' && value.length > 0 &&
  value.length <= max && !/\p{Surrogate}/u.test(value) && Buffer.byteLength(value) <= max;

function plain(value) {
  if (value === null || typeof value !== 'object' || types.isProxy(value)) return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

function data(value, key) {
  const property = Object.getOwnPropertyDescriptor(value, key);
  if (!property?.enumerable || !Object.hasOwn(property, 'value')) throw new TypeError('invalid data');
  return property.value;
}

export function exact(value, keys) {
  if (!plain(value) || Reflect.ownKeys(value).length !== keys.length) throw new TypeError('invalid record');
  return Object.freeze(Object.fromEntries(keys.map(key => [key, data(value, key)])));
}

export function list(value, max) {
  if (types.isProxy(value) || !Array.isArray(value) || value.length > max ||
      Reflect.ownKeys(value).length !== value.length + 1) throw new TypeError('invalid array');
  return Array.from({ length: value.length }, (_, i) => data(value, String(i)));
}

// Use the same plain-JSON representation for storage and key construction. Reject
// accessors, proxies, cycles, sparse arrays, unusual numbers and oversized data.
export function jsonSnapshot(value, maxBytes) {
  let budget = maxBytes;
  function charge(bytes) {
    budget -= bytes;
    if (budget < 0) throw new TypeError('data limit');
  }
  function walk(node, depth) {
    if (depth > 8) throw new TypeError('depth limit');
    if (node === null || typeof node === 'boolean' || (Number.isFinite(node) && !Object.is(node, -0))) {
      charge(Buffer.byteLength(JSON.stringify(node)) + 1);
      return node;
    }
    if (typeof node === 'string' && (node === '' || string(node, maxBytes))) {
      charge(Buffer.byteLength(JSON.stringify(node)) + 1);
      return node;
    }
    if (types.isProxy(node)) throw new TypeError('invalid data');
    charge(2);
    if (Array.isArray(node)) return Object.freeze(list(node, 64).map(item => walk(item, depth + 1)));
    if (!plain(node)) throw new TypeError('invalid data');
    const keys = Reflect.ownKeys(node);
    if (keys.length > 64 || !keys.every(key => string(key, 128))) throw new TypeError('invalid keys');
    return Object.freeze(Object.fromEntries(keys.sort().map(key => {
      charge(Buffer.byteLength(JSON.stringify(key)) + 1);
      return [key, walk(data(node, key), depth + 1)];
    })));
  }
  return walk(value, 0);
}

function synchronous(value) {
  if (!types.isPromise(value)) return value;
  // Fail closed on an async witness without leaking an unhandled rejection.
  Promise.prototype.then.call(value, undefined, () => {});
  return undefined;
}

// Only the service host sees these context capabilities and trusted callbacks.
export function createBoundary({ parseContext, authorityRevision, authorize, now, timeoutMs }) {
  if (typeof authorityRevision !== 'function' || typeof authorize !== 'function' ||
      typeof now !== 'function' || !integer(timeoutMs, 1, 5000)) throw new TypeError('invalid boundary configuration');
  const contexts = new WeakMap();
  let active = 0;
  let outstanding = 0;
  let clockFailed = false;
  let lastTime = 0;

  function time() {
    if (clockFailed) return undefined;
    let value;
    try { value = synchronous(now()); } catch { /* Fail closed on invalid clocks. */ }
    if (!integer(value, lastTime, Number.MAX_SAFE_INTEGER - 86_400_000)) {
      clockFailed = true;
      return undefined;
    }
    lastTime = value;
    return value;
  }

  function current(context) {
    // The host must use a synchronous, side-effect-free witness. The event loop
    // then cannot pass another policy change between this read and the commit.
    try { return synchronous(authorityRevision(context)) === context.policyRevision; } catch { return false; }
  }

  async function run(handle, work) {
    const context = contexts.get(handle);
    if (!context || active >= 16) return DENIED;
    const end = performance.now() + timeoutMs;
    const live = () => performance.now() < end && contexts.get(handle) === context;
    const check = () => {
      const observed = time();
      return observed !== undefined && current(context) && live() ? observed : undefined;
    };

    // Share one deadline across all adapter calls in this operation.
    async function call(adapter, request) {
      const remaining = end - performance.now();
      if (remaining <= 0 || !live() || outstanding >= 16) return undefined;
      const controller = new AbortController();
      let timer;
      outstanding++;
      const response = Promise.resolve()
        .then(() => check() === undefined ? undefined : adapter(Object.freeze(request), controller.signal))
        .finally(() => { outstanding--; });
      try {
        return await Promise.race([
          new Promise(resolve => {
            timer = setTimeout(() => {
              resolve(undefined);
              controller.abort();
            }, Math.ceil(remaining));
          }),
          response
        ]);
      } catch {
        return undefined;
      } finally {
        clearTimeout(timer);
      }
    }

    active++;
    try {
      if (check() === undefined) return DENIED;
      const allowed = async (operation, target) =>
        (await call(authorize, { operation, context, target })) === true;
      return await work({ context, check, allowed, call });
    } finally {
      active--;
    }
  }

  function bindContext(value) {
    const handle = Object.freeze(Object.create(null));
    contexts.set(handle, parseContext(value));
    return handle;
  }

  return { bindContext, revokeContext: handle => contexts.delete(handle), run };
}
