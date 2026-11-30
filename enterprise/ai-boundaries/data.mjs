import { createHash } from 'node:crypto';
import { types } from 'node:util';

export const fail = code => { throw new Error(code); };
export const isId = value => typeof value === 'string' && /^[A-Za-z][A-Za-z0-9_-]{0,63}$/.test(value);
export const isEtag = value => typeof value === 'string' && /^"[a-f0-9]{64}"$/.test(value);
export const isTime = value => Number.isSafeInteger(value) && value >= 0;
export const isRecord = value => value !== null && typeof value === 'object'
  && !types.isProxy(value) && [null, Object.prototype].includes(Object.getPrototypeOf(value));

export function exact(record, keys) {
  if (!isRecord(record) || Object.keys(record).length !== keys.length
    || keys.some(key => !Object.hasOwn(record, key))) fail('invalid_shape');
}

// Detach bounded JSON before any adapter or await. Reject executable object hooks.
export function snapshot(value) {
  let nodes = 0;
  let chars = 0;
  function addString(string) {
    chars += string.length;
    if (string.length > 8192 || chars > 32768) fail('input_limit');
    return string;
  }
  function copy(item, depth) {
    if (++nodes > 2048 || depth > 12) fail('input_limit');
    if (item === null || typeof item === 'boolean') return item;
    if (typeof item === 'string') return addString(item);
    if (typeof item === 'number' && Number.isFinite(item)
      && (!Number.isInteger(item) || Number.isSafeInteger(item))) return item === 0 ? 0 : item;
    if (types.isProxy(item)) fail('invalid_json');
    const array = Array.isArray(item);
    if (!array && !isRecord(item)) fail('invalid_json');
    const keys = Reflect.ownKeys(item);
    if (keys.length > 129) fail('input_limit');
    const result = array ? [] : Object.create(null);
    if (array && (item.length > 128 || keys.length !== item.length + 1)) fail('invalid_json');
    for (const key of keys) {
      if (array && key === 'length') continue;
      if (typeof key !== 'string' || key === '__proto__' || key === 'constructor' || key === 'prototype'
        || (array && (!/^(0|[1-9][0-9]*)$/.test(key) || Number(key) >= item.length))) fail('invalid_json');
      const descriptor = Object.getOwnPropertyDescriptor(item, key);
      if (!descriptor.enumerable || !Object.hasOwn(descriptor, 'value')) fail('invalid_json');
      addString(key);
      result[key] = copy(descriptor.value, depth + 1);
    }
    return Object.freeze(result);
  }
  return copy(value, 0);
}

function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (isRecord(value)) {
    return `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${canonical(value[key])}`).join(',')}}`;
  }
  return JSON.stringify(value);
}

export function etag(domain, value) {
  return `"${createHash('sha256').update(canonical([domain, 1, value])).digest('hex')}"`;
}

export function identity(input) {
  const value = snapshot(input);
  exact(value, ['sessionId', 'tenantId', 'actorId', 'generation', 'policyEtag']);
  if (![value.sessionId, value.tenantId, value.actorId, value.generation].every(isId) || !isEtag(value.policyEtag)) {
    fail('invalid_identity');
  }
  return value;
}
