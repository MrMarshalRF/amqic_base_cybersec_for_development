// SPDX-License-Identifier: MIT
import { createBoundary, DENIED, digest, exact, id, integer, jsonSnapshot, list } from './boundary.mjs';

const MISS = Object.freeze({ status: 'miss' });
const MAX_TTL_MS = 60_000;
const SINGLE_CALL = 'private-read-only-single-call';

function parseContext(value) {
  const parsed = exact(value, ['tenantId', 'actorId', 'scopes', 'policyRevision', 'resourceId',
    'endpointId', 'toolId', 'toolDefinitionSha256', 'generation', 'dependencyRevision', 'kind']);
  const { scopes: rawScopes, toolDefinitionSha256, kind, ...identity } = parsed;
  const scopes = list(rawScopes, 32);
  if (!Object.values(identity).every(id) || !scopes.length || !scopes.every(id) ||
      new Set(scopes).size !== scopes.length || kind !== SINGLE_CALL ||
      typeof toolDefinitionSha256 !== 'string' || toolDefinitionSha256.length !== 64 ||
      /[^a-f0-9]/.test(toolDefinitionSha256)) throw new TypeError('invalid private cache context');
  return Object.freeze({ ...identity, scopes: Object.freeze(scopes.sort()), toolDefinitionSha256, kind });
}

export function createPrivateResponseCache({ authorize, authorityRevision, now = Date.now,
  timeoutMs = 1000, ttlMs = 5000, fillLifetimeMs = 5000, maxEntries = 128 } = {}) {
  if (!integer(maxEntries, 1, 512) || !integer(ttlMs, 1, MAX_TTL_MS) ||
      !integer(fillLifetimeMs, 1, MAX_TTL_MS)) throw new TypeError('invalid private cache configuration');
  const { bindContext, revokeContext, run } = createBoundary({ parseContext, authorityRevision, authorize, now, timeoutMs });
  const fills = new WeakMap();
  const entries = new Map();
  let epoch = Object.freeze({});

  function invalidate() {
    // Local barrier for every in-flight lookup and issued fill ticket, as well
    // as existing entries. The host publishes ACL changes before reuse.
    epoch = Object.freeze({});
    entries.clear();
  }

  async function lookup(handle, input) {
    let request;
    try { request = jsonSnapshot(input, 8192); } catch { return DENIED; }
    const startedEpoch = epoch;
    return run(handle, async ({ context, check, allowed }) => {
      const key = digest(['private-response/1', context, request]);
      if (!await allowed('cache:lookup', request)) return DENIED;
      const observed = check();
      if (observed === undefined || startedEpoch !== epoch) return DENIED;
      const entry = entries.get(key);
      if (entry && observed < entry.expiresAt) {
        return Object.freeze({ status: 'hit', cacheScope: 'private', value: entry.value });
      }
      if (entry) entries.delete(key);
      const ticket = Object.freeze(Object.create(null));
      fills.set(ticket, Object.freeze({ handle, epoch, key, request, expiresAt: observed + fillLifetimeMs }));
      return Object.freeze({ ...MISS, ticket, input: request });
    });
  }

  async function publish(ticket, response) {
    const fill = fills.get(ticket);
    if (!fill) return DENIED;
    fills.delete(ticket);
    let value;
    try { value = jsonSnapshot(response, 32_768); } catch { return DENIED; }
    return run(fill.handle, async ({ check, allowed }) => {
      const observed = check();
      if (observed === undefined || fill.epoch !== epoch || observed >= fill.expiresAt ||
          !await allowed('cache:publish', fill.request)) return DENIED;
      const returningAt = check();
      if (returningAt === undefined || fill.epoch !== epoch || returningAt >= fill.expiresAt) return DENIED;

      const existing = entries.get(fill.key);
      if (existing && returningAt < existing.expiresAt) return Object.freeze({ status: 'already-cached' });
      entries.delete(fill.key);
      if (entries.size >= maxEntries) entries.delete(entries.keys().next().value);
      entries.set(fill.key, Object.freeze({ value, expiresAt: Math.min(returningAt + ttlMs, fill.expiresAt) }));
      return Object.freeze({ status: 'published', cacheScope: 'private' });
    });
  }

  return Object.freeze({ bindContext, revokeContext, lookup, publish, invalidate });
}
