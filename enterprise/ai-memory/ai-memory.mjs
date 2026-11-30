// SPDX-License-Identifier: MIT
import { createBoundary, DENIED, digest, etag, exact, id, integer, string } from './boundary.mjs';

const MAX_TEXT_BYTES = 16_384;
const MAX_TTL_MS = 86_400_000;

function parseContext(value) {
  const context = exact(value, ['tenantId', 'actorId', 'runId', 'generation', 'policyRevision']);
  if (!Object.values(context).every(id)) throw new TypeError('invalid memory context');
  return context;
}

function parseAdmission(value, observed) {
  const result = exact(value, ['text', 'sourceId', 'sourceRevision', 'state', 'expiresAt']);
  if (!string(result.text, MAX_TEXT_BYTES) || !id(result.sourceId) || !id(result.sourceRevision) ||
      !['active', 'quarantined'].includes(result.state) ||
      !integer(result.expiresAt, observed + 1, observed + MAX_TTL_MS)) throw new TypeError('invalid admission');
  return result;
}

export function createMemoryStore({ authorize, admit, authorityRevision, now = Date.now, timeoutMs = 1000,
  maxRecords = 256 } = {}) {
  if (typeof admit !== 'function' || !integer(maxRecords, 1, 1024)) throw new TypeError('invalid memory configuration');
  const { bindContext, revokeContext, run } = createBoundary({ parseContext, authorityRevision, authorize, now, timeoutMs });
  const records = new Map();
  const key = (context, recordId) => JSON.stringify([context.tenantId, context.runId, recordId]);
  const isVisible = (record, observed) => record.metadata.state === 'active' && observed < record.metadata.expiresAt;

  async function write(handle, value) {
    let candidate;
    try {
      candidate = exact(value, ['id', 'text']);
      if (!id(candidate.id) || !string(candidate.text, MAX_TEXT_BYTES)) return DENIED;
    } catch { return DENIED; }

    return run(handle, async ({ context, check, allowed, call }) => {
      const identifier = key(context, candidate.id);
      const target = Object.freeze({ id: candidate.id });
      if (!await allowed('memory:write', target) || check() === undefined ||
          records.has(identifier) || records.size >= maxRecords) return DENIED;
      const decision = await call(admit, { context, candidate });
      const observed = check();
      if (observed === undefined || records.has(identifier) || records.size >= maxRecords) return DENIED;
      let admission;
      try { admission = parseAdmission(decision, observed); } catch { return DENIED; }
      const metadata = Object.freeze({
        id: candidate.id, tenantId: context.tenantId, runId: context.runId, createdBy: context.actorId,
        sourceId: admission.sourceId, sourceRevision: admission.sourceRevision,
        contentSha256: digest(['memory-text/1', admission.text]),
        admittedAt: observed, expiresAt: admission.expiresAt, state: admission.state,
      });
      records.set(identifier, Object.freeze({ metadata, text: admission.text }));
      return Object.freeze({ status: 'stored', id: metadata.id, state: metadata.state });
    });
  }

  async function setState(handle, value) {
    let requested;
    try {
      requested = exact(value, ['id', 'state']);
      if (!id(requested.id) || !['quarantined', 'revoked'].includes(requested.state)) return DENIED;
    } catch { return DENIED; }

    return run(handle, async ({ context, check, allowed }) => {
      const identifier = key(context, requested.id);
      const existing = records.get(identifier);
      if (!existing || existing.metadata.state === 'revoked') return DENIED;
      const target = Object.freeze({ metadata: existing.metadata, state: requested.state });
      if (!await allowed('memory:set-state', target) || check() === undefined || records.get(identifier) !== existing) {
        return DENIED;
      }
      const metadata = Object.freeze({ ...existing.metadata, state: requested.state });
      records.set(identifier, Object.freeze({ metadata, text: existing.text }));
      return Object.freeze({ status: 'updated', id: metadata.id, state: metadata.state });
    });
  }

  async function retrieve(handle, value, expectedEtag) {
    let requested;
    try {
      requested = exact(value, ['query', 'limit']);
      if (!string(requested.query, 256) || !requested.query.trim() || !integer(requested.limit, 1, 16)) return DENIED;
      if (expectedEtag !== undefined && (typeof expectedEtag !== 'string' || expectedEtag.length !== 66 ||
          !/^"[a-f0-9]{64}"$/.test(expectedEtag))) return DENIED;
    } catch { return DENIED; }

    return run(handle, async ({ context, check, allowed }) => {
      const query = requested.query.toLowerCase();
      const observed = check();
      if (observed === undefined) return DENIED;
      // Capture membership before awaiting the policy service. Exclude lifecycle
      // changes and newly expired records again after the last policy decision.
      const candidates = [...records.values()].filter(({ metadata }) =>
        metadata.tenantId === context.tenantId && metadata.runId === context.runId);
      const eligible = candidates.filter(record => isVisible(record, observed));
      const approved = [];
      for (const record of eligible) {
        const current = check();
        if (current === undefined) return DENIED;
        if (records.get(key(context, record.metadata.id)) !== record || !isVisible(record, current)) continue;
        if (!await allowed('memory:read', record.metadata)) continue;
        const afterDecision = check();
        if (afterDecision === undefined) return DENIED;
        if (records.get(key(context, record.metadata.id)) === record && isVisible(record, afterDecision) &&
            record.text.toLowerCase().includes(query)) approved.push(record);
      }

      const returningAt = check();
      if (returningAt === undefined) return DENIED;
      const matches = approved.filter(record =>
        records.get(key(context, record.metadata.id)) === record && isVisible(record, returningAt));
      const results = matches.slice(0, requested.limit).map(record => Object.freeze({ id: record.metadata.id, text: record.text }));
      const inputEtag = etag(['memory-query/1', context, requested, matches.map(({ metadata }) =>
        [metadata.id, metadata.contentSha256])]);
      if (expectedEtag !== undefined && expectedEtag !== inputEtag) return DENIED;
      return Object.freeze({ status: 'ok', results: Object.freeze(results), inputEtag,
        etag: etag(['memory-result/1', inputEtag, results]) });
    });
  }

  return Object.freeze({ bindContext, revokeContext, write, setState, retrieve });
}
