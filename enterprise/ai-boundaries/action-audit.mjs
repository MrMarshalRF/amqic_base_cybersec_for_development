import { AsyncLocalStorage } from 'node:async_hooks';
import { types } from 'node:util';
import { etag, exact, fail, isId, isTime, snapshot } from './data.mjs';

const controllers = new WeakMap();
const reentry = new AsyncLocalStorage();
const outcomes = ['succeeded', 'failed', 'unknown'];
const limit = 256;

export function auditController(audit) {
  const control = controllers.get(audit);
  if (!control) fail('invalid_audit');
  return control;
}

export function createActionAudit({ now, openCase, appendRecord, observeOutcome }) {
  if (![now, openCase, appendRecord, observeOutcome].every(adapter => typeof adapter === 'function')) {
    fail('invalid_adapter');
  }
  const entries = new Map();
  const cases = new Set();
  let last = -1;
  let clockFailed = false;

  function independent() {
    if (reentry.getStore()) fail('adapter_reentry');
  }
  function sync(callback, ...args) {
    const value = reentry.run(true, callback, ...args);
    if (types.isPromise(value)) {
      // A misplaced async adapter cannot supply the final live observation.
      Promise.prototype.then.call(value, undefined, () => {});
      fail('async_observation');
    }
    return value;
  }
  function external(callback, ...args) {
    // Box raw returns so an unsupported object with its own `then` is never awaited.
    return reentry.run(true, async () => {
      const value = callback(...args);
      return { value: types.isPromise(value) ? await value : value };
    });
  }
  function time() {
    if (clockFailed) fail('clock_unavailable');
    try {
      const current = sync(now);
      if (!isTime(current) || current < last) fail('clock_unavailable');
      last = current;
      return current;
    } catch {
      clockFailed = true;
      fail('clock_unavailable');
    }
  }
  function active(expiresAt, ceiling = expiresAt) {
    const current = time();
    if (current >= expiresAt || expiresAt - current > 300_000 || current >= ceiling) fail('inactive_binding');
    return current;
  }

  function receipt(entry, status, outcome) {
    const result = { version: 1, operationId: entry.operationId, inputEtag: entry.inputEtag, status };
    if (outcome !== undefined) result.outcome = outcome;
    if (entry.bindingEtag !== undefined) result.bindingEtag = entry.bindingEtag;
    return Object.freeze({ ...result, etag: etag('action-receipt', result) });
  }

  function record(entry, event, details = {}) {
    const at = time();
    return Object.freeze({ version: 1, caseId: entry.caseId, sequence: ++entry.sequence,
      event, at, ...details });
  }
  async function append(entry, value) {
    entry.pendingRecord = value;
    const acknowledgment = await external(appendRecord, value);
    if (acknowledgment.value !== true) fail('audit_unconfirmed');
    entry.pendingRecord = undefined;
  }
  function readDecision(data, entry, actorId, startedAt, expiresAt) {
    const decision = snapshot(data);
    exact(decision, ['decision', 'bindingEtag', 'approverId', 'decidedAt', 'expiresAt']);
    if (!['approved', 'denied'].includes(decision.decision) || decision.bindingEtag !== entry.bindingEtag
      || !isId(decision.approverId) || decision.approverId === actorId || !isTime(decision.decidedAt)
      || !isTime(decision.expiresAt) || decision.decidedAt < startedAt || decision.expiresAt > expiresAt
      || decision.decidedAt > active(expiresAt, decision.expiresAt)) fail('unverified_decision');
    return decision;
  }

  async function run({ operationId, inputEtag, makeBinding, verifyDecision, checkLive, effect }) {
    independent();
    const existing = entries.get(operationId);
    if (existing) {
      if (existing.inputEtag !== inputEtag) fail('operation_conflict');
      return existing.result ?? receipt(existing, 'in_progress');
    }
    if (entries.size >= limit) fail('operation_limit');
    const entry = { operationId, inputEtag, sequence: 0, attempted: false };
    entries.set(operationId, entry);
    let outcome;
    try {
      const binding = makeBinding();
      const startedAt = active(binding.expiresAt);
      entry.bindingEtag = etag('action-binding', binding);
      const restricted = Object.freeze({ binding, bindingEtag: entry.bindingEtag });
      const opened = snapshot((await external(openCase, restricted)).value);
      exact(opened, ['caseId', 'bindingEtag']);
      if (!isId(opened.caseId) || opened.bindingEtag !== entry.bindingEtag || cases.has(opened.caseId)) {
        fail('unverified_case');
      }
      entry.caseId = opened.caseId;
      cases.add(entry.caseId);
      await append(entry, record(entry, 'proposed'));
      active(binding.expiresAt);
      const decision = readDecision((await external(verifyDecision, restricted)).value, entry,
        binding.identity.actorId, startedAt, binding.expiresAt);
      await append(entry, record(entry, decision.decision, {
        approverId: decision.approverId, decidedAt: decision.decidedAt
      }));
      if (decision.decision === 'denied') {
        entry.result = receipt(entry, 'denied');
        return entry.result;
      }
      checkLive();
      active(binding.expiresAt, decision.expiresAt);
      await append(entry, record(entry, effect ? 'dispatch_intent' : 'admission_intent'));
      // Final live read, clock check and handler entry share one synchronous turn.
      checkLive();
      active(binding.expiresAt, decision.expiresAt);
      if (!effect) {
        entry.result = receipt(entry, 'admitted');
        return entry.result;
      }
      entry.attempted = true;
      try {
        outcome = (await external(effect, restricted)).value;
        if (!outcomes.includes(outcome)) outcome = 'unknown';
      } catch {
        outcome = 'unknown';
      }
      entry.outcome = outcome;
      await append(entry, record(entry, 'effect_outcome', { outcome }));
      entry.result = receipt(entry, outcome === 'unknown' ? 'unknown_effect' : 'completed', outcome);
    } catch {
      let unconfirmed = Boolean(entry.pendingRecord);
      if (!entry.attempted && entry.caseId && !unconfirmed) {
        try { await append(entry, record(entry, 'held')); }
        catch { unconfirmed = true; }
      }
      const status = entry.attempted ? 'audit_unconfirmed' : unconfirmed ? 'held_audit_unconfirmed' : 'held';
      entry.result = receipt(entry, status);
    }
    return entry.result;
  }

  const controller = Object.freeze({ independent, sync, active, run });
  const audit = Object.freeze({
    async reconcile(operationId) {
      independent();
      if (!isId(operationId)) fail('invalid_operation');
      const entry = entries.get(operationId);
      if (!entry) fail('unknown_operation');
      if (!entry.result) return receipt(entry, 'in_progress');
      const pending = ['audit_unconfirmed', 'unknown_effect', 'held_audit_unconfirmed'].includes(entry.result.status);
      if (!pending || entry.reconciling) return entry.result;
      entry.reconciling = true;
      try {
        if (entry.pendingRecord) {
          const event = entry.pendingRecord.event;
          await append(entry, entry.pendingRecord);
          if (event === 'held') entry.heldRecorded = true;
          if (event === 'reconciled') {
            entry.result = receipt(entry, 'reconciled', entry.reconciliationRecord.outcome);
            return entry.result;
          }
        }
        if (!entry.attempted) {
          if (!entry.heldRecorded) await append(entry, record(entry, 'held'));
          entry.result = receipt(entry, 'held');
          return entry.result;
        }
        if (!entry.reconciliationRecord) {
          const observation = await external(observeOutcome, Object.freeze({
            operationId, caseId: entry.caseId, bindingEtag: entry.bindingEtag
          }));
          const observed = snapshot(observation.value);
          exact(observed, ['bindingEtag', 'outcome']);
          if (observed.bindingEtag !== entry.bindingEtag || !outcomes.includes(observed.outcome)
            || observed.outcome === 'unknown' || (entry.outcome !== undefined && entry.outcome !== 'unknown'
              && observed.outcome !== entry.outcome)) return entry.result;
          entry.reconciliationRecord = record(entry, 'reconciled', { outcome: observed.outcome });
        }
        await append(entry, entry.reconciliationRecord);
        entry.result = receipt(entry, 'reconciled', entry.reconciliationRecord.outcome);
        return entry.result;
      } catch {
        return entry.result;
      } finally {
        entry.reconciling = false;
      }
    }
  });
  controllers.set(audit, controller);
  return audit;
}
