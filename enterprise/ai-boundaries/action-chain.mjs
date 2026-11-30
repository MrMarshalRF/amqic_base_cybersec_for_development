import { auditController } from './action-audit.mjs';
import { etag, exact, fail, identity, isEtag, isId, isRecord, isTime, snapshot } from './data.mjs';

const impacts = ['low', 'moderate', 'high', 'critical'];
const reversibility = ['read_only', 'reversible', 'compensating', 'irreversible'];

export function createActionChainGate({ identity: actor, workflowId, observe, classify, verifyDecision, audit }) {
  const who = identity(actor);
  const whoTag = etag('actor-policy', who);
  if (!isId(workflowId) || ![observe, classify, verifyDecision].every(adapter => typeof adapter === 'function')) {
    fail('invalid_adapter');
  }
  const control = auditController(audit);
  const plans = new Map();
  const nonces = new Set();
  let head;
  let activeDraft;

  function current() {
    const live = identity(control.sync(observe));
    if (etag('actor-policy', live) !== whoTag) fail('stale_identity');
  }
  function highest(actions, floor) {
    let impact = floor?.impact ?? 0;
    let reversal = floor?.reversal ?? 0;
    for (let count = 1; count <= actions.length; count++) {
      const prefix = Object.freeze(actions.slice(0, count));
      const classification = snapshot(control.sync(classify, Object.freeze({ identity: who, actions: prefix })));
      exact(classification, ['impact', 'reversibility']);
      const impactLevel = impacts.indexOf(classification.impact);
      const reversalLevel = reversibility.indexOf(classification.reversibility);
      if (impactLevel < 0 || reversalLevel < 0) fail('unknown_impact');
      impact = Math.max(impact, impactLevel);
      reversal = Math.max(reversal, reversalLevel);
    }
    return { impact, reversal };
  }
  function draft(input) {
    const request = snapshot(input);
    exact(request, ['operationId', 'expectedEtag']);
    if (!isId(request.operationId) || !isEtag(request.expectedEtag)) fail('invalid_admission');
    const entry = plans.get(request.operationId);
    if (!entry || entry.plan.etag !== request.expectedEtag) fail('stale_chain');
    return entry;
  }

  return Object.freeze({
    prepare(input) {
      control.independent();
      const request = snapshot(input);
      exact(request, ['operationId', 'nonce', 'expiresAt', 'actions']);
      const { operationId, nonce, expiresAt, actions } = request;
      if (!isId(operationId) || !isId(nonce) || !isTime(expiresAt) || !Array.isArray(actions)
        || !actions.length || actions.length > 16) fail('invalid_chain');
      for (const action of actions) {
        exact(action, ['type', 'target', 'args']);
        if (!isId(action.type) || !isId(action.target) || !isRecord(action.args)) fail('invalid_action');
      }
      const previous = plans.get(operationId);
      if (previous?.started || (!previous && nonces.has(nonce))) fail('chain_replay');
      if (activeDraft && previous !== activeDraft) fail('active_draft');
      if (!previous && plans.size >= 256) fail('chain_limit');
      const old = previous?.plan.request ?? head?.plan.request;
      if (old) {
        if ((previous && (nonce !== old.nonce || expiresAt !== old.expiresAt))
          || actions.length < old.actions.length || (!previous && actions.length === old.actions.length)
          || etag('prefix', actions.slice(0, old.actions.length)) !== etag('prefix', old.actions)) {
          fail('changed_chain_prefix');
        }
      }
      control.active(expiresAt);
      current();
      const floor = previous?.risk ?? head?.risk;
      const risk = highest(actions, floor);
      const binding = Object.freeze({ version: 1, kind: 'action_chain', identity: who,
        workflowId, predecessorEtag: head?.plan.etag ?? null, operationId, expiresAt, request,
        impact: impacts[risk.impact], reversibility: reversibility[risk.reversal] });
      const plan = Object.freeze({ ...binding, etag: etag('chain-plan', binding) });
      activeDraft = { plan, binding, floor, risk, started: false };
      plans.set(operationId, activeDraft);
      nonces.add(nonce);
      return plan;
    },

    async admit(input) {
      control.independent();
      const entry = draft(input);
      if (entry.abandoned) fail('abandoned_chain');
      entry.started = true;
      function checkLive() {
        current();
        const risk = highest(entry.binding.request.actions, entry.floor);
        if (risk.impact !== entry.risk.impact || risk.reversal !== entry.risk.reversal) fail('changed_impact');
      }
      try {
        const result = await control.run({
          operationId: entry.plan.operationId,
          inputEtag: entry.plan.etag,
          makeBinding: () => { checkLive(); return entry.binding; },
          verifyDecision,
          checkLive
        });
        if (activeDraft === entry && result.status !== 'in_progress') {
          if (result.status === 'admitted') head = entry;
          activeDraft = undefined;
        }
        return result;
      } catch (error) {
        if (activeDraft === entry) activeDraft = undefined;
        throw error;
      }
    },

    abandon(input) {
      control.independent();
      const entry = draft(input);
      if (entry.abandoned) return entry.abandoned;
      if (entry.started || activeDraft !== entry) fail('active_admission');
      entry.started = true;
      activeDraft = undefined;
      const result = { version: 1, operationId: entry.plan.operationId, inputEtag: entry.plan.etag, status: 'abandoned' };
      entry.abandoned = Object.freeze({ ...result, etag: etag('chain-draft-receipt', result) });
      return entry.abandoned;
    }
  });
}
