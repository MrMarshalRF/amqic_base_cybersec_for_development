import assert from 'node:assert/strict';
import { test } from 'node:test';
import { compilePolicy, createSession } from '../agent-runtime/agent-runtime.mjs';
import { createActionAudit } from './action-audit.mjs';
import { createActionChainGate } from './action-chain.mjs';
import { createMcpConsentRegistry, snapshotMcpTool } from './mcp-consent.mjs';

const actor = {
  sessionId: 'demoSession', tenantId: 'demoTenant', actorId: 'demoAgent', generation: 'generationOne',
  policyEtag: `"${'a'.repeat(64)}"`
};
const tool = {
  serverId: 'demoReports', endpoint: 'https://reports.example.org/mcp', serverRevision: 'revisionOne',
  authContextId: 'reportsReadOnly', authRevision: 'scopeOne',
  definition: { name: 'report', description: 'Returns a synthetic report', inputSchema: {
    type: 'object', additionalProperties: false, required: ['document'],
    properties: {
      document: { type: 'string', enum: ['syntheticReport'], maxLength: 15 },
      sections: { type: 'integer', minimum: 1, maximum: 4 },
      summary: { type: 'boolean' }
    }
  } }
};

function fixture(options = {}) {
  const state = { time: 100, observed: structuredClone(tool), actor: { ...actor },
    effects: 0, decisions: 0, observations: 0 };
  const events = [];
  const cases = new Map();
  const audit = createActionAudit({
    now: () => state.time,
    openCase(input) {
      const caseId = `case${cases.size + 1}`;
      cases.set(caseId, input);
      return { caseId, bindingEtag: input.bindingEtag };
    },
    appendRecord(event) {
      events.push(event);
      return options.append ? options.append(event, state) : true;
    },
    observeOutcome(input) {
      state.observations++;
      return options.observeOutcome ? options.observeOutcome(input, state) : { bindingEtag: input.bindingEtag, outcome: 'succeeded' };
    }
  });
  const verifyDecision = (input) => {
    state.decisions++;
    const decision = { decision: 'approved', bindingEtag: input.bindingEtag,
      approverId: 'operatorOne', decidedAt: state.time, expiresAt: input.binding.expiresAt };
    return options.decide ? options.decide(decision, input, state) : decision;
  };
  const expectedToolEtag = snapshotMcpTool(tool).etag;
  const handlers = { report(args, context) {
    state.effects++;
    assert.equal(args.document, 'syntheticReport');
    assert.ok(Object.isFrozen(args));
    assert.ok(Object.isFrozen(context.tool.definition.inputSchema));
    return options.effect ? options.effect(args, context, state) : 'succeeded';
  } };
  const registry = createMcpConsentRegistry({
    identity: actor, reviewedTools: { report: expectedToolEtag }, handlers,
    observe: () => options.observe ? options.observe(state) : { identity: state.actor, tool: state.observed },
    validateArgs: (args, observed) => options.validateArgs ? options.validateArgs(args, observed) : true,
    verifyDecision, audit
  });
  const chain = createActionChainGate({
    identity: actor, workflowId: 'demoWorkflow', observe: () => state.actor,
    classify: data => ({
      impact: options.classify ? options.classify(data, state) : data.actions.length >= 2 ? 'high' : 'low',
      reversibility: options.reversibility ? options.reversibility(data, state) : 'read_only'
    }),
    verifyDecision, audit
  });
  const request = { operationId: 'requestOne', tool: 'report', args: { document: 'syntheticReport', sections: 2 },
    expectedToolEtag, expiresAt: 150 };
  return { state, events, cases, audit, registry, request, chain, handlers };
}

const read = { type: 'read', target: 'reportCatalog', args: { sample: true } };
const compare = { type: 'compare', target: 'reportSummary', args: { section: 2 } };
const archive = { type: 'archive', target: 'reportHistory', args: {} };

test('MCP takes an immutable exact snapshot and emits only sanitized lifecycle records', async () => {
  const context = fixture();
  const { registry, request, events, cases, handlers, state } = context;
  const pending = registry.dispatch(request);
  handlers.report = () => assert.fail('handler was replaced');
  request.args.document = 'changed';
  const result = await pending;
  assert.equal(result.status, 'completed');
  assert.equal(result.outcome, 'succeeded');
  assert.notEqual(result.etag, result.inputEtag);
  assert.equal(state.effects, 1);
  assert.deepEqual(events.map(event => event.event), ['proposed', 'approved', 'dispatch_intent', 'effect_outcome']);
  assert.equal(events[1].approverId, 'operatorOne');
  assert.equal(events[1].decidedAt, 100);
  const restricted = cases.get('case1');
  assert.equal(restricted.binding.request.args.document, 'syntheticReport');
  assert.equal(restricted.bindingEtag, result.bindingEtag);
  const publicEvents = JSON.stringify(events);
  for (const value of ['syntheticReport', 'demoAgent', 'requestOne', 'reports.example.org', result.bindingEtag]) {
    assert.equal(publicEvents.includes(value), false);
  }
});

test('MCP pin is canonical and changes on endpoint, revision, auth, description and schema drift', async () => {
  const originalTag = snapshotMcpTool(tool).etag;
  const reordered = Object.fromEntries(Object.entries(tool).reverse());
  assert.equal(snapshotMcpTool(reordered).etag, originalTag);
  for (const mutate of [
    value => { value.endpoint = 'https://reports.example.org/other'; },
    value => { value.serverRevision = 'revisionTwo'; },
    value => { value.authContextId = 'differentScope'; },
    value => { value.authRevision = 'scopeTwo'; },
    value => { value.definition.description = 'Changed tool behavior'; },
    value => { value.definition.inputSchema.properties.sections.maximum = 3; },
    value => { value.definition.annotations = { readOnlyHint: true }; }
  ]) {
    const { registry, request, state } = fixture({ decide(decision, input, live) {
      mutate(live.observed);
      assert.notEqual(snapshotMcpTool(live.observed).etag, originalTag);
      return decision;
    } });
    const result = await registry.dispatch(request);
    assert.equal(result.status, 'held');
    assert.equal(state.effects, 0);
  }
});

test('MCP fails closed on malformed, unavailable or asynchronous trusted observation', async () => {
  for (const observe of [() => null, () => { throw new Error('private provider failure'); },
    async () => { throw new Error('not a live synchronous snapshot'); },
    state => ({ identity: state.actor, tool: { ...state.observed, authRevision: null } })]) {
    const { registry, request, state } = fixture({ observe });
    assert.equal((await registry.dispatch(request)).status, 'held');
    assert.equal(state.decisions, 0);
    assert.equal(state.effects, 0);
  }
});

test('MCP refuses unsupported schemas and malformed, overlimit and disallowed arguments before consent', async () => {
  for (const schema of [
    { ...tool.definition.inputSchema, $ref: 'https://example.org/schema' },
    { ...tool.definition.inputSchema, additionalProperties: true },
    { ...tool.definition.inputSchema, properties: { document: { type: 'object', properties: {} } } },
    { ...tool.definition.inputSchema, properties: { document: { type: 'string', format: 'uri' } } },
    { ...tool.definition.inputSchema, properties: { document: { type: 'string', enum: Array(65).fill('value') } } }
  ]) {
    assert.throws(() => snapshotMcpTool({ ...tool, definition: { ...tool.definition, inputSchema: schema } }));
  }
  for (const args of [{}, { document: 'anotherReport' }, { document: 'syntheticReport', sections: 5 },
    { document: 'syntheticReport', sections: 2.5 }, { document: 'syntheticReport', summary: 'yes' },
    { document: 'syntheticReport', summary: { admin: true } }, { document: 'syntheticReport', unknown: true }]) {
    const { registry, request, state } = fixture();
    assert.equal((await registry.dispatch({ ...request, args })).status, 'held');
    assert.equal(state.decisions, 0);
    assert.equal(state.effects, 0);
  }
  const { registry, request } = fixture();
  await assert.rejects(registry.dispatch({ ...request, args: { document: 'x'.repeat(8193) } }), /input_limit/);
  await assert.rejects(registry.dispatch({ ...request, args: new Proxy({}, { ownKeys() { assert.fail(); } }) }), /invalid_json/);
  const args = { get document() { assert.fail('accessor was invoked'); } };
  await assert.rejects(registry.dispatch({ ...request, args }), /invalid_json/);
});

test('independent consent is exact, current, non-self, and current app authorization still controls effects', async () => {
  for (const alter of [
    decision => ({ ...decision, bindingEtag: `"${'b'.repeat(64)}"` }),
    decision => ({ ...decision, approverId: actor.actorId }),
    decision => ({ ...decision, decidedAt: 99 }),
    decision => ({ ...decision, expiresAt: 99 }),
    (decision, state) => { state.time = 150; return decision; },
    (decision, state) => { state.actor.generation = 'revokedGeneration'; return decision; },
    () => true
  ]) {
    const { registry, request, state } = fixture({ decide: (decision, _input, live) => alter(decision, live) });
    assert.equal((await registry.dispatch(request)).status, 'held');
    assert.equal(state.effects, 0);
  }
  const invalid = fixture({ validateArgs: () => false });
  assert.equal((await invalid.registry.dispatch(invalid.request)).status, 'held');
  assert.equal(invalid.state.decisions, 0);
  const denied = fixture({ decide: decision => ({ ...decision, decision: 'denied' }) });
  assert.equal((await denied.registry.dispatch(denied.request)).status, 'denied');
  assert.equal(denied.events.at(-1).event, 'denied');
});

test('malformed adapter return cannot invoke thenable or property hooks', async () => {
  let hookCalls = 0;
  const { registry, request, state } = fixture({ decide: () => ({ get then() { hookCalls++; return undefined; } }) });
  assert.equal((await registry.dispatch(request)).status, 'held');
  assert.equal(state.effects, 0);
  assert.equal(hookCalls, 0);
});

test('expiry after dispatch intent withholds the effect and emits a held record', async () => {
  const { registry, request, state, events } = fixture({ append(event, live) {
    if (event.event === 'dispatch_intent') live.time = 150;
    return true;
  } });
  assert.equal((await registry.dispatch(request)).status, 'held');
  assert.equal(events.at(-1).event, 'held');
  assert.equal(state.effects, 0);
});

test('different operations can progress concurrently, while returned retries consume the original ID', async () => {
  let release;
  const approval = new Promise(resolve => { release = resolve; });
  const { registry, request, state } = fixture({ async decide(decision, input) {
    if (input.binding.operationId === 'requestOne') await approval;
    return decision;
  } });
  const original = registry.dispatch(request);
  assert.equal((await registry.dispatch(request)).status, 'in_progress');
  await assert.rejects(registry.dispatch({ ...request, args: { ...request.args, sections: 3 } }), /operation_conflict/);
  assert.equal((await registry.dispatch({ ...request, operationId: 'requestTwo' })).status, 'completed');
  release();
  const completed = await original;
  assert.strictEqual(await registry.dispatch(request), completed);
  assert.equal(state.effects, 2);
});

test('trusted adapter reentry after await cannot start a second action', async () => {
  const { registry, request, state } = fixture({ async decide(decision) {
    await Promise.resolve();
    await assert.rejects(registry.dispatch({ ...request, operationId: 'nested' }), /adapter_reentry/);
    return decision;
  } });
  assert.equal((await registry.dispatch(request)).status, 'completed');
  assert.equal(state.effects, 1);
});

test('unknown effects reconcile the original operation without replay or raw provider errors', async () => {
  const { registry, request, audit, state, events } = fixture({ effect() { throw new Error('private provider failure'); },
    observeOutcome({ bindingEtag }, live) {
      return { bindingEtag, outcome: live.observations === 1 ? 'unknown' : 'succeeded' };
    } });
  const unknown = await registry.dispatch(request);
  assert.equal(unknown.status, 'unknown_effect');
  assert.strictEqual(await registry.dispatch(request), unknown);
  assert.strictEqual(await audit.reconcile(request.operationId), unknown);
  const settled = await audit.reconcile(request.operationId);
  assert.equal(settled.status, 'reconciled');
  assert.equal(settled.outcome, 'succeeded');
  assert.equal(settled.inputEtag, unknown.inputEtag);
  assert.notEqual(settled.etag, unknown.etag);
  assert.strictEqual(await registry.dispatch(request), settled);
  assert.equal(state.effects, 1);
  assert.ok(!JSON.stringify(events).includes('private provider failure'));
});

test('uncertain audit acknowledgments replay only identical original records before reconciliation', async () => {
  const failures = new Set(['effect_outcome', 'reconciled']);
  const { registry, request, audit, state, events } = fixture({
    append: event => !failures.delete(event.event),
    observeOutcome: ({ bindingEtag }) => ({ bindingEtag, outcome: 'succeeded' })
  });
  const uncertain = await registry.dispatch(request);
  assert.equal(uncertain.status, 'audit_unconfirmed');
  assert.strictEqual(await audit.reconcile(request.operationId), uncertain);
  const settled = await audit.reconcile(request.operationId);
  assert.equal(settled.status, 'reconciled');
  assert.equal(state.effects, 1);
  assert.equal(state.observations, 1);
  assert.strictEqual(events[3], events[4]);
  assert.strictEqual(events[5], events[6]);
  assert.deepEqual(events.map(event => event.sequence), [1, 2, 3, 4, 4, 5, 5]);
});

test('uncertain pre-effect audit stays blocked after recovering audit delivery', async () => {
  let accepted = false;
  const { registry, request, audit, state, events } = fixture({ append(event) {
    if (event.event === 'dispatch_intent' && !accepted) { accepted = true; return false; }
    return true;
  } });
  assert.equal((await registry.dispatch(request)).status, 'held_audit_unconfirmed');
  assert.equal((await audit.reconcile(request.operationId)).status, 'held');
  assert.strictEqual(events[2], events[3]);
  assert.equal(events.at(-1).event, 'held');
  assert.equal(state.effects, 0);
  assert.equal(state.observations, 0);
});

test('chain cannot shrink, reorder or downgrade a high-impact prefix when a plan is extended', async () => {
  const { chain, events, cases } = fixture({ classify: ({ actions }) => actions.length === 2 ? 'critical' : 'low' });
  const request = { operationId: 'chainOne', nonce: 'nonceOne', expiresAt: 150, actions: [read, compare] };
  const original = chain.prepare(request);
  assert.equal(original.impact, 'critical');
  assert.throws(() => chain.prepare({ ...request, actions: [read] }), /changed_chain_prefix/);
  assert.throws(() => chain.prepare({ ...request, actions: [compare, read, archive] }), /changed_chain_prefix/);
  const plan = chain.prepare({ ...request, actions: [read, compare, archive] });
  assert.equal(plan.impact, 'critical');
  assert.notEqual(plan.etag, original.etag);
  await assert.rejects(chain.admit({ operationId: request.operationId, expectedEtag: original.etag }), /stale_chain/);
  const admission = await chain.admit({ operationId: request.operationId, expectedEtag: plan.etag });
  assert.equal(admission.status, 'admitted');
  assert.equal(cases.get('case1').binding.request.actions.length, 3);
  assert.equal(events.at(-1).event, 'admission_intent');
  assert.strictEqual(await chain.admit({ operationId: request.operationId, expectedEtag: plan.etag }), admission);
});

test('chain after first admission requires fresh nonce, exact predecessor and new approval of full history', async () => {
  const { chain, cases, state } = fixture({
    classify: ({ actions }, live) => live.risk ?? (actions.length === 2 ? 'high' : 'low'),
    reversibility: ({ actions }, live) => live.reversal ?? (actions.length === 2 ? 'irreversible' : 'read_only')
  });
  const first = chain.prepare({ operationId: 'firstOp', nonce: 'firstNonce', expiresAt: 150, actions: [read, compare] });
  assert.equal((await chain.admit({ operationId: 'firstOp', expectedEtag: first.etag })).status, 'admitted');
  state.risk = 'low';
  state.reversal = 'reversible';
  const next = { operationId: 'nextOp', nonce: 'nextNonce', expiresAt: 160, actions: [read, compare, archive] };
  assert.throws(() => chain.prepare({ ...next, nonce: 'firstNonce' }), /chain_replay/);
  assert.throws(() => chain.prepare({ ...next, actions: [archive] }), /changed_chain_prefix/);
  const second = chain.prepare(next);
  assert.equal(second.predecessorEtag, first.etag);
  assert.equal(second.impact, 'high');
  assert.equal(second.reversibility, 'irreversible');
  assert.throws(() => chain.prepare({ ...next, operationId: 'fork', nonce: 'differentNonce' }), /active_draft/);
  assert.equal((await chain.admit({ operationId: 'nextOp', expectedEtag: second.etag })).status, 'admitted');
  assert.equal(cases.get('case2').binding.predecessorEtag, first.etag);
  assert.equal(state.decisions, 2);
});

test('unknown impact and risk raised during approval fail closed', async () => {
  const { chain } = fixture({ classify: ({ actions }, state) => actions.length > 1 ? 'unknown' : state.risk ?? 'low',
    decide(decision, _input, state) { state.risk = 'critical'; return decision; } });
  const input = { operationId: 'chainOne', nonce: 'nonceOne', expiresAt: 150, actions: [read] };
  assert.throws(() => chain.prepare({ ...input, actions: [read, compare] }), /unknown_impact/);
  const plan = chain.prepare(input);
  assert.equal((await chain.admit({ operationId: input.operationId, expectedEtag: plan.etag })).status, 'held');
});

test('abandoning an exact unstarted draft preserves the admitted predecessor and consumes the draft identity', async () => {
  const { chain, state } = fixture();
  const first = chain.prepare({ operationId: 'firstOp', nonce: 'firstNonce', expiresAt: 150, actions: [read] });
  assert.equal((await chain.admit({ operationId: 'firstOp', expectedEtag: first.etag })).status, 'admitted');
  const input = { operationId: 'nextOp', nonce: 'nextNonce', expiresAt: 150, actions: [read, compare] };
  const draft = chain.prepare(input);
  const next = { operationId: 'nextOp', expectedEtag: draft.etag };
  assert.throws(() => chain.abandon({ ...next, expectedEtag: first.etag }), /stale_chain/);
  state.time = 151;
  const abandoned = chain.abandon(next);
  assert.equal(abandoned.status, 'abandoned');
  assert.strictEqual(chain.abandon(next), abandoned);
  await assert.rejects(chain.admit(next), /abandoned_chain/);
  assert.throws(() => chain.prepare({ ...input, operationId: 'newOp', expiresAt: 160 }), /chain_replay/);
  const replacement = chain.prepare({ ...input, operationId: 'newOp', nonce: 'newNonce', expiresAt: 160 });
  assert.equal(replacement.predecessorEtag, first.etag);
});

test('existing runtime finite-catalog dispatch can use the additional MCP consent boundary', async () => {
  const { registry, request, state } = fixture();
  const catalog = { version: 1, maxCalls: 2, maxLifetimeMs: 50, tools: {
    report: { args: { document: { type: 'string', values: ['syntheticReport'] } }, requiresApproval: false, endpointIds: [] }
  } };
  const { policyEtag, ...runtimeIdentity } = actor;
  const session = createSession({
    compiledPolicy: compilePolicy(catalog, catalog), identity: runtimeIdentity,
    handlers: { report: args => registry.dispatch({ ...request, args }) },
    audit: () => true, now: () => 100, approve: () => assert.fail('existing runtime should defer to the MCP consent layer')
  });
  const result = await session.dispatch({ ...runtimeIdentity, requestId: 'runtimeOne', tool: 'report',
    args: { document: 'syntheticReport' } });
  assert.equal(result.status, 'completed');
  assert.equal(state.effects, 1);
  assert.equal(state.decisions, 1);
});
