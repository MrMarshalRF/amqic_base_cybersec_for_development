// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import test from 'node:test';
import { createMemoryStore } from './ai-memory.mjs';
import { createPrivateResponseCache } from './private-cache.mjs';

const DENIED = { status: 'denied' };
const QUERY = { query: 'synthetic', limit: 4 };
const IDENTITY = { tenantId: 'tenantA', actorId: 'actorA', runId: 'runA', generation: 'generationA', policyRevision: 'policyA' };
const { runId: _run, ...privateIdentity } = IDENTITY;
const PRIVATE = { ...privateIdentity, scopes: ['read', 'docs'], resourceId: 'resourceA', endpointId: 'endpointA',
  toolId: 'getDocument', toolDefinitionSha256: 'a'.repeat(64), dependencyRevision: 'dataA', kind: 'private-read-only-single-call' };

function harness() {
  let time = 100;
  let revision = 'policyA';
  return {
    now: () => time,
    setTime: value => { time = value; },
    authorityRevision: () => revision,
    setRevision: value => { revision = value; },
  };
}

function memoryFixture(options = {}) {
  const clock = harness();
  const store = createMemoryStore({ ...clock, authorize: () => true, admit: ({ candidate }) => ({
    text: candidate.text, sourceId: 'fixture', sourceRevision: 'v1', state: 'active', expiresAt: clock.now() + 10,
  }), ...options });
  return { ...clock, store, handle: store.bindContext(IDENTITY) };
}

function cacheFixture(options = {}) {
  const clock = harness();
  const cache = createPrivateResponseCache({ ...clock, authorize: () => true, ttlMs: 10, fillLifetimeMs: 20, ...options });
  return { ...clock, cache, handle: cache.bindContext(PRIVATE) };
}

function doc(id, text = 'synthetic report') { return { id, text }; }

test('same ID is independent across tenants and runs, and results expose only ID and admitted text', async () => {
  const { store, handle } = memoryFixture();
  const anotherTenant = store.bindContext({ ...IDENTITY, tenantId: 'tenantB' });
  const anotherRun = store.bindContext({ ...IDENTITY, runId: 'runB' });
  const docs = [doc('report', 'synthetic north'), doc('report', 'synthetic south'), doc('report', 'synthetic east')];
  const handles = [handle, anotherTenant, anotherRun];
  for (const [index, current] of handles.entries()) {
    assert.equal((await store.write(current, docs[index])).status, 'stored');
  }
  assert.deepEqual(await store.write(handle, doc('report', 'synthetic replacement')), DENIED);
  for (const [index, current] of handles.entries()) {
    const result = await store.retrieve(current, { query: 'SYNTHETIC', limit: 1 });
    assert.deepEqual(result.results, [docs[index]]);
    assert.ok(Object.isFrozen(result.results) && Object.isFrozen(result.results[0]));
  }
  assert.deepEqual(await store.retrieve(IDENTITY, QUERY), DENIED);
});

test('admission validates source externally and can drop or transform untrusted text', async () => {
  let approvals = 0;
  let metadata;
  let decision;
  const { store, handle } = memoryFixture({ authorize: ({ operation, target }) => {
    if (operation === 'memory:read') metadata = target;
    return true;
  }, admit: ({ candidate }) => {
    approvals++;
    assert.ok(Object.isFrozen(candidate));
    if (candidate.id === 'unverified') return undefined;
    decision = { text: 'synthetic sanitized title', sourceId: 'approvedFeed', sourceRevision: 'v1',
      state: 'active', expiresAt: 200 };
    return decision;
  } });
  assert.deepEqual(await store.write(handle, { ...doc('fake'), state: 'active', sourceId: 'approvedFeed' }), DENIED);
  assert.deepEqual(await store.write(handle, doc('unverified')), DENIED);
  assert.equal((await store.write(handle, doc('allowed', 'synthetic restricted-field'))).status, 'stored');
  decision.text = 'synthetic injected';
  decision.sourceId = 'substituted';
  assert.deepEqual((await store.retrieve(handle, QUERY)).results, [doc('allowed', 'synthetic sanitized title')]);
  assert.equal(metadata.sourceId, 'approvedFeed');
  assert.equal(metadata.createdBy, IDENTITY.actorId);
  assert.ok(Object.isFrozen(metadata));
  assert.match(metadata.contentSha256, /^[a-f0-9]{64}$/);
  assert.equal(approvals, 2);
  assert.deepEqual((await store.retrieve(handle, { ...QUERY, query: 'restricted-field' })).results, []);
});

test('expired, quarantined and revoked records stay excluded and revoked IDs cannot be reused', async () => {
  const { store, handle, setTime } = memoryFixture({ admit: ({ candidate }) => ({
    text: candidate.text, sourceId: 'fixture', sourceRevision: 'v1', expiresAt: candidate.id === 'short' ? 101 : 200,
    state: candidate.id === 'quarantined' ? 'quarantined' : 'active',
  }) });
  for (const recordId of ['short', 'quarantined', 'revoked', 'later', 'visible']) {
    assert.equal((await store.write(handle, doc(recordId))).status, 'stored');
  }
  assert.equal((await store.setState(handle, { id: 'revoked', state: 'revoked' })).status, 'updated');
  assert.equal((await store.setState(handle, { id: 'later', state: 'quarantined' })).status, 'updated');
  assert.deepEqual(await store.setState(handle, { id: 'revoked', state: 'quarantined' }), DENIED);
  assert.deepEqual(await store.setState(handle, { id: 'later', state: 'active' }), DENIED);
  assert.deepEqual(await store.write(handle, doc('revoked')), DENIED);
  setTime(101);
  assert.deepEqual((await store.retrieve(handle, QUERY)).results, [doc('visible')]);
});

test('current permission is checked on every read, before searching protected text', async () => {
  const checked = [];
  let canRead = false;
  const { store, handle, setTime } = memoryFixture({ authorize: ({ operation, target }) => {
    if (operation !== 'memory:read') return true;
    checked.push(target.id);
    return canRead;
  } });
  const empty = await store.retrieve(handle, QUERY);
  await store.write(handle, doc('matching'));
  await store.write(handle, doc('different', 'private other text'));
  assert.deepEqual(await store.retrieve(handle, QUERY), empty);
  assert.deepEqual(checked, ['matching', 'different']);
  canRead = true;
  setTime(101);
  const allowed = await store.retrieve(handle, QUERY);
  assert.deepEqual(allowed.results, [doc('matching')]);
  assert.notEqual(allowed.inputEtag, empty.inputEtag);
  assert.notEqual(allowed.etag, allowed.inputEtag);
  assert.deepEqual(await store.retrieve(handle, QUERY, allowed.inputEtag), allowed);
  canRead = false;
  assert.deepEqual(await store.retrieve(handle, QUERY, allowed.inputEtag), DENIED);
});

test('a later reentrant read decision cannot disclose an earlier record revoked or expired during the batch', async () => {
  let transition;
  const { store, handle, setTime } = memoryFixture({ authorize: async ({ operation, target }) => {
    if (operation === 'memory:read' && target.id === 'trigger') await transition();
    return true;
  }, admit: ({ candidate }) => ({ text: candidate.text, sourceId: 'fixture', sourceRevision: 'v1',
    state: 'active', expiresAt: candidate.id === 'short' ? 101 : 150 }) });
  for (const recordId of ['short', 'revokeMe', 'trigger']) await store.write(handle, doc(recordId));
  transition = async () => {
    assert.equal((await store.setState(handle, { id: 'revokeMe', state: 'revoked' })).status, 'updated');
    setTime(101);
  };
  assert.deepEqual((await store.retrieve(handle, QUERY)).results, [doc('trigger')]);
});

test('a changed policy witness while retrieving denies the earlier allow decisions', async () => {
  let changePolicy;
  const { store, handle, setRevision } = memoryFixture({ authorize: ({ operation, target }) => {
    if (operation === 'memory:read' && target.id === 'second') changePolicy();
    return true;
  } });
  for (const recordId of ['first', 'second']) await store.write(handle, doc(recordId));
  changePolicy = () => setRevision('policyB');
  assert.deepEqual(await store.retrieve(handle, QUERY), DENIED);
});

test('stale write authorization cannot overwrite a reentrant committed write or accept revoked context', async () => {
  let reenter;
  let inner;
  const { store, handle } = memoryFixture({ admit: async ({ candidate }) => {
    if (candidate.text === 'synthetic outer') inner = await reenter();
    if (candidate.id === 'revokedEarly') store.revokeContext(handle);
    return { text: candidate.text, sourceId: 'fixture', sourceRevision: 'v1', state: 'active', expiresAt: 200 };
  } });
  reenter = () => store.write(handle, doc('shared', 'synthetic inner'));
  assert.deepEqual(await store.write(handle, doc('shared', 'synthetic outer')), DENIED);
  assert.equal(inner.status, 'stored');
  assert.deepEqual((await store.retrieve(handle, QUERY)).results, [doc('shared', 'synthetic inner')]);
  assert.deepEqual(await store.write(handle, doc('revokedEarly')), DENIED);
  const newHandle = store.bindContext(IDENTITY);
  assert.deepEqual((await store.retrieve(newHandle, QUERY)).results, [doc('shared', 'synthetic inner')]);
});

test('malformed input, denied and unknown decisions, and clock rollback fail closed', async () => {
  let getterRan = false;
  let checks = 0;
  const { store, handle, setTime } = memoryFixture({ authorize: ({ operation }) => {
    checks++;
    if (operation === 'memory:read') throw new Error('synthetic adapter fault');
    if (operation === 'memory:set-state') return { allowed: true };
    return true;
  } });
  assert.deepEqual(await store.write(handle, { id: 'getter', get text() { getterRan = true; return 'synthetic'; } }), DENIED);
  assert.deepEqual(await store.write(handle, doc('newline\n')), DENIED);
  assert.deepEqual(await store.write(handle, doc('large', 'ä'.repeat(8200))), DENIED);
  assert.deepEqual(await store.retrieve(handle, { ...QUERY, limit: 17 }), DENIED);
  assert.equal(checks, 0);
  assert.equal(getterRan, false);
  assert.equal((await store.write(handle, doc('allowed'))).status, 'stored');
  assert.deepEqual(await store.setState(handle, { id: 'allowed', state: 'revoked' }), DENIED);
  assert.deepEqual((await store.retrieve(handle, QUERY)).results, []);
  setTime(99);
  assert.deepEqual(await store.retrieve(handle, QUERY), DENIED);
  setTime(200);
  assert.deepEqual(await store.retrieve(handle, QUERY), DENIED);
});

test('an admission timeout leaves no record and a late adapter result cannot commit', async () => {
  let finish;
  let signal;
  const { store, handle } = memoryFixture({ timeoutMs: 25, admit: (_request, receivedSignal) => {
    signal = receivedSignal;
    return new Promise(resolve => { finish = resolve; });
  } });
  assert.deepEqual(await store.write(handle, doc('slow')), DENIED);
  assert.equal(signal.aborted, true);
  finish({ text: 'synthetic late', sourceId: 'fixture', sourceRevision: 'v1', state: 'active', expiresAt: 200 });
  assert.deepEqual((await store.retrieve(handle, QUERY)).results, []);
});

test('async revisions or clock observations deny without unhandled rejections', async () => {
  const unexpected = () => Promise.reject(new Error('synthetic wrong adapter contract'));
  for (const options of [{ now: unexpected }, { authorityRevision: unexpected }]) {
    const { store, handle } = memoryFixture(options);
    assert.deepEqual(await store.write(handle, doc('mock')), DENIED);
  }
});

test('a context revoked before deferred adapter entry invokes no policy adapter', async () => {
  let calls = 0;
  const { store, handle } = memoryFixture({ authorize: () => { calls++; return true; } });
  const writing = store.write(handle, doc('mock'));
  store.revokeContext(handle);
  assert.deepEqual(await writing, DENIED);
  assert.equal(calls, 0);
});

test('private lookup and publish normalize structured input and detach nested content', async () => {
  const { cache, handle } = cacheFixture();
  const request = { b: ['section1'], a: 'intro' };
  const pending = cache.lookup(handle, request);
  request.b.push('section2');
  const { status, ticket, input } = await pending;
  assert.equal(status, 'miss');
  assert.deepEqual(input, { a: 'intro', b: ['section1'] });
  assert.ok(Object.isFrozen(input.b));
  const response = { privateNotes: ['synthetic'] };
  const filling = cache.publish(ticket, response);
  response.privateNotes[0] = 'mutated';
  assert.deepEqual(await filling, { status: 'published', cacheScope: 'private' });
  const sameContext = cache.bindContext({ ...PRIVATE, scopes: ['docs', 'read'] });
  const hit = await cache.lookup(sameContext, { a: 'intro', b: ['section1'] });
  assert.deepEqual(hit, { status: 'hit', cacheScope: 'private', value: { privateNotes: ['synthetic'] } });
  assert.ok(Object.isFrozen(hit.value.privateNotes));
  assert.equal((await cache.lookup(handle, request)).status, 'miss');
  assert.deepEqual(await cache.publish(ticket, response), DENIED);
  assert.deepEqual(await cache.publish(Object.create(null), response), DENIED);
});

test('each security-relevant private context field partitions identical tool arguments', async () => {
  const { cache, handle, setRevision } = cacheFixture();
  const request = { document: 'synthetic' };
  const { ticket } = await cache.lookup(handle, request);
  assert.equal((await cache.publish(ticket, { note: 'private data' })).status, 'published');
  for (const change of [{ tenantId: 'tenantB' }, { actorId: 'actorB' }, { scopes: ['read'] },
    { resourceId: 'resourceB' }, { endpointId: 'endpointB' }, { toolId: 'anotherTool' },
    { toolDefinitionSha256: 'b'.repeat(64) }, { generation: 'generationB' }, { dependencyRevision: 'dataB' }]) {
    assert.equal((await cache.lookup(cache.bindContext({ ...PRIVATE, ...change }), request)).status, 'miss');
  }
  setRevision('policyB');
  assert.deepEqual(await cache.lookup(handle, request), DENIED);
  assert.equal((await cache.lookup(cache.bindContext({ ...PRIVATE, policyRevision: 'policyB' }), request)).status, 'miss');
  assert.throws(() => cache.bindContext({ ...PRIVATE, kind: 'multi-round-trip' }), TypeError);
  assert.deepEqual(await cache.lookup(PRIVATE, request), DENIED);
});

test('cache read and fill each require current explicit permission', async () => {
  let read = true;
  let publish = true;
  const { cache, handle } = cacheFixture({ authorize: ({ operation }) => operation === 'cache:lookup' ? read : publish });
  const input = { document: 'synthetic' };
  const first = await cache.lookup(handle, input);
  publish = undefined;
  assert.deepEqual(await cache.publish(first.ticket, 'classified'), DENIED);
  publish = true;
  const next = await cache.lookup(handle, input);
  assert.equal((await cache.publish(next.ticket, 'classified')).status, 'published');
  read = false;
  assert.deepEqual(await cache.lookup(handle, input), DENIED);
  read = true;
  assert.equal((await cache.lookup(handle, input)).status, 'hit');
  cache.revokeContext(handle);
  assert.deepEqual(await cache.lookup(handle, input), DENIED);
});

test('cache checks TTL and fill lifetime after asynchronous authorization', async () => {
  let hook = () => {};
  const { cache, handle, setTime } = cacheFixture({ authorize: async ({ operation }) => { await hook(operation); return true; } });
  const input = { document: 'synthetic' };
  const { ticket } = await cache.lookup(handle, input);
  assert.equal((await cache.publish(ticket, 'original')).status, 'published');
  hook = operation => { if (operation === 'cache:lookup') setTime(110); };
  const miss = await cache.lookup(handle, input);
  assert.equal(miss.status, 'miss');
  hook = operation => { if (operation === 'cache:publish') setTime(130); };
  assert.deepEqual(await cache.publish(miss.ticket, 'late'), DENIED);
});

test('reentrant invalidation blocks lookups, old fill tickets and fills currently awaiting permission', async () => {
  let effect = () => {};
  const { cache, handle } = cacheFixture({ authorize: async ({ operation }) => { await effect(operation); return true; } });
  const input = { document: 'synthetic' };
  const first = await cache.lookup(handle, input);
  assert.equal((await cache.publish(first.ticket, 'original')).status, 'published');
  effect = operation => { if (operation === 'cache:lookup') cache.invalidate(); };
  assert.deepEqual(await cache.lookup(handle, input), DENIED);
  effect = () => {};
  const old = await cache.lookup(handle, input);
  cache.invalidate();
  assert.deepEqual(await cache.publish(old.ticket, 'old'), DENIED);
  const current = await cache.lookup(handle, input);
  effect = operation => { if (operation === 'cache:publish') cache.invalidate(); };
  assert.deepEqual(await cache.publish(current.ticket, 'stale'), DENIED);
  assert.equal((await cache.lookup(handle, input)).status, 'miss');
});

test('cache rejects ambiguous data and bounds incoming result size and entry storage', async () => {
  const { cache, handle } = cacheFixture({ maxEntries: 1 });
  const cycle = {};
  cycle.self = cycle;
  for (const bad of [Object.create({ inherited: 'field' }), cycle, Array(2), { amount: -0 },
    { amount: Infinity }, new Proxy({}, { ownKeys() { throw new Error('must never execute'); } })]) {
    assert.deepEqual(await cache.lookup(handle, bad), DENIED);
  }
  const first = await cache.lookup(handle, 'first');
  assert.deepEqual(await cache.publish(first.ticket, 'x'.repeat(33_000)), DENIED);
  const again = await cache.lookup(handle, 'first');
  await cache.publish(again.ticket, 'one');
  const second = await cache.lookup(handle, 'second');
  await cache.publish(second.ticket, 'two');
  assert.equal((await cache.lookup(handle, 'first')).status, 'miss');
  assert.equal((await cache.lookup(handle, 'second')).value, 'two');
});
