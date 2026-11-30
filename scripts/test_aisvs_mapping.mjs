// SPDX-License-Identifier: MIT
// Original structural tests. AISVS-derived input data retains its own license.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, lstatSync } from 'node:fs';
import { resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const source = JSON.parse(readFileSync(resolve(root, 'verification/aisvs-v1.01.json'), 'utf8'));
const PIN = '3ae3af45c363467b8ad823ef79219236e67ca22f';
const sha = bytes => createHash('sha256').update(bytes).digest('hex');

function validate(data) {
  assert.equal(data.schemaVersion, 1);
  assert.equal(data.version, '1.01');
  assert.equal(data.source.repository, 'https://github.com/OWASP/AISVS');
  assert.equal(data.source.tag, 'v1.01');
  assert.equal(data.source.commit, PIN);
  assert.equal(data.source.license.spdx, 'CC-BY-SA-4.0');
  assert.equal(data.source.license.adaptationLicense, 'CC-BY-SA-4.0');
  assert.deepEqual([...data.source.license.scope].sort(), ['docs/AISVS-MAPPING.md', 'verification/aisvs-v1.01.json']);
  assert.match(data.source.license.attribution, /2025-2026 The AISVS Project/);
  assert.match(data.source.license.adaptationNotice, /modified|adapt/i);
  assert.deepEqual(data.counts, { chapterActive: 213, appendixCActive: 69, activeTotal: 282, removed: 1 });
  assert.equal(data.requirements.length, 282);
  const ids = new Set();
  const profiles = new Set(data.profiles.map(p => typeof p === 'string' ? p : p.id));
  const allowedStatuses = new Set(['partial-reference', 'manual-integration', 'unassessed', 'not-applicable']);
  const checks = new Set(['node-tests', 'coverage-membership', 'sha256-registry', 'core-demo', 'production', 'versions', 'operations', 'compose', 'nginx-harness', 'firewall-render', 'nginx-runtime', 'live-consumers', 'database-runtime', 'infra-runtime', 'cache-runtime', 'upload-isolation-runtime']);
  for (const row of data.requirements) {
    assert.match(row.id, /^(C(?:[1-9]|1[0-2])|AC)\.\d+\.\d+$/);
    assert(!ids.has(row.id), 'duplicate requirement'); ids.add(row.id);
    assert.equal(row.versionedId, `v1.01-${row.id}`);
    assert.equal(row.groupId, row.id.startsWith('AC.') ? 'AppendixC' : row.id.split('.')[0]);
    assert.equal(row.sectionId, row.id.split('.').slice(0, 2).join('.'));
    assert([1, 2, 3].includes(row.level));
    assert(row.sourceUrl.startsWith(`https://github.com/OWASP/AISVS/blob/${PIN}/1.01/en/`));
    assert(row.label.length > 0 && row.label.length <= 180);
    assert(allowedStatuses.has(row.status), 'unsupported assurance status');
    assert(Array.isArray(row.gaps) && row.gaps.length > 0 && row.gaps.every(g => typeof g === 'string' && g.length > 0));
    assert(row.applicability.profiles.length > 0 && row.applicability.profiles.every(p => profiles.has(p)));
    assert(typeof row.applicability.when === 'string' && row.applicability.when.length > 0);
    assert(Array.isArray(row.evidence) && Array.isArray(row.checkIds));
    assert(row.checkIds.every(c => checks.has(c)));
    if (row.status === 'unassessed') assert.equal(row.evidence.length + row.checkIds.length, 0);
    if (row.status === 'partial-reference') assert(row.evidence.length > 0 && row.checkIds.length > 0);
    if (row.status === 'not-applicable') {
      assert.match(row.applicability.decision, /consumer|conditional|profile/);
      assert(row.gaps.some(g => /scope|profile|consumer|applicab/i.test(g)));
    }
    for (const evidence of row.evidence) {
      assert(typeof evidence.scope === 'string' && evidence.scope.length > 0);
      assert(/^[A-Za-z0-9_./-]+$/.test(evidence.path) && !evidence.path.startsWith('/') && !evidence.path.split('/').includes('..'), 'invalid evidence path');
      const stat = lstatSync(resolve(root, evidence.path));
      assert(stat.isFile() && !stat.isSymbolicLink(), `nonregular evidence ${evidence.path}`);
      assert(Array.isArray(evidence.checkIds) && evidence.checkIds.every(c => checks.has(c)));
    }
  }
  assert.equal([...ids].filter(id => id.startsWith('C')).length, 213);
  assert.equal([...ids].filter(id => id.startsWith('AC.')).length, 69);
  assert(!ids.has('C10.2.6'));
  assert.equal(data.removedRequirements.length, 1);
  assert.equal(data.removedRequirements[0].id, 'C10.2.6');
  assert.equal(data.removedRequirements[0].status, 'removed');
  const groupIds = new Set(data.groups.map(g => g.id));
  assert.equal(data.groups.length, 13);
  assert.equal(groupIds.size, 13);
  for (const group of data.groups) {
    assert.equal(group.activeCount, data.requirements.filter(r => r.groupId === group.id).length);
    const sections = new Set(group.sections.map(s => s.id));
    assert.equal(sections.size, group.sections.length);
    for (const row of data.requirements.filter(r => r.groupId === group.id)) assert(sections.has(row.sectionId));
  }
  assert(data.requirements.every(r => groupIds.has(r.groupId)));
  const compare = (a, b) => a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0;
  const facts = [...data.requirements, ...data.removedRequirements].map(r => [r.id, r.level, r.sourceUrl]).sort(compare);
  // Independently extracted from the pinned raw Markdown, including removal.
  assert.equal(sha(JSON.stringify(facts)), 'e9f3e6a93995997d7117104ca9b576cd473fc9d198aae54fd45c4bba362ee263', 'upstream requirement facts changed');
  assert.equal(data.sourceManifest.length, 23);
  const manifestPaths = new Set();
  for (const file of data.sourceManifest) {
    assert(!manifestPaths.has(file.sourcePath)); manifestPaths.add(file.sourcePath);
    assert(/^(1\.01\/en\/[A-Za-z0-9_.-]+|1\.01\/LOCKED\.md|LICENSE\.md|README\.md|RELEASE\.md)$/.test(file.sourcePath));
    assert.equal(file.sourceUrl, `https://github.com/OWASP/AISVS/blob/${PIN}/${file.sourcePath}`);
    assert(Number.isSafeInteger(file.bytes) && file.bytes > 0);
    assert.match(file.sourceSha256, /^[a-f0-9]{64}$/);
    assert.match(file.gitBlobSha1, /^[a-f0-9]{40}$/);
  }
  const manifestFacts = data.sourceManifest.map(r => [r.sourcePath, r.bytes, r.sourceSha256, r.gitBlobSha1]).sort(compare);
  assert.equal(sha(JSON.stringify(manifestFacts)), '3073a507e39ab3600af1123e45fcd15df9187d3b39aaad2667c71e1bf008847f', 'upstream source manifest changed');
}

test('AISVS inventory pins exact version, rights, applicability and partial evidence', () => validate(source));
test('mapping rejects fabricated compliance, duplicate IDs and removed-as-active control', () => {
  for (const change of [d => { d.requirements[0].status = 'compliant'; }, d => { d.requirements[0].id = 'C10.2.6'; d.requirements[0].versionedId = 'v1.01-C10.2.6'; }]) {
    const data = structuredClone(source); change(data); assert.throws(() => validate(data));
  }
  const duplicate = structuredClone(source);
  duplicate.requirements[1] = structuredClone(duplicate.requirements[0]);
  assert.throws(() => validate(duplicate), /duplicate requirement/);
});
test('mapping rejects moving upstream, missing rights and unsupported evidence', () => {
  for (const change of [d => { d.source.commit = 'main'; }, d => { d.source.license.adaptationLicense = 'MIT'; }]) {
    const data = structuredClone(source); change(data); assert.throws(() => validate(data));
  }
  const unsafe = structuredClone(source);
  const partial = unsafe.requirements.find(r => r.status === 'partial-reference');
  assert(partial);
  partial.evidence[0].path = '../private';
  assert.throws(() => validate(unsafe), /invalid evidence path/);
});
test('source-derived files preserve notices and unmodified upstream license bytes', () => {
  const legal = readFileSync(resolve(root, 'LICENSES/CC-BY-SA-4.0.txt'));
  assert.equal(sha(legal), '28a9529c7d0bb4dc51f4bf5c116a3d16ef247a052f7591466768ddf563fd1cf5');
  assert.equal(source.source.license.upstreamLicenseSha256, sha(legal));
  for (const name of ['LICENSING.md', 'THIRD-PARTY-NOTICES.md', 'docs/AISVS-MAPPING.md']) {
    const text = readFileSync(resolve(root, name), 'utf8');
    assert.match(text, /CC BY-SA|CC-BY-SA/);
  }
  assert.match(readFileSync(resolve(root, 'THIRD-PARTY-NOTICES.md'), 'utf8'), /Copyright \(c\) 2025-2026 The AISVS Project/);
  assert.match(readFileSync(resolve(root, 'LICENSE'), 'utf8'), /^MIT License\r?\n/);
});
test('source fact anchors and raw-source witnesses cannot drift without a reviewed version change', () => {
  const anchor = structuredClone(source);
  anchor.requirements[0].sourceUrl += '0';
  assert.throws(() => validate(anchor), /upstream requirement facts changed/);
  const manifest = structuredClone(source);
  manifest.sourceManifest[0].sourceSha256 = '0'.repeat(64);
  assert.throws(() => validate(manifest), /upstream source manifest changed/);
});
