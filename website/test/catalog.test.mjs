import test from 'node:test';
import assert from 'node:assert/strict';
import { validateCatalog } from '../src/lib/catalog.mjs';
const commit = 'a'.repeat(40);
const fixture = () => ({ schemaVersion: 1, repository: 'example/box', reports: [{ id: 'formal', title: 'Formal', status: 'accepted', commit, scope: 'Model only', url: 'https://github.com/example/box/actions/runs/1' }], releases: [{ version: 'v0.1.0', commit, channel: 'verified', reportIds: ['formal'], contributors: [], assets: [{ name: 'cli.tar.gz', target: 'linux-x64', bytes: 100, sha256: 'a'.repeat(64), url: 'https://github.com/example/box/releases/download/v0.1.0/cli.tar.gz' }] }] });
test('empty catalogue does not invent a release', () => assert.equal(validateCatalog({ schemaVersion: 1, repository: null, releases: [], reports: [] }).releases.length, 0));
test('display catalogue accepts linked evidence for the same revision', () => assert.equal(validateCatalog(fixture()).releases.length, 1));
test('rejects evidence from a different revision', () => { const f = fixture(); f.reports[0].commit = 'b'.repeat(40); assert.throws(() => validateCatalog(f), /revisione diversa/); });
test('rejects a verified release without evidence', () => { const f = fixture(); f.releases[0].reportIds = []; assert.throws(() => validateCatalog(f), /insufficienti/); });
test('rejects inconclusive evidence for a verified release', () => { const f = fixture(); f.reports[0].status = 'inconclusive'; assert.throws(() => validateCatalog(f), /insufficienti/); });
test('rejects unsafe and foreign download URLs', () => { for (const url of ['javascript:alert(1)', 'https://evil.example/file', 'https://github.com/other/repo/releases/download/v0.1.0/a', 'https://user@github.com/example/box/releases/download/v0.1.0/a']) { const f = fixture(); f.releases[0].assets[0].url = url; assert.throws(() => validateCatalog(f)); } });
test('rejects missing checksum and duplicate versions', () => { const f = fixture(); f.releases[0].assets[0].sha256 = ''; assert.throws(() => validateCatalog(f)); const g = fixture(); g.releases.push(structuredClone(g.releases[0])); assert.throws(() => validateCatalog(g), /duplicata/); });

test('lists the beta release with checksums', () => {
  const data = fixture();
  const release = data.releases[0];
  release.version = 'v0.1.0-beta.1';
  release.assets[0].url = release.assets[0].url.replace('/v0.1.0/', '/v0.1.0-beta.1/');
  assert.equal(validateCatalog(data).releases[0].version, 'v0.1.0-beta.1');
});
