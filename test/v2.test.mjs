import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdir, mkdtemp, rm, writeFile, readFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { writeStoreZip, sha256 } from './helpers/zip.mjs';
import { buildCatalog } from '../lib/catalog.mjs';
import { syncReleaseSet } from '../lib/sync.mjs';
import { scanAnalysisIds, windowsTagVersion } from '../lib/release-v2.mjs';
import { GitHubClient } from '../lib/github.mjs';

const now = new Date('2026-12-01T00:00:00.000Z');
const repository = { id: 1122, owner: { id: 2345 }, full_name: 'owner/example', private: false, archived: false, disabled: false };
const tag = 'v1.2.3-windows';
const git = 'https://github.com/' + repository.full_name;
const name = 'community.pack-1.2.3-windows.bepack';
const manifest = { schema_version: 2, id: 'community.pack', mode: 'standard', target: 'windows', game_version: '1.26.51.01', version: '1.2.3', name: 'A pack', description: '', author: { name: 'Owner' }, repository: git, license: 'CC0-1.0', resources: [] };
const scanBody = (entries) => 'Author notes\n\n<!-- bepack-scan-v2 ' + JSON.stringify({ schema_version: 2, entries }) + ' -->';

async function fixture(t, options = {}) {
  const root = await mkdtemp(path.join(os.tmpdir(), 'registry-v2-test-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  await mkdir(path.join(root, 'sources'));
  const body = { ...manifest, ...options.manifest };
  const bytes = writeStoreZip([{ name: 'bepack.json', data: JSON.stringify(body) }, ...(options.files ?? [])]);
  const digest = sha256(bytes);
  const downloadURL = git + '/releases/download/' + tag + '/' + name;
  const asset = { id: 789, name, size: bytes.length, state: 'uploaded', digest: 'sha256:' + digest, browser_download_url: downloadURL };
  const release = { id: 456, tag_name: tag, immutable: true, draft: false, prerelease: false,
    published_at: now.toISOString(), html_url: git + '/releases/tag/' + tag,
    body: scanBody([{ sha256: digest, analysis_id: 'vt_abc=' }, ...(options.scan ?? [])]) };
  const downloads = new Map([[downloadURL, bytes], ...(options.downloads ?? [])]);
  const requests = [];
  const github = {
    async discoverInstalledRepository(id) { assert.equal(id, '1122'); return repository; },
    async getRepository(id) { assert.equal(id, '1122'); return repository; },
    async listReleases() { return [release]; },
    async getRelease(_, id) { assert.equal(id, '456'); return { ...release }; },
    async getTagCommit() { return 'a'.repeat(40); },
    async listReleaseAssets() { return [{ ...asset }]; },
  };
  const downloader = { async downloadToFile(url, file, { maxBytes }) {
    const downloaded = downloads.get(url);
    assert.ok(downloaded, url);
    assert.ok(maxBytes >= downloaded.length);
    await writeFile(file, downloaded);
    return { size: downloaded.length, sha256: sha256(downloaded) };
  } };
  const vt = { async getFileReport(hash, { analysisId }) {
    requests.push([hash, analysisId]);
    const scanned = [...downloads.values(), ...(options.files ?? []).map((file) => Buffer.from(file.data))].find((file) => sha256(file) === hash);
    assert.ok(scanned);
    return { sha256: hash, size: scanned.length, analysis_id: analysisId, malicious: 0, suspicious: 0,
      engines: { clean: 3 }, analyzed_at: now.toISOString() };
  } };
  const run = (overrides = {}) => syncReleaseSet({ github, downloader, vt, root, now, repositoryId: '1122', tag, releaseId: '456', ...overrides });
  return { root, run, github, vt, release, asset, requests, digest };
}

test('first immutable V2 Windows release registers by GitHub repository ID and publishes active stable Catalog entry', async (t) => {
  const { root, run, requests, digest } = await fixture(t);
  const result = await run();
  assert.deepEqual(result.failed, []);
  assert.deepEqual(result.new_versions, [{ pack_id: 'github.repo-1122', version: '1.2.3', sha256: digest }]);
  const source = JSON.parse(await readFile(path.join(root, 'sources/github.repo-1122.json'), 'utf8'));
  assert.equal(source.repository.owner_id, '2345');
  assert.equal(source.pack_id, 'github.repo-1122');
  const catalog = await buildCatalog({ root });
  assert.equal(catalog.registry.packs[0].latest, '1.2.3');
  assert.equal(catalog.registry.packs[0].latest_prerelease, null);
  assert.equal(catalog.registry.packs[0].mode, 'standard');
  assert.deepEqual(requests, [[digest, 'vt_abc=']]);
  assert.equal((await run()).unchanged.length, 1);
});

test('first V2 source needs the Notifier lookup and verified Release in the same update', async (t) => {
  const { root, run, github } = await fixture(t);
  const { discoverInstalledRepository: _, ...unauthenticated } = github;
  await assert.rejects(run({ github: unauthenticated }), /eligible V2 discovery/);
  assert.equal((await run({ releaseId: '999' })).failed[0].stage, 'discover');
  await assert.rejects(readFile(path.join(root, 'sources/github.repo-1122.json')), { code: 'ENOENT' });
});

test('V2 rejects unscanned executables, protected overrides, and mutable releases', async (t) => {
  const data = Buffer.from('MZ fixture');
  const override = { path: 'overrides/addons/a.dat', target: 'addons/a.dat', sha256: sha256(data) };
  const unscanned = await fixture(t, { manifest: { overrides: [override] }, files: [{ name: override.path, data }] });
  assert.match((await unscanned.run()).failed[0].message, /exactly cover verified bytes/);
  const valid = await fixture(t, { manifest: { overrides: [override] }, files: [{ name: override.path, data }], scan: [{ sha256: sha256(data), analysis_id: 'exe_1' }] });
  assert.equal((await valid.run()).new_versions.length, 1);
  assert.equal(valid.requests.length, 2);
  const protectedPath = 'config/credential_dump.json';
  const unsafe = await fixture(t, { manifest: { overrides: [{ ...override, target: protectedPath, path: 'overrides/' + protectedPath }] }, files: [{ name: 'overrides/' + protectedPath, data }] });
  assert.match((await unsafe.run()).failed[0].message, /protected V2 override/);
  const mutable = await fixture(t);
  mutable.release.immutable = false;
  assert.match((await mutable.run()).failed[0].message, /immutable published/);
});

test('V2 downloads and verifies external resource bytes, archive and VT analysis', async (t) => {
  const url = 'https://example.com/resource.zip';
  const packManifest = { header: { uuid: 'd0ac6f88-1234-4567-abcd-44c319450001', version: [1, 2, 3] }, modules: [{ type: 'resources', uuid: 'd0ac6f88-1234-4567-abcd-44c319450002', version: [1, 2, 3] }] };
  const bytes = writeStoreZip([{ name: 'rp/manifest.json', data: JSON.stringify(packManifest) }]);
  const hash = sha256(bytes);
  const resource = { type: 'resource-pack', url, sha256: hash };
  const valid = await fixture(t, { manifest: { resources: [resource] }, scan: [{ sha256: hash, analysis_id: 'external_' }], downloads: [[url, bytes]] });
  assert.equal((await valid.run()).new_versions.length, 1);
  assert.ok(valid.requests.some(([digest, analysis]) => digest === hash && analysis === 'external_'));
  const invalid = await fixture(t, { manifest: { resources: [resource] }, downloads: [[url, Buffer.from('replacement')]] });
  assert.match((await invalid.run()).failed[0].message, /digest differs/);
});

test('V2 rejects duplicate Release notes evidence and strips target before checking prerelease', async (t) => {
  assert.equal(windowsTagVersion(tag).stable, true);
  assert.equal(windowsTagVersion('v1.2.3-rc.1-windows').stable, false);
  const hash = '7'.repeat(64);
  const body = scanBody([{ sha256: hash, analysis_id: 'abc_' }]);
  assert.throws(() => scanAnalysisIds(body + '\n' + body, new Map([[hash, true]])), /exactly one/);
  const fixtureData = await fixture(t);
  fixtureData.vt.getFileReport = async () => ({ sha256: hash, size: 1, analysis_id: 'fake' });
  assert.match((await fixtureData.run()).failed[0].message, /VirusTotal analysis/);
});

test('GitHub API accepts intended 201 and 204 responses and pins queued auto-merge to PR head', async () => {
  const requests = [];
  const sha = 'a'.repeat(40);
  const client = new GitHubClient({ downloader: { async fetchBytes(url, opts) {
    requests.push({ url, opts });
    const result = url.endsWith('/dispatches') ? { status: 204 }
      : url.endsWith('/pulls') ? { status: 201, body: { node_id: 'PR_x' } }
        : { status: 200, body: { data: { enablePullRequestAutoMerge: { pullRequest: { id: 'PR_x', autoMergeRequest: { enabledAt: now.toISOString() } } } } } };
    assert.ok(opts.acceptStatus(result.status));
    return { status: result.status, bytes: Buffer.from(result.body ? JSON.stringify(result.body) : '') };
  } } });
  await client.createDispatch('owner/repo', 'pack-released', {});
  const pull = await client.createPullRequest('owner/repo', { title: 'sync', head: 'bot/test', base: 'main' });
  await client.enablePullRequestAutoMerge(pull.node_id, sha);
  assert.deepEqual(JSON.parse(requests[2].opts.body).variables, { id: 'PR_x', sha });
});


test('V2 automatic merge requires the two strict branch checks', async () => {
  const client = new GitHubClient();
  const status = (context) => ({ context });
  const rule = (strict, ...checks) => ({ type: 'required_status_checks', parameters: {
    strict_required_status_checks_policy: strict, required_status_checks: checks.map(status),
  } });
  client.paginate = async () => [rule(true, 'check'), rule(false, 'verify-records')];
  await assert.rejects(client.verifyRegistryMergeRules('owner/repo', 'main'), /verify-records/);
  client.paginate = async () => [rule(true, 'check', 'verify-records')];
  await client.verifyRegistryMergeRules('owner/repo', 'main');
});
