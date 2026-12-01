import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdir, mkdtemp, rm, writeFile, readFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { writeStoreZip, sha256 } from './helpers/zip.mjs';
import { validateReleaseRecord } from '../lib/records.mjs';
import { buildCatalog } from '../lib/catalog.mjs';
import { syncReleaseSet } from '../lib/sync.mjs';
import { verifyReleaseV2, windowsTagVersion } from '../lib/release-v2.mjs';
import { GitHubClient } from '../lib/github.mjs';
import { VirusTotalClient } from '../lib/virustotal.mjs';
import { RegistryError, codes } from '../lib/errors.mjs';
import { makeReleaseFixture, makeVtPayload } from './helpers/fixtures.mjs';

const now = new Date('2026-12-01T00:00:00.000Z');
const repository = { id: 1122, owner: { id: 2345 }, full_name: 'owner/example', private: false, archived: false, disabled: false, topics: ['bepack-v2'] };
const tag = 'v1.2.3-windows';
const git = 'https://github.com/' + repository.full_name;
const name = 'community.pack-1.2.3-windows.bepack';
const manifest = { schema_version: 2, id: 'community.pack', mode: 'standard', target: 'windows', game_version: '1.26.51.01', version: '1.2.3', name: 'A pack', description: '', author: { name: 'Owner' }, repository: git, license: 'CC0-1.0', resources: [] };
const consentMarker = '<!-- bepack-registry-vt-upload-consent-v1 -->';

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
    body: options.body ?? null };
  const downloads = new Map([[downloadURL, bytes], ...(options.downloads ?? [])]);
  const requests = [];
  const github = {
    async searchV2Repositories() { return ['1122', '1122']; },
    async getRepository(id) { assert.equal(id, '1122'); return { ...repository }; },
    async listReleases() { return [release]; },
    async getRelease(_, id) { assert.equal(id, '456'); return { ...release }; },
    async getTagCommit() { return 'a'.repeat(40); },
    async getFile() { requests.push('consent lookup'); throw new Error('Unexpected consent lookup'); },
    async listReleaseAssets() { return [{ ...asset }]; },
  };
  const downloader = { async downloadToFile(url, file, { maxBytes }) {
    const downloaded = downloads.get(url);
    assert.ok(downloaded, url);
    assert.ok(maxBytes >= downloaded.length);
    await writeFile(file, downloaded);
    return { size: downloaded.length, sha256: sha256(downloaded) };
  } };
  const vt = {
    async getFileReport() { requests.push('analysis lookup'); throw new Error('Unexpected VirusTotal analysis lookup'); },
    async getCentralFileReport() { requests.push('file lookup or upload'); throw new Error('Unexpected VirusTotal request'); },
  };
  const run = (overrides = {}) => syncReleaseSet({ github, downloader, vt, root, now, discoverV2: true, ...overrides });
  return { root, run, github, downloader, vt, release, asset, requests, digest };
}

test('first immutable V2 Windows release registers by GitHub repository ID and publishes active stable Catalog entry', async (t) => {
  const { root, run, requests, digest } = await fixture(t);
  const result = await run({ vt: null });
  assert.deepEqual(result.failed, []);
  assert.deepEqual(result.new_versions, [{ pack_id: 'github.repo-1122', version: '1.2.3', sha256: digest }]);
  const source = JSON.parse(await readFile(path.join(root, 'sources/github.repo-1122.json'), 'utf8'));
  assert.equal(source.repository.owner_id, '2345');
  assert.equal(source.pack_id, 'github.repo-1122');
  const catalog = await buildCatalog({ root });
  assert.equal(catalog.registry.packs[0].latest, '1.2.3');
  assert.equal(catalog.registry.packs[0].latest_prerelease, null);
  assert.equal(catalog.registry.packs[0].mode, 'standard');
  const [history] = catalog.details.values();
  const [record] = JSON.parse(history).versions;
  assert.deepEqual(record.evidence, []);
  assert.equal(record.verification.scan_status, 'not_performed');
  assert.equal(record.verification.scan_checked_at, null);
  assert.deepEqual(requests, []);
  assert.equal((await run()).unchanged.length, 1);
});

test('V2 accepts a valid root icon and rejects malformed PNGs', async (t) => {
  const { PNG } = await import('pngjs');
  const image = new PNG({ width: 1, height: 1 });
  const icon = PNG.sync.write(image);
  const valid = await fixture(t, { files: [{ name: 'pack_icon.png', data: icon }] });
  assert.deepEqual((await valid.run()).failed, []);
  const broken = await fixture(t, { files: [{ name: 'pack_icon.png', data: icon.subarray(0, -1) }] });
  const result = await broken.run();
  assert.equal(result.new_versions.length, 0);
  assert.equal(result.failed.length, 1);
});

test('a configured V1 source does not block no-key V2 discovery', async (t) => {
  const { root, run, github } = await fixture(t);
  const { source } = makeReleaseFixture();
  await writeFile(path.join(root, 'sources', source.pack_id + '.json'), JSON.stringify(source));
  const v1Github = { async listReleases() { assert.fail('No-key poll must defer V1 before contacting its source'); } };
  const summary = await run({ github: v1Github, publicGithub: github, vt: null });
  assert.deepEqual(summary.failed, []);
  assert.equal(summary.v1_failed, 0);
  assert.deepEqual(summary.pending.map(({ pack_id, stage, code }) => [pack_id, stage, code]),
    [[source.pack_id, 'configure-scan', codes.CONFIG]]);
  assert.deepEqual(summary.new_versions.map(({ pack_id }) => pack_id), ['github.repo-1122']);
});

test('V2 rejects a Release whose metadata changes during verification', async (t) => {
  const { github, release, run, requests } = await fixture(t);
  let calls = 0;
  github.getRelease = async () => ({ ...release, body: ++calls === 1 ? null : 'changed' });
  const summary = await run({ vt: null });
  assert.equal(summary.failed[0].code, codes.ASSET_CHANGED);
  assert.deepEqual(summary.new_versions, []);
  assert.deepEqual(requests, []);
});

test('first V2 source needs a live public topic and valid release, and dispatch is V1-only', async (t) => {
  const { root, run, github, release } = await fixture(t);
  assert.equal((await run({ repositoryId: '1122', tag, releaseId: '456', v1Only: true })).repositories, 0);
  github.getRepository = async () => ({ ...repository, topics: [] });
  assert.equal((await run()).repositories, 0);
  github.getRepository = async () => ({ ...repository, private: true });
  assert.equal((await run()).failed[0].stage, 'discover');
  github.getRepository = async () => repository;
  release.draft = true;
  assert.equal((await run()).new_versions.length, 0);
  release.draft = false;
  assert.equal((await run({ repositoryId: '1122', tag, releaseId: '999' })).failed[0].stage, 'discover');
  await assert.rejects(readFile(path.join(root, 'sources/github.repo-1122.json')), { code: 'ENOENT' });
});

test('V2 verifies executable override digests and rejects protected overrides and mutable releases', async (t) => {
  const data = Buffer.from('MZ fixture');
  const override = { path: 'overrides/addons/a.dat', target: 'addons/a.dat', sha256: sha256(data) };
  const valid = await fixture(t, { manifest: { overrides: [override] }, files: [{ name: override.path, data }] });
  assert.equal((await valid.run()).new_versions.length, 1);
  assert.deepEqual(valid.requests, []);
  const wrongDigest = await fixture(t, { manifest: { overrides: [{ ...override, sha256: '0'.repeat(64) }] }, files: [{ name: override.path, data }] });
  assert.match((await wrongDigest.run()).failed[0].message, /override digest mismatch/);
  const protectedPath = 'config/credential_dump.json';
  const unsafe = await fixture(t, { manifest: { overrides: [{ ...override, target: protectedPath, path: 'overrides/' + protectedPath }] }, files: [{ name: 'overrides/' + protectedPath, data }] });
  assert.match((await unsafe.run()).failed[0].message, /protected V2 override/);
  const mutable = await fixture(t);
  mutable.release.immutable = false;
  assert.match((await mutable.run()).failed[0].message, /immutable published/);
});

test('V2 downloads and verifies external resource bytes and archive structure', async (t) => {
  const url = 'https://example.com/resource.zip';
  const packManifest = { header: { uuid: 'd0ac6f88-1234-4567-abcd-44c319450001', version: [1, 2, 3] }, modules: [{ type: 'resources', uuid: 'd0ac6f88-1234-4567-abcd-44c319450002', version: [1, 2, 3] }] };
  const bytes = writeStoreZip([{ name: 'rp/manifest.json', data: JSON.stringify(packManifest) }]);
  const hash = sha256(bytes);
  const resource = { type: 'resource-pack', url, sha256: hash };
  const valid = await fixture(t, { manifest: { resources: [resource] }, downloads: [[url, bytes]] });
  assert.equal((await valid.run()).new_versions.length, 1);
  assert.deepEqual(valid.requests, []);
  const badZip = Buffer.from('not an archive');
  const badArchive = await fixture(t, { manifest: { resources: [{ ...resource, sha256: sha256(badZip) }] }, downloads: [[url, badZip]] });
  assert.equal((await badArchive.run()).failed.length, 1);
  const invalid = await fixture(t, { manifest: { resources: [resource] }, downloads: [[url, Buffer.from('replacement')]] });
  assert.match((await invalid.run()).failed[0].message, /digest differs/);
});

test('V2 parses Windows SemVer before checking prerelease', () => {
  assert.equal(windowsTagVersion(tag).stable, true);
  assert.equal(windowsTagVersion('v1.2.3-rc.1-windows').stable, false);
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


test('known V2 repositories poll by numeric ID even if search fails or a repository is renamed', async (t) => {
  const { root, run, github, release, asset } = await fixture(t);
  assert.equal((await run()).new_versions.length, 1);
  github.searchV2Repositories = async () => { throw new Error('incomplete search'); };
  github.getRepository = async (id) => { assert.equal(id, '1122'); return { ...repository, topics: [] }; };
  const partial = await run();
  assert.match(partial.discovery_error.message, /incomplete search/);
  assert.equal(partial.unchanged.length, 1);
  assert.equal(partial.unavailable.length, 0);
  const renamed = 'owner/renamed';
  github.getRepository = async (id) => { assert.equal(id, '1122'); return { ...repository, full_name: renamed, topics: [] }; };
  const oldDownload = asset.browser_download_url;
  release.html_url = release.html_url.replace(repository.full_name, renamed);
  asset.browser_download_url = oldDownload.replace(repository.full_name, renamed);
  github.listReleases = async (requested) => { assert.equal(requested, renamed); return [release]; };
  const payload = writeStoreZip([{ name: 'bepack.json', data: JSON.stringify(manifest) }]);
  const result = await run({ downloader: { async downloadToFile(url, file) {
    assert.equal(url, asset.browser_download_url);
    await writeFile(file, payload);
    return { sha256: sha256(payload), size: payload.length };
  } } });
  assert.deepEqual(result.failed, []);
  assert.equal(result.unchanged.length, 1);
  assert.equal((await buildCatalog({ root })).registry.packs.length, 1);
});

test('V2 discovery and independent verification ignore author scan claims and upload consent', async (t) => {
  const { root, release, run, github, downloader, vt, requests } = await fixture(t, {
    body: consentMarker + '\n<!-- bepack-scan-v2 deliberately malformed -->',
  });
  assert.equal((await run()).new_versions.length, 1);
  const source = JSON.parse(await readFile(path.join(root, 'sources/github.repo-1122.json')));
  const record = JSON.parse(await readFile(path.join(root, 'releases/github.repo-1122/1.2.3.json')));
  const independent = await verifyReleaseV2({ source, github, downloader, vt, releaseId: String(release.id), now, requireV2Topic: true });
  assert.deepEqual(independent, record);
  assert.deepEqual(requests, []);
});

test('GitHub topic search paginates IDs and rejects incomplete responses', async () => {
  const client = new GitHubClient();
  const calls = [];
  client.request = async (route) => {
    const parsed = new URL('https://api.github.com' + route);
    assert.equal(parsed.searchParams.get('q'), 'topic:bepack-v2 is:public');
    const page = parsed.searchParams.get('page');
    calls.push(page);
    return { headers: page === '1' ? { link: '<https://other.invalid/>; rel="next"' } : {},
      bytes: Buffer.from(JSON.stringify({ incomplete_results: false, total_count: 2, items: [{ id: Number(page) }] })) };
  };
  assert.deepEqual(await client.searchV2Repositories(), ['1', '2']);
  assert.deepEqual(calls, ['1', '2']);
  client.request = async () => ({ headers: {}, bytes: Buffer.from('{"incomplete_results":true,"total_count":1,"items":[]}') });
  await assert.rejects(client.searchV2Repositories(), /incomplete/);
});


test('VirusTotal uploads exact consented bytes once and waits for a verified file report', async (t) => {
  const { root } = await fixture(t);
  const file = path.join(root, 'sample');
  const bytes = Buffer.from('public fixture bytes');
  const hash = sha256(bytes);
  await writeFile(file, bytes);
  let response = null;
  let uploads = 0;
  const vt = new VirusTotalClient({ apiKey: 'fixture-key', clock: () => now, downloader: { async fetchBytes(url, options) {
    assert.equal(options.headers['x-apikey'], 'fixture-key');
    if (url.endsWith('/files/' + hash)) {
      if (!response) throw new RegistryError(codes.DOWNLOAD, 'not found', { details: { status: 404 } });
      return { bytes: Buffer.from(JSON.stringify(response)) };
    }
    assert.equal(url, 'https://www.virustotal.com/api/v3/files');
    assert.equal(options.method, 'POST');
    assert.equal(options.maxRedirects, 0);
    const chunks = [];
    for await (const chunk of options.body) chunks.push(chunk);
    const body = Buffer.concat(chunks);
    assert.equal(body.length, Number(options.headers['content-length']));
    const boundary = options.headers['content-type'].split('boundary=')[1];
    const start = body.indexOf('\r\n\r\n') + 4;
    assert.deepEqual(body.subarray(start, body.length - Buffer.byteLength('\r\n--' + boundary + '--\r\n')), bytes);
    uploads++;
    return { bytes: Buffer.from('{"data":{"type":"analysis","id":"test_1"}}') };
  } } });
  const pending = { code: codes.SCAN_PENDING };
  await assert.rejects(vt.getCentralFileReport(hash, bytes.length), pending);
  assert.equal(uploads, 0);
  await assert.rejects(vt.getCentralFileReport(hash, bytes.length, { file: () => file }), pending);
  await assert.rejects(vt.getCentralFileReport(hash, bytes.length, { file: () => file }), pending);
  assert.equal(uploads, 1);
  response = makeVtPayload(hash, bytes.length, { now });
  response.data.attributes.last_analysis_stats.suspicious = 1;
  await assert.rejects(vt.getCentralFileReport(hash, bytes.length), { code: codes.SCAN_FAILED });
  response = makeVtPayload(hash, bytes.length, { now });
  const report = await vt.getCentralFileReport(hash, bytes.length);
  assert.equal(report.analysis_id, 'file-report:' + hash);
  assert.equal(report.size, bytes.length);
  await assert.rejects(vt.getCentralFileReport(hash, bytes.length + 1), { code: codes.SCAN_FAILED });
});

test('known V2 repositories only withdraw on confirmed unavailability, not malformed listings', async (t) => {
  const { github, run, root } = await fixture(t);
  assert.equal((await run()).new_versions.length, 1);
  github.listReleases = async () => [{ tag_name: tag }];
  assert.equal((await run()).unavailable.length, 0);
  github.getRepository = async () => ({ ...repository, private: true });
  assert.equal((await run()).unavailable.length, 1);
  const catalog = await buildCatalog({ root });
  assert.equal(catalog.registry.packs[0].latest, null);
});


test('legacy V2 scan evidence remains readable and untouched on a no-key resync', async (t) => {
  const { root, run, digest } = await fixture(t);
  assert.equal((await run()).new_versions.length, 1);
  const source = JSON.parse(await readFile(path.join(root, 'sources/github.repo-1122.json')));
  const file = path.join(root, 'releases/github.repo-1122/1.2.3.json');
  const record = JSON.parse(await readFile(file));
  const context = { source, packId: record.pack_id, version: record.version };
  const evidence = [{ sha256: digest, analysis_id: 'file-report:' + digest, analyzed_at: now.toISOString(), malicious: 0, suspicious: 0 }];
  const fabricated = { ...record, evidence };
  assert.throws(() => validateReleaseRecord(fabricated, context), /validation failed/);
  const timestamped = structuredClone(record);
  timestamped.verification.scan_checked_at = now.toISOString();
  assert.throws(() => validateReleaseRecord(timestamped, context), /validation failed/);
  const unstated = structuredClone(record);
  delete unstated.verification.scan_status;
  assert.throws(() => validateReleaseRecord(unstated, context), /validation failed/);
  const legacy = { ...record, evidence, verification: { ...unstated.verification, scan_checked_at: now.toISOString() } };
  const written = JSON.stringify(legacy);
  await writeFile(file, written);
  assert.equal((await run({ vt: null })).unchanged.length, 1);
  assert.equal((await buildCatalog({ root })).registry.packs[0].latest, '1.2.3');
  assert.equal(await readFile(file, 'utf8'), written);
});
