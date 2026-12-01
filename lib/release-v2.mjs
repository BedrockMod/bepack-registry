import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { COMMIT_PATTERN, LIMITS, VERIFICATION_TOOL } from './constants.mjs';
import { RegistryError, codes } from './errors.mjs';
import { parseSemver } from './semver.mjs';
import { parseStrictJSON } from './strict-json.mjs';
import { sha256Hex } from './paths.mjs';
import { verifyWindowsPackage } from './package-v2.mjs';
import { scanEvidence } from './virustotal.mjs';

export const VT_UPLOAD_CONSENT = '<!-- bepack-registry-vt-upload-consent-v1 -->';
const VT_UPLOAD_CONSENT_FILE = '.github/bepack-registry-vt-consent';
const VT_UPLOAD_CONSENT_BYTES = Buffer.from('bepack-registry-vt-upload-consent-v1\n');
export const V2_POLICY = 'bepack-official-v2-windows';
export const REPOSITORY_NAME = /^[A-Za-z0-9][A-Za-z0-9-]{0,38}\/[A-Za-z0-9._-]{1,100}$/u;
export const POSITIVE_ID = /^[1-9][0-9]{0,19}$/u;
export const v2PackId = (id) => 'github.repo-' + id;

export function windowsTagVersion(tag) {
  return typeof tag === 'string' && tag.startsWith('v') && tag.endsWith('-windows')
    ? parseSemver(tag.slice(1, -'-windows'.length)) : null;
}

function check(condition, message, code = codes.RELEASE) {
  if (!condition) throw new RegistryError(code, message, { exitCode: 2 });
}

export function assertPublicRepository(repository, id) {
  check(typeof id === 'string' && POSITIVE_ID.test(id) && Number.isSafeInteger(repository?.id) && String(repository.id) === id
    && Number.isSafeInteger(repository.owner?.id) && repository.owner.id > 0 && repository.private === false
    && repository.archived === false && repository.disabled === false && typeof repository.full_name === 'string' && REPOSITORY_NAME.test(repository.full_name),
  'Repository is not an eligible public GitHub repository', codes.SOURCE);
}

export function scanAnalysisIds(body, expected) {
  check(typeof body === 'string' && Buffer.byteLength(body) <= 128 * 1024, 'Invalid V2 Release body', codes.SCAN_FAILED);
  const blocks = [...body.matchAll(/<!-- bepack-scan-v2 ([\s\S]*?) -->/gu)];
  check(blocks.length === 1 && body.match(/<!-- bepack-scan-v2\b/gu)?.length === 1,
    'Release requires exactly one V2 scan evidence block', codes.SCAN_FAILED);
  let value;
  try { value = parseStrictJSON(Buffer.from(blocks[0][1]), { maxBytes: 128 * 1024 }); } catch {
    check(false, 'V2 scan evidence is not strict JSON', codes.SCAN_FAILED);
  }
  check(value?.schema_version === 2 && Object.keys(value).length === 2 && Array.isArray(value.entries)
    && value.entries.length === expected.size, 'V2 scan evidence must exactly cover verified bytes', codes.SCAN_FAILED);
  const analyses = new Map();
  for (const entry of value.entries) {
    check(entry && Object.keys(entry).length === 2 && typeof entry.sha256 === 'string'
      && expected.has(entry.sha256) && !analyses.has(entry.sha256)
      && typeof entry.analysis_id === 'string' && /^[A-Za-z0-9_=-]{1,512}$/u.test(entry.analysis_id),
    'Invalid, unexpected or duplicate V2 scan evidence', codes.SCAN_FAILED);
    analyses.set(entry.sha256, entry.analysis_id);
  }
  return analyses;
}

function snapshot(release, assets) {
  return JSON.stringify([release.id, release.tag_name, release.draft, release.prerelease, release.immutable,
    release.published_at, release.html_url, release.body, assets.map((asset) => [asset.id, asset.state,
      asset.name, asset.size, asset.digest, asset.browser_download_url])]);
}

export async function verifyReleaseV2({ github, downloader, vt, source, releaseId, tag: expectedTag, now = new Date(),
  requireV2Topic = false, allowV2Upload = false, previousRecord = null }) {
  const id = source.repository.id;
  const repository = await github.getRepository(id);
  assertPublicRepository(repository, id);
  const name = repository.full_name;
  check(source.enabled && source.schema_version === 2 && source.pack_id === v2PackId(id)
    && String(repository.owner?.id) === source.repository.owner_id,
  'V2 source binding changed or is disabled', codes.SOURCE);
  if (requireV2Topic) check(name === source.repository.full_name && Array.isArray(repository.topics)
    && repository.topics.includes('bepack-v2'), 'First source no longer has the bepack-v2 topic', codes.SOURCE);
  const release = await github.getRelease(name, releaseId);
  const tag = release.tag_name;
  const parsed = windowsTagVersion(tag);
  const releaseUrl = 'https://github.com/' + name + '/releases/tag/' + tag;
  check(Number.isSafeInteger(release.id) && String(release.id) === releaseId && POSITIVE_ID.test(releaseId) && (!expectedTag || expectedTag === tag)
    && release.draft === false && release.immutable === true && parsed && release.prerelease === !parsed.stable
    && release.html_url === releaseUrl && typeof release.published_at === 'string'
    && Number.isFinite(Date.parse(release.published_at)) && Date.parse(release.published_at) <= now.valueOf() + 300000,
  'V2 Release metadata does not match an immutable published Windows standard release');
  const commit = await github.getTagCommit(name, tag);
  check(typeof commit === 'string' && COMMIT_PATTERN.test(commit), 'Invalid V2 Tag commit');
  const assets = await github.listReleaseAssets(name, releaseId);
  check(assets.length === 1, 'V2 Release requires exactly one .bepack asset');
  const [asset] = assets;
  const downloadURL = 'https://github.com/' + name + '/releases/download/' + tag + '/' + asset.name;
  check(typeof asset.name === 'string' && /^[a-zA-Z0-9.-]{1,255}\.bepack$/u.test(asset.name) && asset.name.length <= 255
    && asset.state === 'uploaded' && Number.isSafeInteger(asset.id) && POSITIVE_ID.test(String(asset.id)) && Number.isSafeInteger(asset.size)
    && asset.size > 0 && asset.size <= LIMITS.packageBytes && asset.browser_download_url === downloadURL,
  'Invalid V2 Release asset metadata');

  const work = await mkdtemp(path.join(os.tmpdir(), 'bepack-registry-v2-'));
  try {
    const file = path.join(work, 'package.bepack');
    const download = await downloader.downloadToFile(downloadURL, file, { maxBytes: asset.size });
    check(download.size === asset.size && sha256Hex(download.sha256)
      && (asset.digest == null || asset.digest === 'sha256:' + download.sha256), 'V2 package bytes differ from GitHub metadata', codes.ASSET_CHANGED);
    const { manifest, scan, scanFiles } = await verifyWindowsPackage(file, { downloader, work, repository: name,
      historicalRepository: previousRecord?.repository.full_name ?? null });
    check(manifest.version === parsed.version && asset.name === manifest.id + '-' + manifest.version + '-windows.bepack',
      'V2 manifest, Release Tag and asset name disagree');
    const subjects = [{ size: download.size, sha256: download.sha256, subject: 'package' }, ...scan];
    const byHash = new Map();
    for (const subject of subjects) {
      check(!byHash.has(subject.sha256) || byHash.get(subject.sha256).size === subject.size, 'Conflicting sizes for a V2 scan digest');
      byHash.set(subject.sha256, subject);
    }
    check(subjects.length <= 2048, 'V2 release exceeds its scan subject limit', codes.LIMIT);
    const body = release.body ?? '';
    check(typeof body === 'string' && Buffer.byteLength(body) <= 128 * 1024, 'Invalid V2 Release body');
    const analyses = /<!-- bepack-scan-v2\b/u.test(body) ? scanAnalysisIds(body, byHash) : null;
    const consentMarker = body.split(/\r?\n/u).includes(VT_UPLOAD_CONSENT)
      && [...body.matchAll(/bepack-registry-vt-upload-consent-v1/gu)].length === 1;
    let consent = false;
    if (!analyses && allowV2Upload && consentMarker) {
      try {
        const bytes = await github.getFile(name, VT_UPLOAD_CONSENT_FILE, commit);
        consent = Buffer.isBuffer(bytes) && bytes.equals(VT_UPLOAD_CONSENT_BYTES);
      } catch (error) {
        if (error?.status !== 404) throw error;
      }
    }
    // Do not upload if the public release changed while its bytes were downloaded.
    if (!analyses && allowV2Upload && consent) {
      const currentRepo = await github.getRepository(id);
      assertPublicRepository(currentRepo, id);
      check(currentRepo.full_name === name && String(currentRepo.owner.id) === source.repository.owner_id
        && (!requireV2Topic || (Array.isArray(currentRepo.topics) && currentRepo.topics.includes('bepack-v2'))),
      'V2 source changed before central scanning', codes.SOURCE);
      check(snapshot(await github.getRelease(name, releaseId), await github.listReleaseAssets(name, releaseId)) === snapshot(release, assets)
        && await github.getTagCommit(name, tag) === commit, 'V2 Release changed before central scanning', codes.ASSET_CHANGED);
    }
    scanFiles.set(download.sha256, async () => file);
    check(vt, 'VirusTotal client is not configured', codes.CONFIG);
    const evidence = [];
    let pending = null;
    for (const digest of [...byHash.keys()].sort()) {
      const analysisId = analyses?.get(digest) ?? 'file-report:' + digest;
      let report;
      try {
        report = analyses ? await vt.getFileReport(digest, { analysisId, maxAnalysisLength: 512 })
          : await vt.getCentralFileReport(digest, byHash.get(digest).size, { file: allowV2Upload && consent ? scanFiles.get(digest) : null });
      } catch (error) {
        if (error?.code !== codes.SCAN_PENDING) throw error;
        pending ??= error;
        continue;
      }
      const time = Date.parse(report?.analyzed_at);
      check(report?.sha256 === digest && report.analysis_id === analysisId && report.size === byHash.get(digest).size
        && report.malicious === 0 && report.suspicious === 0 && report.engines?.clean > 0
        && Number.isFinite(time) && time <= now.valueOf() + 300000 && now.valueOf() - time <= LIMITS.scanAgeMs,
      'VirusTotal analysis does not verify V2 bytes', codes.SCAN_FAILED);
      evidence.push(scanEvidence(report));
    }
    if (pending) throw pending;
    const final = await github.getRelease(name, releaseId);
    const finalCommit = await github.getTagCommit(name, tag);
    const finalAssets = await github.listReleaseAssets(name, releaseId);
    check(finalCommit === commit && snapshot(final, finalAssets) === snapshot(release, assets),
      'V2 Release, assets or Tag moved during verification', codes.ASSET_CHANGED);
    const finalRepo = await github.getRepository(id);
    assertPublicRepository(finalRepo, id);
    check(finalRepo.full_name === name && String(finalRepo.owner?.id) === source.repository.owner_id
      && (!requireV2Topic || (Array.isArray(finalRepo.topics) && finalRepo.topics.includes('bepack-v2'))),
    'V2 repository binding or discovery topic changed during verification', codes.SOURCE);
    return {
      schema_version: 2, package_schema_version: 2, pack_id: source.pack_id, manifest_id: manifest.id,
      version: parsed.version, mode: manifest.mode, name: manifest.name, description: manifest.description,
      author: manifest.author, license: manifest.license, repository: { ...source.repository, full_name: name },
      release: { id: releaseId, tag, commit, published_at: release.published_at, url: releaseUrl },
      package: { id: String(asset.id), name: asset.name, size: download.size, sha256: download.sha256, url: downloadURL },
      target: manifest.target, game_version: manifest.game_version, ...(manifest.loader ? { loader: manifest.loader } : {}),
      scan_subjects: subjects, evidence,
      verification: { tool_version: VERIFICATION_TOOL, verified_at: now.toISOString(), policy: V2_POLICY,
        scan_checked_at: evidence.map((entry) => entry.analyzed_at).sort().at(-1) },
    };
  } finally {
    await rm(work, { recursive: true, force: true });
  }
}
