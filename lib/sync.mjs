import { mkdir, rm, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { canonicalJSON } from './strict-json.mjs';
import { classifyReleaseChange, loadReleases, loadWithdrawals } from './records.mjs';
import { loadSources, validateSource, verifySourceProof } from './source.mjs';
import { assertPublicRepository, POSITIVE_ID, v2PackId, verifyReleaseV2, windowsTagVersion } from './release-v2.mjs';
import { verifyRelease } from './release-verify.mjs';
import { parseSemver } from './semver.mjs';
import { RegistryError, codes } from './errors.mjs';
import { LIMITS } from './constants.mjs';

const PENDING_CODES = new Set([codes.NETWORK, codes.DOWNLOAD, codes.SCAN_PENDING, codes.CONFIG]);

function releasePath(root, packId, version) {
  return path.join(root, 'releases', packId, `${version}.json`);
}

function withdrawalPath(root, packId, version) {
  return path.join(root, 'withdrawals', packId, `${version}.json`);
}

function tagVersion(tag) {
  if (typeof tag !== 'string' || !tag.startsWith('v')) return null;
  return parseSemver(tag.slice(1));
}

function summarizeError(error) {
  return { code: error?.code ?? 'INTERNAL', message: error?.message ?? String(error) };
}

async function writeJSON(file, value, dryRun, flag = 'w') {
  if (dryRun) return;
  await mkdir(path.dirname(file), { recursive: true });
  await writeFile(file, canonicalJSON(value), { flag });
}

/**
 * Re-fetch and verify registered releases. This deliberately trusts only the
 * source record and numeric repository id; tag/Release ids from a webhook are
 * hints and are matched against the live GitHub API here.
 */
export async function syncReleaseSet({
  github, downloader, vt = null, root = process.cwd(), repositoryId = null, tag = null, releaseId = null,
  now = new Date(), dryRun = false, logger = () => {},
  publicGithub = github, discoverV2 = false, v1Only = false,
} = {}) {
  if (!github || !downloader) throw new TypeError('github and downloader are required');
  const sources = await loadSources(root);
  const releaseMap = await loadReleases(root, sources);
  const releases = [...releaseMap.values()].flat();
  const withdrawalMap = await loadWithdrawals(root, releaseMap);
  const existing = new Map(releases.map((record) => [`${record.pack_id}@${record.version}`, record]));
  const withdrawalByVersion = new Map(withdrawalMap);

  const summary = {
    fetched_at: now.toISOString(), repositories: 0, new_versions: [], unchanged: [],
    quarantined: [], unavailable: [], pending: [], failed: [], discovery_error: null,
  };
  const selected = sources.filter((source) => (!v1Only || source.schema_version === 1)
    && (repositoryId === null ? source.enabled : source.repository.id === repositoryId));
  const first = new Set();
  const registeredThisRun = new Set();
  const knownIds = new Set(sources.map((source) => source.repository.id));
  const knownPackIds = new Set(sources.map((source) => source.pack_id));
  if (repositoryId !== null && selected.length === 0 && !v1Only && !knownIds.has(repositoryId)) {
    if (!POSITIVE_ID.test(repositoryId)) throw new TypeError('Invalid numeric repository ID');
  }
  let candidateIds = repositoryId !== null && !v1Only && !knownIds.has(repositoryId) ? [repositoryId] : [];
  if (discoverV2 && !v1Only && repositoryId === null) {
    try { candidateIds = await publicGithub.searchV2Repositories(); } catch (error) {
      summary.discovery_error = summarizeError(error);
    }
  }
  for (const id of new Set(candidateIds)) {
    if (knownIds.has(id)) continue;
    try {
      if (!POSITIVE_ID.test(id)) throw new Error('Invalid discovery repository ID');
      if (knownPackIds.has(v2PackId(id))) throw new Error('The derived V2 catalog identity is reserved');
      const repository = await publicGithub.getRepository(id);
      assertPublicRepository(repository, id);
      if (!Array.isArray(repository.topics) || !repository.topics.includes('bepack-v2')) {
        if (repositoryId !== null) throw new Error('Public repository has no bepack-v2 topic');
        continue;
      }
      const source = validateSource({ schema_version: 2, pack_id: v2PackId(id), enabled: true,
        repository: { id, full_name: repository.full_name, owner_id: String(repository.owner?.id) } });
      first.add(source);
      selected.push(source);
    } catch (error) {
      summary.failed.push({ pack_id: v2PackId(id), stage: 'discover', ...summarizeError(error) });
    }
  }
  summary.repositories = selected.length;

  for (const source of selected) {
    if (!source.enabled) {
      logger(`skip disabled source ${source.pack_id}`);
      continue;
    }
    const isV2 = source.schema_version === 2;
    if (!isV2 && !vt) {
      summary.pending.push({ pack_id: source.pack_id, stage: 'configure-scan', code: codes.CONFIG,
        message: 'VT_API_KEY is not configured; legacy V1 verification was deferred' });
      continue;
    }
    const sourceGithub = isV2 ? publicGithub : github;
    let remoteReleases;
    let repositoryUnavailable = false;
    try {
      const name = isV2 ? (await verifySourceProof(sourceGithub, source, { requireV2Topic: first.has(source) })).repository.full_name : source.repository.full_name;
      remoteReleases = await sourceGithub.listReleases(name);
      if (isV2) {
        if (!Array.isArray(remoteReleases) || remoteReleases.some((release) => typeof release?.draft !== 'boolean'
          || typeof release.tag_name !== 'string')) throw new Error('Malformed GitHub V2 release list');
        const { repository } = await verifySourceProof(sourceGithub, source, { requireV2Topic: first.has(source) });
        if (repository.full_name !== name) throw new Error('V2 repository name changed during release listing');
      }
    } catch (error) {
      summary.failed.push({ pack_id: source.pack_id, stage: 'list-releases', ...summarizeError(error) });
      if (!isV2 || first.has(source) || (error?.code !== codes.SOURCE && error?.status !== 404)) continue;
      // A missing release endpoint can also be a rename race. Confirm the
      // numeric repository itself is no longer public and eligible.
      try {
        await verifySourceProof(sourceGithub, source);
        continue;
      } catch (confirmation) {
        if (confirmation?.code !== codes.SOURCE && confirmation?.status !== 404) continue;
      }
      repositoryUnavailable = true;
      remoteReleases = [];
    }
    const publicReleases = remoteReleases.filter((release) => isV2 ? release.draft === false : release.draft !== true);
    const seen = new Set();
    let eventMatched = false;
    for (const release of publicReleases) {
      const version = source.schema_version === 2 ? windowsTagVersion(release.tag_name) : tagVersion(release.tag_name);
      if (!version) continue;
      if (tag !== null && release.tag_name !== tag) continue;
      if (releaseId !== null && String(release.id) !== releaseId) continue;
      eventMatched = true;
      seen.add(version.version);
      const stable = version.stable;
      if (release.prerelease !== !stable) {
        summary.failed.push({
          pack_id: source.pack_id,
          version: version.version,
          stage: 'prerelease-flag',
          code: codes.RELEASE,
          message: 'GitHub prerelease flag disagrees with SemVer',
        });
        continue;
      }
      const key = `${source.pack_id}@${version.version}`;
      const current = existing.get(key);
      logger(`verify ${source.pack_id}@${version.version}`);
      try {
        const verify = source.schema_version === 2 ? verifyReleaseV2 : verifyRelease;
        const record = await verify({
          github: sourceGithub, downloader, source, releaseId: String(release.id), now, ...(isV2 ? {} : { vt }), tag: release.tag_name,
          requireV2Topic: first.has(source), previousRecord: current,
        });
        if (current) {
          const change = classifyReleaseChange(current, record);
          if (change === 'same') {
            summary.unchanged.push({ pack_id: source.pack_id, version: version.version });
            continue;
          }
          const withdrawal = {
            schema_version: 1,
            pack_id: source.pack_id,
            version: version.version,
            state: 'quarantined',
            reason: 'Release assets changed after the immutable version record was published',
            created_at: now.toISOString(),
            advisory_url: null,
          };
          const previous = withdrawalByVersion.get(key);
          if (!previous || previous.state !== 'quarantined' || previous.reason !== withdrawal.reason) {
            await writeJSON(withdrawalPath(root, source.pack_id, version.version), withdrawal, dryRun);
            withdrawalByVersion.set(key, withdrawal);
          }
          summary.quarantined.push({ pack_id: source.pack_id, version: version.version, change });
          continue;
        }
        if (isV2 && Buffer.byteLength(canonicalJSON(record)) > LIMITS.releaseRecordBytes) {
          throw new RegistryError(codes.LIMIT, 'V2 release record exceeds its size limit');
        }
        await writeJSON(releasePath(root, source.pack_id, version.version), record, dryRun, 'wx');
        if (first.has(source) && !registeredThisRun.has(source)) {
          const sourceFile = path.join(root, 'sources', source.pack_id + '.json');
          try { await writeJSON(sourceFile, source, dryRun, 'wx'); } catch (error) {
            if (!dryRun) await rm(releasePath(root, source.pack_id, version.version), { force: true });
            throw error;
          }
          registeredThisRun.add(source);
        }
        existing.set(key, record);
        summary.new_versions.push({ pack_id: source.pack_id, version: version.version, sha256: record.package.sha256 });
      } catch (error) {
        const item = { pack_id: source.pack_id, version: version.version, stage: 'verify', ...summarizeError(error) };
        if (PENDING_CODES.has(error?.code)) {
          summary.pending.push(item);
        } else if (current) {
          const withdrawal = {
            schema_version: 1,
            pack_id: source.pack_id,
            version: version.version,
            state: 'quarantined',
            reason: `The published release no longer verifies: ${error.code ?? 'verification failure'}`,
            created_at: now.toISOString(),
            advisory_url: null,
          };
          const previous = withdrawalByVersion.get(key);
          if (previous?.state !== 'quarantined') {
            await writeJSON(withdrawalPath(root, source.pack_id, version.version), withdrawal, dryRun);
            withdrawalByVersion.set(key, withdrawal);
          }
          summary.quarantined.push({ pack_id: source.pack_id, version: version.version, change: 'verification-failed' });
        } else {
          summary.failed.push(item);
        }
      }
    }

    if (isV2 && (tag !== null || releaseId !== null) && !eventMatched) {
      summary.failed.push({ pack_id: source.pack_id, stage: 'discover', code: codes.RELEASE, message: 'No matching public V2 Release' });
    }
    if (tag !== null || releaseId !== null) continue;
    for (const record of releases) {
      if (record.pack_id !== source.pack_id || seen.has(record.version)) continue;
      const key = `${record.pack_id}@${record.version}`;
      const previous = withdrawalByVersion.get(key);
      if (previous && previous.state !== 'active') continue;
      const withdrawal = {
        schema_version: 1,
        pack_id: record.pack_id,
        version: record.version,
        state: 'unavailable',
        reason: repositoryUnavailable ? 'The GitHub repository is no longer eligible for public verification' : 'The GitHub release is no longer publicly listed',
        created_at: now.toISOString(),
        advisory_url: null,
      };
      await writeJSON(withdrawalPath(root, record.pack_id, record.version), withdrawal, dryRun);
      withdrawalByVersion.set(key, withdrawal);
      summary.unavailable.push({ pack_id: record.pack_id, version: record.version });
    }
  }

  const v1PackIds = new Set(sources.filter((source) => source.schema_version === 1).map((source) => source.pack_id));
  summary.v1_failed = summary.failed.filter((item) => v1PackIds.has(item.pack_id)).length;
  return summary;
}
