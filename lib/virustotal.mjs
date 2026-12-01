import { RegistryError, codes } from './errors.mjs';
import { LIMITS, POLICY } from './constants.mjs';
import { createReadStream } from 'node:fs';
import { stat } from 'node:fs/promises';
import { randomUUID } from 'node:crypto';
import { Readable } from 'node:stream';

const VT_BASE = 'https://www.virustotal.com/api/v3';
const SEVEN_DAYS_MS = LIMITS.scanAgeMs;
const SIMPLE_UPLOAD_BYTES = 32 * 1000 * 1000;
const MAX_UPLOAD_BYTES = 650 * 1000 * 1000;
const MAX_RUN_UPLOAD_BYTES = 2 * 1000 * 1000 * 1000;
const MAX_RUN_SUBMISSIONS = 100;

function scanError(code, message, details = null) {
  return new RegistryError(code, message, { details, exitCode: 2 });
}

function requireSha256(value) {
  if (typeof value !== 'string' || !/^[0-9a-f]{64}$/u.test(value)) {
    throw scanError(codes.SCAN_FAILED, 'VirusTotal report has no valid SHA-256');
  }
  return value;
}

function integer(value, field) {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw scanError(codes.SCAN_FAILED, `VirusTotal report has an invalid ${field}`);
  }
  return value;
}

function getJson(response) {
  try {
    const payload = JSON.parse(response.bytes.toString('utf8'));
    if (!payload || typeof payload !== 'object') throw new Error('not an object');
    return payload;
  } catch {
    throw scanError(codes.SCAN_FAILED, 'VirusTotal returned invalid JSON');
  }
}

function statsOf(attributes, field) {
  const stats = attributes?.[field];
  if (!stats || typeof stats !== 'object') throw scanError(codes.SCAN_FAILED, `VirusTotal report has no ${field}`);
  return {
    malicious: integer(stats.malicious, 'malicious count'),
    suspicious: integer(stats.suspicious, 'suspicious count'),
    harmless: integer(stats.harmless, 'harmless count'),
    undetected: integer(stats.undetected, 'undetected count'),
    failure: integer(stats.failure ?? 0, 'failure count'),
    type_unsupported: integer(stats['type-unsupported'] ?? 0, 'type-unsupported count'),
  };
}

function countEngines(results) {
  if (!results || typeof results !== 'object') throw scanError(codes.SCAN_FAILED, 'VirusTotal report has no per-engine results');
  let clean = 0;
  let bad = 0;
  for (const result of Object.values(results)) {
    if (!result || typeof result !== 'object') continue;
    if (result.category === 'harmless' || result.category === 'undetected') clean += 1;
    if (result.category === 'malicious' || result.category === 'suspicious') bad += 1;
  }
  return { clean, bad, total: Object.keys(results).length };
}

/**
 * Query the official VirusTotal v3 API. A 404 is a pending scan, never a clean
 * result. Evidence is derived from the file report and one completed analysis,
 * not from scan-report.json's booleans.
 */
export class VirusTotalClient {
  constructor({ downloader, apiKey, baseUrl = VT_BASE, maxBytes = 8 * 1024 * 1024, clock = () => new Date() } = {}) {
    if (!downloader) throw new TypeError('downloader is required');
    if (typeof apiKey !== 'string' || !apiKey) throw new TypeError('apiKey is required');
    this.downloader = downloader;
    this.apiKey = apiKey;
    this.baseUrl = baseUrl;
    this.maxBytes = maxBytes;
    this.clock = clock;
    this.cache = new Map();
    this.centralReports = new Map();
    this.submitted = new Set();
    this.uploadBytes = 0;
  }

  async request(path) {
    try {
      return await this.downloader.fetchBytes(`${this.baseUrl}${path}`, {
        maxBytes: this.maxBytes,
        headers: { 'x-apikey': this.apiKey, accept: 'application/json' },
      });
    } catch (error) {
      const status = error?.details?.status;
      if (status === 404) throw scanError(codes.SCAN_PENDING, 'VirusTotal has not completed an analysis for this hash', { status });
      if (status === 401 || status === 403) throw scanError(codes.CONFIG, 'VirusTotal rejected the API key or quota');
      throw error;
    }
  }

  async getCentralFileReport(sha256, size, { file = null } = {}) {
    requireSha256(sha256);
    if (this.centralReports.has(sha256)) {
      const report = this.centralReports.get(sha256);
      if (report.size !== size) throw scanError(codes.SCAN_FAILED, 'Conflicting sizes for VirusTotal report');
      return report;
    }
    let stale = false;
    try {
      const payload = getJson(await this.request('/files/' + sha256));
      const data = payload.data;
      const attributes = data?.attributes;
      if (data?.type !== 'file' || data.id !== sha256 || attributes?.sha256 !== sha256
        || integer(attributes.size, 'file size') !== size) {
        throw scanError(codes.SCAN_FAILED, 'VirusTotal file report does not match verified bytes');
      }
      const stats = statsOf(attributes, 'last_analysis_stats');
      const engines = countEngines(attributes.last_analysis_results);
      if (stats.malicious || stats.suspicious || engines.bad) {
        throw scanError(codes.SCAN_FAILED, 'VirusTotal reports malicious or suspicious detections');
      }
      const date = integer(attributes.last_analysis_date, 'analysis timestamp');
      const time = date * 1000;
      const now = this.clock().valueOf();
      if (!date || time > now + 300000) throw scanError(codes.SCAN_FAILED, 'Invalid VirusTotal analysis timestamp');
      stale = now - time > SEVEN_DAYS_MS;
      if (!stale && stats.harmless + stats.undetected > 0 && engines.clean > 0) {
        // Official file report keyed directly by SHA-256, not an author claim.
        const report = { sha256, size, ...stats, engines, analyzed_at: new Date(time).toISOString(), analysis_id: 'file-report:' + sha256 };
        this.centralReports.set(sha256, report);
        return report;
      }
      if (!stale) throw scanError(codes.SCAN_PENDING, 'VirusTotal file report has no completed engine coverage');
    } catch (error) {
      if (error?.code !== codes.SCAN_PENDING || error?.details?.status !== 404) throw error;
    }
    if (file && !this.submitted.has(sha256)) {
      if (this.submitted.size >= MAX_RUN_SUBMISSIONS || (!stale && this.uploadBytes + size > MAX_RUN_UPLOAD_BYTES)) {
        throw scanError(codes.SCAN_PENDING, 'This run reached its central scan submission budget');
      }
      if (!stale && (!Number.isSafeInteger(size) || size <= 0 || size > MAX_UPLOAD_BYTES)) {
        throw scanError(codes.SCAN_PENDING, 'Verified scan subject exceeds the supported VirusTotal upload size');
      }
      // Charge an attempted request too; a failed connection may still have reached VT.
      this.submitted.add(sha256);
      if (stale) await this.submitCentralRequest(this.baseUrl + '/files/' + sha256 + '/analyse');
      else {
        this.uploadBytes += size;
        await this.uploadCentralFile(file, size);
      }
    }
    throw scanError(codes.SCAN_PENDING, stale ? 'VirusTotal analysis is stale; waiting for a fresh scan' : 'VirusTotal has no completed report for verified bytes');
  }

  async uploadCentralFile(materialize, size) {
    let url = this.baseUrl + '/files';
    if (size > SIMPLE_UPLOAD_BYTES) {
      const data = getJson(await this.request('/files/upload_url')).data;
      const target = typeof data === 'string' ? URL.parse(data) : null;
      if (!target || target.origin !== new URL(this.baseUrl).origin || target.username || target.password || target.hash) {
        throw scanError(codes.SCAN_FAILED, 'VirusTotal supplied an unexpected large upload URL');
      }
      url = target.href;
    }
    const file = await materialize();
    const metadata = await stat(file);
    if (!metadata.isFile() || metadata.size !== size) throw scanError(codes.SCAN_FAILED, 'Upload file size does not match verified bytes');
    const boundary = 'bepack-' + randomUUID();
    const prefix = Buffer.from('--' + boundary + '\r\nContent-Disposition: form-data; name="file"; filename="bepack-scan-subject"\r\nContent-Type: application/octet-stream\r\n\r\n');
    const suffix = Buffer.from('\r\n--' + boundary + '--\r\n');
    const body = Readable.from((async function* () {
      yield prefix;
      yield* createReadStream(file);
      yield suffix;
    })());
    await this.submitCentralRequest(url, { body, headers: {
      'content-type': 'multipart/form-data; boundary=' + boundary,
      'content-length': String(prefix.length + size + suffix.length),
    } });
  }

  async submitCentralRequest(url, { body = null, headers = {} } = {}) {
    const response = await this.downloader.fetchBytes(url, {
      method: 'POST', body, maxRedirects: 0, maxBytes: this.maxBytes,
      acceptStatus: (status) => status === 200 || status === 201 || status === 202,
      headers: { ...headers, 'x-apikey': this.apiKey, accept: 'application/json' },
    });
    const data = getJson(response).data;
    if (data?.type !== 'analysis' || typeof data.id !== 'string' || !/^[A-Za-z0-9_=-]{1,512}$/u.test(data.id)) {
      throw scanError(codes.SCAN_FAILED, 'VirusTotal returned no analysis for the central submission');
    }
  }

  async getFileReport(sha256, { analysisId = null, maxAnalysisLength = 256 } = {}) {
    requireSha256(sha256);
    if (typeof analysisId !== 'string' || analysisId.length === 0 || analysisId.length > maxAnalysisLength) {
      throw scanError(codes.SCAN_FAILED, 'A VirusTotal analysis id is required for evidence');
    }
    const cacheKey = `${sha256}:${analysisId}`;
    if (this.cache.has(cacheKey)) return this.cache.get(cacheKey);

    const filePayload = getJson(await this.request(`/files/${sha256}`));
    const file = filePayload.data;
    if (!file || typeof file !== 'object' || file.type !== 'file' || file.id !== sha256) throw scanError(codes.SCAN_FAILED, 'VirusTotal file ID differs from the queried hash');
    const fileAttributes = file.attributes;
    if (!fileAttributes || typeof fileAttributes !== 'object') throw scanError(codes.SCAN_FAILED, 'VirusTotal file report has no attributes');
    if (requireSha256(fileAttributes.sha256) !== sha256) throw scanError(codes.SCAN_FAILED, 'VirusTotal report SHA-256 differs');
    const size = integer(fileAttributes.size, 'file size');
    const lastStats = statsOf(fileAttributes, 'last_analysis_stats');
    const lastEngines = countEngines(fileAttributes.last_analysis_results);

    const analysisPayload = getJson(await this.request(`/analyses/${encodeURIComponent(analysisId)}`));
    const analysis = analysisPayload.data;
    if (!analysis || typeof analysis !== 'object' || analysis.type !== 'analysis' || analysis.id !== analysisId) {
      throw scanError(codes.SCAN_FAILED, 'VirusTotal analysis response does not match the requested id');
    }
    // Official analyses-object item relationship returns the analysed File/URL.
    // Fetch it separately: a claimed relationship inside an author report is not evidence.
    const itemPayload = getJson(await this.request(`/analyses/${encodeURIComponent(analysisId)}/item`));
    const item = itemPayload.data;
    if (!item || item.type !== 'file' || item.id !== sha256
      || (item.attributes?.sha256 !== undefined && item.attributes.sha256 !== sha256)
      || (item.attributes?.size !== undefined && item.attributes.size !== size)) {
      throw scanError(codes.SCAN_FAILED, 'VirusTotal analysis item does not belong to the queried file');
    }
    const fileInfo = analysisPayload.meta?.file_info;
    if (fileInfo && (fileInfo.sha256 !== sha256 || (fileInfo.size !== undefined && fileInfo.size !== size))) {
      throw scanError(codes.SCAN_FAILED, 'VirusTotal optional meta.file_info conflicts with the queried file');
    }
    const attributes = analysis.attributes;
    if (!attributes || typeof attributes !== 'object') throw scanError(codes.SCAN_FAILED, 'VirusTotal analysis has no attributes');
    if (attributes.status !== 'completed') throw scanError(codes.SCAN_PENDING, 'VirusTotal analysis is not completed');
    const analysisStats = statsOf(attributes, 'stats');
    const analysisEngines = countEngines(attributes.results);

    const malicious = Math.max(lastStats.malicious, analysisStats.malicious);
    const suspicious = Math.max(lastStats.suspicious, analysisStats.suspicious);
    const harmless = Math.max(lastStats.harmless, analysisStats.harmless);
    const undetected = Math.max(lastStats.undetected, analysisStats.undetected);
    const badEngines = Math.max(lastEngines.bad, analysisEngines.bad);
    const cleanEngines = Math.max(lastEngines.clean, analysisEngines.clean);
    if (malicious > 0 || suspicious > 0 || badEngines > 0) {
      throw scanError(codes.SCAN_FAILED, 'VirusTotal reports malicious or suspicious detections', { malicious, suspicious, badEngines });
    }
    if (analysisStats.harmless + analysisStats.undetected < 1 || analysisEngines.clean < 1 || harmless + undetected < 1 || cleanEngines < 1) {
      throw scanError(codes.SCAN_FAILED, 'VirusTotal has no harmless or undetected engine result', { harmless, undetected, cleanEngines });
    }

    const analyzedAtSeconds = attributes.date;
    if (!Number.isSafeInteger(analyzedAtSeconds) || analyzedAtSeconds <= 0) throw scanError(codes.SCAN_FAILED, 'VirusTotal analysis has no timestamp');
    const analyzedAt = new Date(analyzedAtSeconds * 1000);
    const now = this.clock();
    if (analyzedAt.getTime() > now.getTime() + 5 * 60 * 1000) throw scanError(codes.SCAN_FAILED, 'VirusTotal analysis timestamp is in the future');
    if (now.getTime() - analyzedAt.getTime() > SEVEN_DAYS_MS) throw scanError(codes.SCAN_PENDING, 'VirusTotal analysis is older than seven days');

    const report = {
      sha256,
      size,
      malicious,
      suspicious,
      harmless,
      undetected,
      failure: Math.max(lastStats.failure, analysisStats.failure),
      type_unsupported: Math.max(lastStats.type_unsupported, analysisStats.type_unsupported),
      analyzed_at: analyzedAt.toISOString(),
      analysis_id: String(analysis.id),
      policy: POLICY,
      engines: { clean: cleanEngines, bad: badEngines, total: Math.max(lastEngines.total, analysisEngines.total) },
    };
    this.cache.set(cacheKey, report);
    return report;
  }
}

export function scanEvidence(report) {
  return {
    sha256: report.sha256,
    analysis_id: report.analysis_id,
    analyzed_at: report.analyzed_at,
    malicious: report.malicious,
    suspicious: report.suspicious,
  };
}
