import { writeFile } from 'node:fs/promises';
import path from 'node:path';
import { PNG } from 'pngjs';
import { inflateSync } from 'node:zlib';
import { createHash } from 'node:crypto';
import { LIMITS } from './constants.mjs';
import { RegistryError, codes } from './errors.mjs';
import { caseFold, safePackId, safeRelative, sha256Hex } from './paths.mjs';
import { parseSemver } from './semver.mjs';
import { parseStrictJSON } from './strict-json.mjs';
import { assertPublicHttpsUrl } from './url-safety.mjs';
import { Issues, checkLicense } from './validate-common.mjs';
import { inspectZip, readEntry, closeZip } from './zip.mjs';

const TYPES = new Set(['resource-pack', 'behavior-pack', 'world', 'world-template', 'native-mod', 'shader-pack']);
const BINARY = /\.(?:exe|dll|sys|com|scr|ocx|cpl|msi|bat|cmd|ps1|vbs|vbe|wsf|hta|lnk|jar|so|dylib)$/iu;
const DEVICE = /^(?:con|prn|aux|nul|conin\$|conout\$|(?:com|lpt)[0-9¹²³])$/iu;
const PROTECTED_ROOTS = new Set('data installers bedrock_runtime_data appxmetadata uap.assets uap.win10.assets logs bootstrapstorage premium_cache appxmanifest.xml appxblockmap.xml appxsignature.p7x [content_types].xml microsoftgame.config xboxservices.config in-app-purchase.xml layout.xml largelogo.png logo.png smalllogo.png storelogo.png mcsplashscreen.png minecrafticon.ico frtest-report.json preloaderconfig.json tooth_lock.json'.split(' '));
const PROTECTED_NAMES = new Set('bootstrapstorage premium_cache version.json launcher.json servers.json whitelist.json permissions.json allowlist.json options.txt'.split(' '));

function requireValid(condition, message) {
  if (!condition) throw new RegistryError(codes.RELEASE, message, { exitCode: 2 });
}

function validatePackIcon(bytes) {
  const message = 'Invalid V2 package icon: expected a static PNG';
  requireValid(bytes?.length >= 45 && bytes.subarray(0, 8).equals(Buffer.from('89504e470d0a1a0a', 'hex'))
    && bytes.readUInt32BE(8) === 13 && bytes.toString('ascii', 12, 16) === 'IHDR', message);
  const width = bytes.readUInt32BE(16), height = bytes.readUInt32BE(20);
  requireValid(width > 0 && height > 0 && width * height <= 16_777_216, message);
  const imageData = [];
  for (let offset = 8; offset + 12 <= bytes.length;) {
    const size = bytes.readUInt32BE(offset);
    const type = bytes.toString('ascii', offset + 4, offset + 8);
    const dataStart = offset + 8;
    offset += size + 12;
    requireValid(offset <= bytes.length && type !== 'acTL', message);
    if (type === 'IDAT') imageData.push(bytes.subarray(dataStart, dataStart + size));
    if (type === 'IEND') {
      requireValid(size === 0 && offset === bytes.length, message);
      try {
        // pngjs does not bound its synchronous inflate for interlaced PNGs.
        inflateSync(Buffer.concat(imageData), { maxOutputLength: width * height * 8 + height * 7 });
        PNG.sync.read(bytes);
      } catch { requireValid(false, message); }
      return;
    }
  }
  requireValid(false, message);
}

function keys(value, required, optional = []) {
  return value && typeof value === 'object' && !Array.isArray(value)
    && required.every((key) => Object.hasOwn(value, key))
    && Object.keys(value).every((key) => required.includes(key) || optional.includes(key));
}

function portable(name) {
  return safeRelative(name) && name.split('/').every((part) => !DEVICE.test(part.split('.')[0].trimEnd()));
}

function overrideAllowed(name) {
  if (!portable(name)) return false;
  const segments = name.toLowerCase().split('/');
  const root = segments[0];
  if (PROTECTED_ROOTS.has(root) || /^layout_.*\.xml$/u.test(root)) return false;
  if (segments.length === 1 && (/^minecraft\.windows\.exe\./u.test(root) || /\.(?:exe|dll|pri|winmd|appx|appxbundle|msix|msixbundle|msixvc)$/u.test(root))) return false;
  return segments.every((part) => !part.startsWith('.') && !PROTECTED_NAMES.has(part)
    && !/(?:^|[^a-z0-9])(?:account|credential|token|password|secret|xboxlive|profile|host|copper|session|cookie|keystore|auth(?:entication|orization)?(?:$|[^a-z0-9]))/u.test(part)
    && !/accesstoken|refreshtoken|idtoken|apikey|clientsecret|xboxauth|\.(?:pem|key|pfx|p12|kdbx)$/u.test(part));
}

async function withZip(file, fn) {
  const zip = await inspectZip(file);
  try {
    const files = new Map();
    for (const entry of zip.entries) {
      requireValid(portable(entry.directory ? entry.name.slice(0, -1) : entry.name), 'Nonportable ZIP path');
      if (!entry.directory) files.set(entry.name, entry);
    }
    return await fn(zip, files);
  } finally {
    await closeZip(zip);
  }
}

async function readJSON(zip, files, name) {
  requireValid(files.has(name), 'Required JSON is absent: ' + name);
  const { bytes } = await readEntry(zip, files.get(name), { capture: true, maxCapture: LIMITS.manifestBytes });
  try {
    return parseStrictJSON(bytes, { maxBytes: LIMITS.manifestBytes });
  } catch {
    requireValid(false, 'Invalid strict JSON: ' + name);
  }
}

const UUID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/iu;
function bedrockVersion(value) {
  return Array.isArray(value) && value.length === 3 && value.every((part) => Number.isSafeInteger(part) && part >= 0);
}

async function checkResource(zip, files, prefix, type) {
  const key = (name) => prefix ? prefix + '/' + name : name;
  if (type === 'shader-pack') {
    requireValid([...files].some(([name, entry]) => name.startsWith(key('shaders/')) && entry.uncompressedSize > 0), 'Shader ZIP requires shaders/');
    return;
  }
  if (type === 'world' || type === 'world-template') {
    requireValid(files.get(key('level.dat'))?.uncompressedSize > 0 && [...files.keys()].some((name) => name.startsWith(key('db/'))), 'World is missing level.dat or db files');
    if (type === 'world') return;
  }
  const manifest = await readJSON(zip, files, key('manifest.json'));
  if (type === 'native-mod') {
    requireValid(['native', 'preload-native'].includes(manifest?.type)
      && (manifest?.platform === 'client' || (prefix.startsWith('payload/') && manifest?.platform === undefined))
      && portable(manifest?.entry) && /\.dll$/iu.test(manifest.entry) && files.has(key(manifest.entry)), 'Invalid LeviLamina client mod manifest');
    const { bytes } = await readEntry(zip, files.get(key(manifest.entry)), { capturePrefix: 64 * 1024 });
    const pe = bytes?.length >= 64 ? bytes.readUInt32LE(0x3c) : -1;
    requireValid(pe >= 0 && pe + 24 <= bytes.length && bytes.readUInt16LE(0) === 0x5a4d
      && bytes.readUInt32LE(pe) === 0x4550 && bytes.readUInt16LE(pe + 4) === 0x8664
      && (bytes.readUInt16LE(pe + 22) & 0x2000) !== 0, 'Native mod entry must be a Windows x64 DLL');
    return;
  }
  const expected = { 'resource-pack': ['resources'], 'behavior-pack': ['data', 'script'], 'world-template': ['world_template'] }[type];
  requireValid(typeof manifest?.header?.uuid === 'string' && UUID.test(manifest.header.uuid) && bedrockVersion(manifest.header.version)
    && Array.isArray(manifest.modules) && manifest.modules.some((module) => expected.includes(module?.type))
    && manifest.modules.every((module) => typeof module?.uuid === 'string' && UUID.test(module.uuid) && bedrockVersion(module.version)), 'Invalid Bedrock resource manifest');
}

async function checkExternal(file, type) {
  await withZip(file, async (zip, files) => {
    const roots = new Set(zip.entries.map(({ name }) => name.split('/')[0]));
    const hasRoot = type === 'shader-pack' ? roots.has('shaders') : files.has('manifest.json');
    requireValid(hasRoot || roots.size === 1, 'External ZIP must contain one resource');
    await checkResource(zip, files, hasRoot ? '' : [...roots][0], type);
    for (const entry of files.values()) await readEntry(zip, entry);
  });
}

/// 图标随记录一起入库的上限。超过上限只记录摘要，不内联字节。
const MAX_INLINE_ICON = 256 * 1024;

export async function verifyWindowsPackage(file, { downloader, work, repository, historicalRepository = null }) {
  return withZip(file, async (zip, files) => {
    let icon = null;
    requireValid(!zip.entries.some(entry => entry.name.startsWith('pack_icon.png/')), 'Package icon must be a regular file');
    const manifest = await readJSON(zip, files, 'bepack.json');
    requireValid(keys(manifest, ['schema_version', 'id', 'name', 'description', 'author', 'version', 'license', 'repository', 'mode', 'target', 'game_version', 'resources'], ['loader', 'license_file', 'overrides'])
      && manifest.schema_version === 2 && manifest.mode === 'standard' && manifest.target === 'windows', 'Expected a V2 Windows standard manifest');
    requireValid(safePackId(manifest.id) && parseSemver(manifest.version) && manifest.version.length <= 128
      && typeof manifest.name === 'string' && manifest.name.trim() && [...manifest.name].length <= 128
      && typeof manifest.description === 'string' && [...manifest.description].length <= 10000
      && typeof manifest.game_version === 'string' && /^[0-9]+(?:\.[0-9]+){2,3}$/u.test(manifest.game_version)
      && keys(manifest.author, ['name'], ['url', 'email']) && typeof manifest.author.name === 'string' && manifest.author.name.trim() && manifest.author.name.length <= 128
      && (!Object.hasOwn(manifest.author, 'email') || (typeof manifest.author.email === 'string' && manifest.author.email.length <= 254)), 'Invalid V2 pack metadata');
    if (Object.hasOwn(manifest.author, 'url')) {
      requireValid(typeof manifest.author.url === 'string', 'Invalid author URL');
      assertPublicHttpsUrl(manifest.author.url);
    }
    requireValid(typeof manifest.repository === 'string' && [repository, historicalRepository].filter(Boolean)
      .some((name) => manifest.repository.toLowerCase() === ('https://github.com/' + name).toLowerCase()), 'The manifest repository does not match GitHub');
    requireValid(!Object.hasOwn(manifest, 'loader') || (keys(manifest.loader, ['id', 'version']) && manifest.loader.id === 'levilamina'
      && typeof manifest.loader.version === 'string' && manifest.loader.version.length <= 128 && parseSemver(manifest.loader.version)), 'Unsupported Windows loader');
    const license = new Issues('license');
    checkLicense(manifest.license, 'license', license, { licenseFile: manifest.license_file });
    requireValid(typeof manifest.license === 'string' && manifest.license.length <= 256 && !license.length && (!Object.hasOwn(manifest, 'license_file') || (portable(manifest.license_file)
      && manifest.license_file.startsWith('licenses/') && files.has(manifest.license_file))), 'Invalid V2 license');
    requireValid(Array.isArray(manifest.resources) && manifest.resources.length <= 512, 'Invalid V2 resource array');
    const embeds = new Map();
    const scan = [];
    let externalBytes = 0;
    for (const [index, resource] of manifest.resources.entries()) {
      requireValid(keys(resource, ['type'], ['path', 'url', 'sha256']) && TYPES.has(resource.type)
        && (!['native-mod', 'shader-pack'].includes(resource.type) || manifest.loader), 'Unsupported V2 resource');
      if (Object.hasOwn(resource, 'path')) {
        requireValid(!Object.hasOwn(resource, 'url') && !Object.hasOwn(resource, 'sha256') && portable(resource.path)
          && /^payload\/[^/]+$/u.test(resource.path) && !embeds.has(caseFold(resource.path)), 'Invalid embedded resource path');
        embeds.set(caseFold(resource.path), resource);
        if (resource.type !== 'shader-pack') {
          await checkResource(zip, files, resource.path, resource.type);
          continue;
        }
        requireValid(/\.zip$/iu.test(resource.path) && files.has(resource.path), 'Embedded shader ZIP is missing');
        const result = await readEntry(zip, files.get(resource.path), { capture: true, maxCapture: LIMITS.downloadedAssetBytes / 8 });
        const shaderFile = path.join(work, 'shader-' + index);
        await writeFile(shaderFile, result.bytes);
        await checkExternal(shaderFile, resource.type);
      } else {
        requireValid(typeof resource.url === 'string' && typeof resource.sha256 === 'string' && sha256Hex(resource.sha256)
          && !['world', 'world-template'].includes(resource.type), 'Invalid V2 external resource');
        assertPublicHttpsUrl(resource.url);
        const resourceFile = path.join(work, 'external-' + index);
        const remaining = LIMITS.externalExecutableBytes - externalBytes;
        requireValid(remaining > 0, 'External V2 resources exceed the download budget');
        const downloaded = await downloader.downloadToFile(resource.url, resourceFile, { maxBytes: remaining });
        externalBytes += downloaded.size;
        requireValid(downloaded.sha256 === resource.sha256, 'External V2 resource digest differs from manifest');
        await checkExternal(resourceFile, resource.type);
        scan.push({ size: downloaded.size, sha256: downloaded.sha256, subject: 'resource/' + index });
      }
    }

    const overrides = new Map();
    const overrideList = Object.hasOwn(manifest, 'overrides') ? manifest.overrides : [];
    requireValid(Array.isArray(overrideList) && overrideList.length <= 512, 'Invalid V2 overrides');
    for (const item of overrideList) {
      requireValid(keys(item, ['target', 'path', 'sha256']) && overrideAllowed(item.target)
        && item.path === 'overrides/' + item.target && files.has(item.path) && !overrides.has(item.path)
        && typeof item.sha256 === 'string' && sha256Hex(item.sha256), 'Invalid or protected V2 override');
      overrides.set(item.path, item.sha256);
    }
    for (const [name, entry] of files) {
      const [root, child] = name.split('/');
      const resource = root === 'payload' && child ? embeds.get(caseFold(root + '/' + child)) : null;
      requireValid(name === 'bepack.json' || name === 'pack_icon.png' || (root === 'licenses' && child) || overrides.has(name)
        || (resource && (name === resource.path || name.startsWith(resource.path + '/'))), 'Undeclared V2 package file: ' + name);
      if (name === 'pack_icon.png') {
        const maximum = 4 * 1024 * 1024;
        requireValid(entry.uncompressedSize <= maximum, 'V2 package icon exceeds 4 MiB');
        const { bytes } = await readEntry(zip, entry, { capture: true, maxCapture: maximum });
        validatePackIcon(bytes);
        icon = {
          sha256: createHash('sha256').update(bytes).digest('hex'),
          size: bytes.length,
          ...(bytes.length <= MAX_INLINE_ICON ? { data: bytes.toString('base64') } : {}),
        };
        continue;
      }
      const result = await readEntry(zip, entry, { capturePrefix: 4 });
      if (overrides.has(name)) requireValid(result.sha256 === overrides.get(name), 'V2 override digest mismatch');
      const head = result.bytes ?? Buffer.alloc(0);
      if (resource?.type === 'native-mod' || BINARY.test(name) || head.subarray(0, 2).equals(Buffer.from('MZ'))
        || head.equals(Buffer.from([0x7f, 0x45, 0x4c, 0x46]))) {
        scan.push({ size: result.size, sha256: result.sha256, subject: name });
      }
    }
    return { manifest, scan, icon };
  });
}
