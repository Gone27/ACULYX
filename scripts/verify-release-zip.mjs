import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const repoRoot = path.resolve(__dirname, '..');

const CRC_TABLE = new Uint32Array(256);
for (let n = 0; n < 256; n++) {
  let c = n;
  for (let k = 0; k < 8; k++) {
    c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
  }
  CRC_TABLE[n] = c;
}

function calculateCrc32(buf) {
  if (typeof zlib.crc32 === 'function') {
    return zlib.crc32(buf) >>> 0;
  }
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

/**
 * Reads semantic version from repository package.json
 * @returns {string}
 */
export function readRepoPackageVersion() {
  const pkgPath = path.join(repoRoot, 'package.json');
  const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
  return pkg.version;
}

const REQUIRED_NOTICE_MARKERS = [
  'Copyright 2020 The Space Grotesk Project Authors',
  'Copyright © 2017 IBM Corp.',
  'Reserved Font Name "Plex"',
  'SIL OPEN FONT LICENSE Version 1.1 - 26 February 2007',
  'PERMISSION & CONDITIONS',
  'TERMINATION',
  'DISCLAIMER',
];

/**
 * Validates that a bundled NOTICE text includes upstream font copyrights and complete OFL-1.1 text
 * @param {string} noticeText
 * @param {string} locationLabel
 * @param {string[]} errors
 */
export function validateNoticeContent(noticeText, locationLabel, errors) {
  for (const marker of REQUIRED_NOTICE_MARKERS) {
    if (!noticeText.includes(marker)) {
      errors.push(`${locationLabel} is missing required font license/attribution marker: "${marker}"`);
    }
  }
}

/**
 * Reads and parses a JSON entry inside a ZIP archive, pushing structured errors on failure
 */
function readZipJsonEntry(buf, parsedEntries, entryName, errors) {
  const entry = parsedEntries.find((e) => e.name === entryName);
  if (!entry) return null;
  try {
    return JSON.parse(extractZipEntry(buf, entry).toString('utf8'));
  } catch (err) {
    errors.push(`Failed to parse ${entryName}: ${err.message}`);
    return null;
  }
}

function verifyNoticeEntry(buf, parsedEntries, entryName, label, errors) {
  const entry = parsedEntries.find((e) => e.name === entryName);
  if (!entry) {
    errors.push(`Required font license and attribution file missing from ${label}: ${entryName}`);
    return;
  }
  const text = extractZipEntry(buf, entry).toString('utf8');
  validateNoticeContent(text, `${label}:${entryName}`, errors);
}

function isExternalOrInlineRef(ref) {
  return /^(?:https?:|data:|blob:|chrome-extension:|moz-extension:|mailto:|javascript:|\/\/|#)/i.test(ref);
}

/**
 * Resolves a local asset reference relative to a package rootPrefix inside a ZIP archive.
 * Returns null for external/inline references, or `{ zipPath, relToRoot }` (or pushes an error on traversal).
 */
function resolvePackageLocalRef(rawRef, referrerRelToRoot, rootPrefix, label, errors) {
  if (typeof rawRef !== 'string') return null;
  const trimmed = rawRef.trim();
  if (!trimmed || isExternalOrInlineRef(trimmed)) return null;
  const withoutQueryOrHash = trimmed.split(/[?#]/, 1)[0]?.trim() ?? '';
  if (!withoutQueryOrHash) return null;

  let resolvedRel;
  if (withoutQueryOrHash.startsWith('/')) {
    resolvedRel = path.posix.normalize(withoutQueryOrHash.slice(1));
  } else {
    const baseDir = path.posix.dirname(referrerRelToRoot || 'manifest.json');
    const joined = baseDir === '.' ? withoutQueryOrHash : path.posix.join(baseDir, withoutQueryOrHash);
    resolvedRel = path.posix.normalize(joined);
  }

  if (resolvedRel === '..' || resolvedRel.startsWith('../') || path.posix.isAbsolute(resolvedRel)) {
    errors.push(`${label} contains local reference escaping package root: "${rawRef}" (from ${referrerRelToRoot})`);
    return null;
  }

  const normalizedRel = resolvedRel === '.' ? '' : resolvedRel;
  if (!normalizedRel) return null;
  return {
    relToRoot: normalizedRel,
    zipPath: rootPrefix ? `${rootPrefix}${normalizedRel}` : normalizedRel,
  };
}

/**
 * Collects all declared local file paths from an MV3 extension manifest object.
 */
function collectManifestRuntimePaths(manifest) {
  const refs = [];
  const pushRef = (val, source) => {
    if (typeof val === 'string' && val.trim().length > 0) {
      refs.push({ ref: val.trim(), source });
    }
  };
  const pushIconMap = (iconField, source) => {
    if (typeof iconField === 'string') {
      pushRef(iconField, source);
    } else if (iconField && typeof iconField === 'object') {
      for (const [size, p] of Object.entries(iconField)) {
        pushRef(p, `${source}.${size}`);
      }
    }
  };

  if (manifest.background && typeof manifest.background === 'object') {
    pushRef(manifest.background.service_worker, 'manifest.json:background.service_worker');
    if (Array.isArray(manifest.background.scripts)) {
      manifest.background.scripts.forEach((s, idx) => pushRef(s, `manifest.json:background.scripts[${idx}]`));
    }
  }
  if (manifest.action && typeof manifest.action === 'object') {
    pushRef(manifest.action.default_popup, 'manifest.json:action.default_popup');
    pushIconMap(manifest.action.default_icon, 'manifest.json:action.default_icon');
  }
  if (manifest.browser_action && typeof manifest.browser_action === 'object') {
    pushRef(manifest.browser_action.default_popup, 'manifest.json:browser_action.default_popup');
    pushIconMap(manifest.browser_action.default_icon, 'manifest.json:browser_action.default_icon');
  }
  pushRef(manifest.devtools_page, 'manifest.json:devtools_page');
  if (manifest.side_panel && typeof manifest.side_panel === 'object') {
    pushRef(manifest.side_panel.default_path, 'manifest.json:side_panel.default_path');
  }
  if (manifest.sidebar_action && typeof manifest.sidebar_action === 'object') {
    pushRef(manifest.sidebar_action.default_panel, 'manifest.json:sidebar_action.default_panel');
  }
  pushRef(manifest.options_page, 'manifest.json:options_page');
  if (manifest.options_ui && typeof manifest.options_ui === 'object') {
    pushRef(manifest.options_ui.page, 'manifest.json:options_ui.page');
  }
  if (manifest.sandbox && Array.isArray(manifest.sandbox.pages)) {
    manifest.sandbox.pages.forEach((p, idx) => pushRef(p, `manifest.json:sandbox.pages[${idx}]`));
  }
  if (manifest.chrome_url_overrides && typeof manifest.chrome_url_overrides === 'object') {
    for (const [k, p] of Object.entries(manifest.chrome_url_overrides)) {
      pushRef(p, `manifest.json:chrome_url_overrides.${k}`);
    }
  }
  pushIconMap(manifest.icons, 'manifest.json:icons');

  if (Array.isArray(manifest.content_scripts)) {
    manifest.content_scripts.forEach((cs, csIdx) => {
      if (!cs || typeof cs !== 'object') return;
      if (Array.isArray(cs.js)) {
        cs.js.forEach((p, jIdx) => pushRef(p, `manifest.json:content_scripts[${csIdx}].js[${jIdx}]`));
      }
      if (Array.isArray(cs.css)) {
        cs.css.forEach((p, cIdx) => pushRef(p, `manifest.json:content_scripts[${csIdx}].css[${cIdx}]`));
      }
    });
  }

  if (Array.isArray(manifest.web_accessible_resources)) {
    manifest.web_accessible_resources.forEach((item, wIdx) => {
      if (typeof item === 'string') {
        if (!item.includes('*')) pushRef(item, `manifest.json:web_accessible_resources[${wIdx}]`);
      } else if (item && typeof item === 'object' && Array.isArray(item.resources)) {
        item.resources.forEach((p, rIdx) => {
          if (typeof p === 'string' && !p.includes('*')) {
            pushRef(p, `manifest.json:web_accessible_resources[${wIdx}].resources[${rIdx}]`);
          }
        });
      }
    });
  }

  return refs;
}

function extractHtmlLocalRefs(htmlText) {
  const refs = [];
  const patterns = [
    /<script\b[^>]*\bsrc\s*=\s*(?:"([^"]+)"|'([^']+)')/gi,
    /<link\b[^>]*\bhref\s*=\s*(?:"([^"]+)"|'([^']+)')/gi,
    /<img\b[^>]*\bsrc\s*=\s*(?:"([^"]+)"|'([^']+)')/gi,
    /<source\b[^>]*\bsrc\s*=\s*(?:"([^"]+)"|'([^']+)')/gi,
  ];
  for (const re of patterns) {
    let m;
    while ((m = re.exec(htmlText)) !== null) {
      const val = m[1] ?? m[2];
      if (val) refs.push(val);
    }
  }
  return refs;
}

function extractCssLocalRefs(cssText) {
  const refs = [];
  const re = /url\(\s*(?:"([^"]+)"|'([^']+)'|([^)"'\s]+))\s*\)/gi;
  let m;
  while ((m = re.exec(cssText)) !== null) {
    const val = m[1] ?? m[2] ?? m[3];
    if (val) refs.push(val);
  }
  return refs;
}

function extractJsLocalModuleRefs(jsText) {
  const refs = [];
  // Match ES module import/export specifiers for relative or root-relative local files without scanning arbitrary literals
  const staticRe = /(?:^|[;\n{},)\s])(?:import|export)\s*(?:[^"'`;()]*?\bfrom\s*)?["'](\.{1,2}\/[^"']+\.(?:js|mjs|css)|\/[^"']+\.(?:js|mjs|css))["']/g;
  const dynamicRe = /\bimport\(\s*["'](\.{1,2}\/[^"']+\.(?:js|mjs|css)|\/[^"']+\.(?:js|mjs|css))["']\s*\)/g;
  for (const re of [staticRe, dynamicRe]) {
    let m;
    while ((m = re.exec(jsText)) !== null) {
      if (m[1]) refs.push(m[1]);
    }
  }
  return refs;
}

/**
 * Verifies that every runtime file declared by a manifest and every transitive local reference
 * inside referenced HTML, CSS, and JS files actually exists inside the ZIP archive.
 */
function verifyManifestRuntimeClosure(buf, parsedEntries, manifest, rootPrefix, label, errors) {
  const entryMap = new Map();
  for (const entry of parsedEntries) {
    if (!entry.name.endsWith('/')) {
      entryMap.set(entry.name, entry);
    }
  }

  const queue = [];
  for (const item of collectManifestRuntimePaths(manifest)) {
    const resolved = resolvePackageLocalRef(item.ref, 'manifest.json', rootPrefix, label, errors);
    if (resolved) {
      queue.push({ ...resolved, referredBy: item.source });
    }
  }

  const visited = new Set();
  const missingReported = new Set();

  while (queue.length > 0) {
    const current = queue.shift();
    if (!current) continue;

    const entry = entryMap.get(current.zipPath);
    if (!entry) {
      const errKey = `${current.zipPath}|${current.referredBy}`;
      if (!missingReported.has(errKey)) {
        missingReported.add(errKey);
        errors.push(`${label} is missing referenced runtime file "${current.zipPath}" (referenced by ${current.referredBy})`);
      }
      continue;
    }

    if (visited.has(current.zipPath)) continue;
    visited.add(current.zipPath);

    const ext = path.posix.extname(current.relToRoot).toLowerCase();
    if (ext !== '.html' && ext !== '.htm' && ext !== '.css' && ext !== '.js' && ext !== '.mjs') {
      continue;
    }

    let content = '';
    try {
      content = extractZipEntry(buf, entry).toString('utf8');
    } catch {
      continue;
    }

    let childRefs = [];
    if (ext === '.html' || ext === '.htm') {
      childRefs = extractHtmlLocalRefs(content);
    } else if (ext === '.css') {
      childRefs = extractCssLocalRefs(content);
    } else {
      childRefs = extractJsLocalModuleRefs(content);
    }

    for (const childRef of childRefs) {
      const resolvedChild = resolvePackageLocalRef(childRef, current.relToRoot, rootPrefix, label, errors);
      if (resolvedChild && !visited.has(resolvedChild.zipPath)) {
        queue.push({ ...resolvedChild, referredBy: current.zipPath });
      }
    }
  }
}

/**
 * @typedef {'source' | 'chrome' | 'firefox' | 'full'} VerificationTarget
 */

/**
 * @typedef {Object} ZipEntry
 * @property {string} name
 * @property {number} flags
 * @property {number} compressionMethod
 * @property {number} crc32
 * @property {number} compressedSize
 * @property {number} uncompressedSize
 * @property {number} localHeaderOffset
 */

/**
 * Locates End of Central Directory (EOCD) record from end of buffer.
 */
function findEocdRecord(buf) {
  const minOffset = Math.max(0, buf.length - 65557);
  for (let pos = buf.length - 22; pos >= minOffset; pos--) {
    if (buf.readUInt32LE(pos) !== 0x06054b50) continue;
    const commentLen = buf.readUInt16LE(pos + 20);
    if (pos + 22 + commentLen !== buf.length) continue;
    return {
      offset: pos,
      entriesOnDisk: buf.readUInt16LE(pos + 8),
      totalEntries: buf.readUInt16LE(pos + 10),
      centralDirSize: buf.readUInt32LE(pos + 12),
      centralDirOffset: buf.readUInt32LE(pos + 16),
    };
  }
  return null;
}

/**
 * Parses Central Directory headers from a ZIP buffer
 * @param {Buffer} buf
 * @returns {ZipEntry[]}
 */
export function parseZipEntries(buf) {
  const eocd = findEocdRecord(buf);
  const startOffset = eocd ? eocd.centralDirOffset : 0;
  const endLimit = eocd ? eocd.offset : buf.length;
  let offset = startOffset;
  const entries = [];

  if (eocd && startOffset + eocd.centralDirSize <= endLimit) {
    while (offset + 46 <= endLimit && buf.readUInt32LE(offset) === 0x02014b50) {
      const flags = buf.readUInt16LE(offset + 8);
      const compressionMethod = buf.readUInt16LE(offset + 10);
      const crc32 = buf.readUInt32LE(offset + 16);
      const compressedSize = buf.readUInt32LE(offset + 20);
      const uncompressedSize = buf.readUInt32LE(offset + 24);
      const nameLen = buf.readUInt16LE(offset + 28);
      const extraLen = buf.readUInt16LE(offset + 30);
      const commentLen = buf.readUInt16LE(offset + 32);
      const localHeaderOffset = buf.readUInt32LE(offset + 42);
      if (offset + 46 + nameLen > endLimit) break;
      const name = buf.toString('utf8', offset + 46, offset + 46 + nameLen);

      entries.push({
        name,
        flags,
        compressionMethod,
        crc32,
        compressedSize,
        uncompressedSize,
        localHeaderOffset,
      });

      offset += 46 + nameLen + extraLen + commentLen;
    }
    return entries;
  }

  const sig = Buffer.from([0x50, 0x4b, 0x01, 0x02]); // PK\x01\x02
  offset = 0;
  while ((offset = buf.indexOf(sig, offset)) !== -1) {
    if (offset + 46 > buf.length) break;
    const flags = buf.readUInt16LE(offset + 8);
    const compressionMethod = buf.readUInt16LE(offset + 10);
    const crc32 = buf.readUInt32LE(offset + 16);
    const compressedSize = buf.readUInt32LE(offset + 20);
    const uncompressedSize = buf.readUInt32LE(offset + 24);
    const nameLen = buf.readUInt16LE(offset + 28);
    const extraLen = buf.readUInt16LE(offset + 30);
    const commentLen = buf.readUInt16LE(offset + 32);
    const localHeaderOffset = buf.readUInt32LE(offset + 42);
    const name = buf.toString('utf8', offset + 46, offset + 46 + nameLen);

    entries.push({
      name,
      flags,
      compressionMethod,
      crc32,
      compressedSize,
      uncompressedSize,
      localHeaderOffset,
    });

    offset += 46 + nameLen + extraLen + commentLen;
  }

  return entries;
}

/**
 * Decompresses and extracts a single entry's data while validating bounds, size, and CRC-32.
 * @param {Buffer} buf
 * @param {ZipEntry} entry
 * @returns {Buffer}
 */
export function extractZipEntry(buf, entry) {
  if (entry.localHeaderOffset < 0 || entry.localHeaderOffset + 30 > buf.length) {
    throw new Error(`Out-of-bounds local header offset for ${entry.name}`);
  }
  const localSig = buf.readUInt32LE(entry.localHeaderOffset);
  if (localSig !== 0x04034b50) {
    throw new Error(`Corrupt local header for ${entry.name}`);
  }
  const localNameLen = buf.readUInt16LE(entry.localHeaderOffset + 26);
  const localExtraLen = buf.readUInt16LE(entry.localHeaderOffset + 28);
  const dataStart = entry.localHeaderOffset + 30 + localNameLen + localExtraLen;
  if (dataStart + entry.compressedSize > buf.length) {
    throw new Error(`Truncated compressed payload for ${entry.name}`);
  }
  const compressedData = buf.subarray(dataStart, dataStart + entry.compressedSize);

  let outBuf;
  if (entry.compressionMethod === 0) {
    outBuf = compressedData;
  } else if (entry.compressionMethod === 8) {
    outBuf = zlib.inflateRawSync(compressedData);
  } else {
    throw new Error(`Unsupported compression method ${entry.compressionMethod} for ${entry.name}`);
  }

  if (outBuf.length !== entry.uncompressedSize) {
    throw new Error(
      `Uncompressed size mismatch for ${entry.name}: header=${entry.uncompressedSize}, actual=${outBuf.length}`,
    );
  }

  if (typeof entry.crc32 === 'number') {
    const actualCrc = calculateCrc32(outBuf);
    if (actualCrc !== (entry.crc32 >>> 0)) {
      throw new Error(
        `CRC-32 mismatch for ${entry.name}: expected=0x${(entry.crc32 >>> 0).toString(16)}, actual=0x${actualCrc.toString(16)}`,
      );
    }
  }

  return outBuf;
}

const FORBIDDEN_RELEASE_EXACT_NAMES = new Set([
  '.env',
  '.envrc',
  '.npmrc',
  '.pypirc',
  '.netrc',
  '.git-credentials',
  '.dockercfg',
  '.htpasswd',
  'credentials.json',
  'accesstokens.json',
  'azureprofile.json',
  'application_default_credentials.json',
  'kubeconfig',
  'original_request.md',
  '.ds_store',
  'thumbs.db',
  'desktop.ini',
]);

const FORBIDDEN_RELEASE_DIR_SEGMENTS = new Set(['.ssh', '.aws', '.gnupg', '.azure', '.kube', '.docker', 'gcloud']);
const FORBIDDEN_RELEASE_SUFFIXES = ['.local', '.pem', '.key', '.p12', '.pfx', '.kdbx', '.ppk', '.jks', '.keystore'];
const FORBIDDEN_SSH_KEY_RE = /^id_(?:rsa|ed25519|ecdsa|dsa)(?:\..+)?$/i;

function verifyZipContainerIntegrity(buf, parsedEntries, errors) {
  const eocd = findEocdRecord(buf);
  if (!eocd) {
    errors.push('ZIP archive missing valid End of Central Directory (EOCD) record');
    return;
  }
  if (eocd.centralDirOffset + eocd.centralDirSize !== eocd.offset) {
    errors.push(
      `ZIP Central Directory bounds mismatch EOCD (offset=${eocd.centralDirOffset}, size=${eocd.centralDirSize}, eocd=${eocd.offset})`,
    );
  }
  if (parsedEntries.length !== eocd.totalEntries) {
    errors.push(
      `ZIP Central Directory entry count (${parsedEntries.length}) does not match EOCD count (${eocd.totalEntries})`,
    );
  }

  for (const entry of parsedEntries) {
    if (entry.localHeaderOffset < 0 || entry.localHeaderOffset + 30 > eocd.centralDirOffset) {
      errors.push(`Local header out of bounds for "${entry.name}"`);
      continue;
    }
    const localSig = buf.readUInt32LE(entry.localHeaderOffset);
    if (localSig !== 0x04034b50) {
      errors.push(`Corrupt local header signature for "${entry.name}"`);
      continue;
    }
    const localFlags = buf.readUInt16LE(entry.localHeaderOffset + 6);
    const localMethod = buf.readUInt16LE(entry.localHeaderOffset + 8);
    const localCrc = buf.readUInt32LE(entry.localHeaderOffset + 14);
    const localCompSize = buf.readUInt32LE(entry.localHeaderOffset + 18);
    const localUncompSize = buf.readUInt32LE(entry.localHeaderOffset + 22);
    const localNameLen = buf.readUInt16LE(entry.localHeaderOffset + 26);
    const localExtraLen = buf.readUInt16LE(entry.localHeaderOffset + 28);
    const dataStart = entry.localHeaderOffset + 30 + localNameLen + localExtraLen;
    if (dataStart > eocd.centralDirOffset || dataStart + entry.compressedSize > eocd.centralDirOffset) {
      errors.push(`Compressed payload out of bounds for "${entry.name}"`);
      continue;
    }
    const localName = buf.toString('utf8', entry.localHeaderOffset + 30, entry.localHeaderOffset + 30 + localNameLen);
    if (localName !== entry.name) {
      errors.push(`Local vs Central filename mismatch: local="${localName}", central="${entry.name}"`);
    }
    if (localMethod !== entry.compressionMethod) {
      errors.push(`Local vs Central compression method mismatch for "${entry.name}"`);
    }
    if (((entry.flags ?? 0) & 0x08) === 0 && (localFlags & 0x08) === 0) {
      if (
        localCrc !== (entry.crc32 >>> 0) ||
        localCompSize !== entry.compressedSize ||
        localUncompSize !== entry.uncompressedSize
      ) {
        errors.push(`Local vs Central size/CRC metadata mismatch for "${entry.name}"`);
      }
    }
    if (!entry.name.endsWith('/')) {
      try {
        extractZipEntry(buf, entry);
      } catch (err) {
        errors.push(`Entry payload verification failed: ${err.message}`);
      }
    }
  }
}

/**
 * Verifies a ZIP release archive according to target specification
 * @param {string} zipPath
 * @param {VerificationTarget} target
 * @param {{ smokeExtract?: boolean; quiet?: boolean; expectedVersion?: string }} [options]
 * @returns {{ success: boolean; errors: string[]; entries: string[] }}
 */
export function verifyZipArchive(zipPath, target, options = {}) {
  const errors = [];
  const entries = [];

  if (!fs.existsSync(zipPath)) {
    return {
      success: false,
      errors: [`ZIP file not found: ${zipPath}`],
      entries: [],
    };
  }

  let buf;
  try {
    buf = fs.readFileSync(zipPath);
  } catch (err) {
    return {
      success: false,
      errors: [`Failed to read ZIP file: ${err.message}`],
      entries: [],
    };
  }

  const parsedEntries = parseZipEntries(buf);
  const seen = new Set();

  for (const entry of parsedEntries) {
    entries.push(entry.name);

    if (entry.name.includes('\\')) {
      errors.push(`Entry contains invalid backslash separator: "${entry.name}"`);
    }

    if (entry.name.startsWith('/') || entry.name.includes('../')) {
      errors.push(`Entry contains suspicious path traversal: "${entry.name}"`);
    }

    if (seen.has(entry.name)) {
      errors.push(`Duplicate entry found in archive: "${entry.name}"`);
    }
    seen.add(entry.name);
  }

  if (entries.length === 0) {
    errors.push(`ZIP archive is empty or contains no valid central directory entries`);
    return { success: false, errors, entries };
  }

  verifyZipContainerIntegrity(buf, parsedEntries, errors);

  // Universal checks: reject sensitive files, private keys/certs, and ignored development files across all targets
  for (const name of entries) {
    const parts = name.split('/');
    const baseName = parts[parts.length - 1] || '';
    const lowerBase = baseName.toLowerCase();
    const hasForbiddenDir =
      parts.slice(0, -1).some((seg) => FORBIDDEN_RELEASE_DIR_SEGMENTS.has(seg)) ||
      name.startsWith('.config/gcloud/') ||
      name.includes('/.config/gcloud/');
    if (
      hasForbiddenDir ||
      FORBIDDEN_RELEASE_EXACT_NAMES.has(lowerBase) ||
      lowerBase.startsWith('.env.') ||
      FORBIDDEN_SSH_KEY_RE.test(baseName) ||
      FORBIDDEN_RELEASE_SUFFIXES.some((suffix) => lowerBase.endsWith(suffix))
    ) {
      errors.push(`Archive contains forbidden sensitive, ignored, or OS metadata file: "${name}"`);
    }
  }

  // Target-specific validation
  if (target === 'source') {
    const forbiddenPrefixes = [
      'dist/',
      'dist-firefox/',
      'dist-hunter/',
      'node_modules/',
      '.git/',
      '.agents/',
      '.system_generated/',
      'test-results/',
      'playwright-report/',
      'coverage/',
      '.vite-temp/',
    ];

    for (const name of entries) {
      if (forbiddenPrefixes.some((p) => name.startsWith(p))) {
        errors.push(`Source archive contains forbidden built or temporary directory: "${name}"`);
      }
      if (name.endsWith('.zip')) {
        errors.push(`Source archive contains nested ZIP file: "${name}"`);
      }
    }

    const hasPackageJson = entries.includes('package.json');
    const hasManifest = entries.includes('manifest.json');
    const hasSrc = entries.some((e) => e.startsWith('src/'));

    if (!hasPackageJson) errors.push('Essential file missing from source archive: package.json');
    if (!hasManifest) errors.push('Essential file missing from source archive: manifest.json');
    if (!hasSrc) errors.push('Source directory "src/" missing from source archive');

    const expectedVersion = options.expectedVersion ?? readRepoPackageVersion();
    const pkg = readZipJsonEntry(buf, parsedEntries, 'package.json', errors);
    if (pkg && pkg.version !== expectedVersion) {
      errors.push(`Source package.json version mismatch: expected ${expectedVersion}, found ${pkg.version}`);
    }
    const manifest = readZipJsonEntry(buf, parsedEntries, 'manifest.json', errors);
    if (manifest) {
      if (manifest.manifest_version !== 3) {
        errors.push(`Source manifest_version must be 3, found: ${manifest.manifest_version}`);
      }
      if (manifest.version !== expectedVersion) {
        errors.push(`Source manifest.json version mismatch: expected ${expectedVersion}, found ${manifest.version}`);
      }
    }
    const firefoxManifest = readZipJsonEntry(buf, parsedEntries, 'manifest.firefox.json', errors);
    if (firefoxManifest && firefoxManifest.version !== expectedVersion) {
      errors.push(`Source manifest.firefox.json version mismatch: expected ${expectedVersion}, found ${firefoxManifest.version}`);
    }
    verifyNoticeEntry(buf, parsedEntries, 'NOTICE', 'source archive', errors);
  } else if (target === 'full') {
    const forbiddenPrefixes = [
      'dist-hunter/',
      'node_modules/',
      '.git/',
      '.agents/',
      '.system_generated/',
      'test-results/',
      'playwright-report/',
      'coverage/',
      '.vite-temp/',
    ];

    for (const name of entries) {
      if (forbiddenPrefixes.some((p) => name.startsWith(p))) {
        errors.push(`Full archive contains forbidden temporary or dependency directory: "${name}"`);
      }
      if (name.endsWith('.zip')) {
        errors.push(`Full archive contains nested ZIP file: "${name}"`);
      }
    }

    const hasPackageJson = entries.includes('package.json');
    const hasManifest = entries.includes('manifest.json');
    const hasSrc = entries.some((e) => e.startsWith('src/'));
    const hasDistManifest = entries.includes('dist/manifest.json');

    if (!hasPackageJson) errors.push('Essential file missing from full archive: package.json');
    if (!hasManifest) errors.push('Essential file missing from full archive: manifest.json');
    if (!hasSrc) errors.push('Source directory "src/" missing from full archive');
    if (!hasDistManifest) errors.push('Built distribution directory "dist/manifest.json" missing from full archive');

    const expectedVersion = options.expectedVersion ?? readRepoPackageVersion();
    const pkg = readZipJsonEntry(buf, parsedEntries, 'package.json', errors);
    if (pkg && pkg.version !== expectedVersion) {
      errors.push(`Full package.json version mismatch: expected ${expectedVersion}, found ${pkg.version}`);
    }
    for (const manifestPath of [
      'manifest.json',
      'manifest.firefox.json',
      'dist/manifest.json',
      'dist-firefox/manifest.json',
    ]) {
      const m = readZipJsonEntry(buf, parsedEntries, manifestPath, errors);
      if (m && m.version !== expectedVersion) {
        errors.push(`Full archive ${manifestPath} version mismatch: expected ${expectedVersion}, found ${m.version}`);
      }
      if (m && manifestPath.startsWith('dist')) {
        const rootPrefix = manifestPath.slice(0, manifestPath.indexOf('/') + 1);
        verifyManifestRuntimeClosure(buf, parsedEntries, m, rootPrefix, `full archive (${rootPrefix})`, errors);
      }
    }
    verifyNoticeEntry(buf, parsedEntries, 'NOTICE', 'full archive', errors);
    verifyNoticeEntry(buf, parsedEntries, 'dist/NOTICE', 'full archive dist', errors);
  } else if (target === 'chrome' || target === 'firefox') {
    // Both Chrome and Firefox store packages must be FLAT (no wrapper dir)
    const hasRootManifest = entries.includes('manifest.json');
    const wrappedManifest = entries.find((e) => e.endsWith('manifest.json') && e !== 'manifest.json');

    if (!hasRootManifest) {
      if (wrappedManifest) {
        errors.push(`Root manifest.json is missing (found wrapped in directory: "${wrappedManifest}")`);
      } else {
        errors.push('Root manifest.json is missing from browser extension package');
      }
    }

    // Must not contain uncompiled source (.ts/.tsx), tests, git, agents, or node_modules
    const forbiddenStorePrefixes = [
      'tests/',
      'node_modules/',
      '.git/',
      '.agents/',
      '.system_generated/',
      'dist/',
      'dist-firefox/',
      'dist-hunter/',
      'test-results/',
      'playwright-report/',
    ];

    for (const name of entries) {
      if (forbiddenStorePrefixes.some((p) => name.startsWith(p))) {
        errors.push(`Browser package contains forbidden Source or test entry: "${name}"`);
      }
      if (name.endsWith('.ts') || name.endsWith('.tsx')) {
        errors.push(`Browser package contains forbidden Source or test entry: "${name}"`);
      }
      if (name.endsWith('.zip') || name.endsWith('.log')) {
        errors.push(`Browser package contains forbidden file: "${name}"`);
      }
    }

    if (hasRootManifest) {
      const manifestEntry = parsedEntries.find((e) => e.name === 'manifest.json');
      if (manifestEntry) {
        try {
          const manifestContent = extractZipEntry(buf, manifestEntry).toString('utf8');
          const manifest = JSON.parse(manifestContent);

          if (manifest.manifest_version !== 3) {
            errors.push(`Manifest version must be 3, found: ${manifest.manifest_version}`);
          }

          const expectedVersion = options.expectedVersion ?? readRepoPackageVersion();
          if (manifest.version !== expectedVersion) {
            errors.push(`${target} manifest.json version mismatch: expected ${expectedVersion}, found ${manifest.version}`);
          }

          if (target === 'chrome') {
            if (manifest.browser_specific_settings && manifest.browser_specific_settings.gecko) {
              errors.push('Chrome package contains Firefox-specific browser_specific_settings.gecko');
            }

            const broadPatterns = ['<all_urls>', '*://*/*', 'https://*/*', 'http://*/*'];
            const reqPerms = manifest.permissions || [];
            const reqHosts = manifest.host_permissions || [];
            for (const p of broadPatterns) {
              if (reqPerms.includes(p) || reqHosts.includes(p)) {
                errors.push(`Chrome package requests prohibited broad permission in required set: ${p}`);
              }
            }

            const csp = manifest.content_security_policy?.extension_pages || '';
            if (!csp.includes("script-src 'self'")) {
              errors.push(`Chrome package CSP missing "script-src 'self'"`);
            }
          } else if (target === 'firefox') {
            const geckoId = manifest.browser_specific_settings?.gecko?.id;
            if (!geckoId) {
              errors.push('Firefox package missing required browser_specific_settings.gecko.id');
            }

            if (manifest.permissions?.includes('sidePanel')) {
              errors.push('Firefox package contains unsupported Chrome sidePanel permission');
            }

            if (manifest.minimum_chrome_version) {
              errors.push('Firefox package contains minimum_chrome_version');
            }
          }

          verifyManifestRuntimeClosure(buf, parsedEntries, manifest, '', `${target} store package`, errors);
        } catch (err) {
          errors.push(`Failed to parse manifest.json: ${err.message}`);
        }
      }
    }
    verifyNoticeEntry(buf, parsedEntries, 'NOTICE', `${target} store package`, errors);
  }

  // Smoke extraction test
  if (options.smokeExtract && errors.length === 0) {
    let tmpExtractDir = '';
    try {
      tmpExtractDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aculyx-verify-smoke-'));
      for (const entry of parsedEntries) {
        if (entry.name.endsWith('/')) {
          continue; // directory entry
        }
        const data = extractZipEntry(buf, entry);
        const outFilePath = path.join(tmpExtractDir, entry.name);
        fs.mkdirSync(path.dirname(outFilePath), { recursive: true });
        fs.writeFileSync(outFilePath, data);
      }
    } catch (err) {
      errors.push(`Smoke extraction failed: ${err.message}`);
    } finally {
      if (tmpExtractDir && fs.existsSync(tmpExtractDir)) {
        try {
          fs.rmSync(tmpExtractDir, { recursive: true, force: true });
        } catch {
          // ignore cleanup errors
        }
      }
    }
  }

  return {
    success: errors.length === 0,
    errors,
    entries,
  };
}

/**
 * Verifies all required release archives (source, full, chrome, firefox) in an output directory.
 * Fails if any required package is missing or fails verification invariants.
 * @param {string} dir
 * @param {{ smokeExtract?: boolean; quiet?: boolean }} [options]
 * @returns {{ success: boolean; errors: string[]; results: Record<string, any> }}
 */
export function verifyAllArchives(dir, options = { smokeExtract: true }) {
  const targets = [
    { target: 'source', filename: 'ACULYX-source.zip' },
    { target: 'full', filename: 'ACULYX-full.zip' },
    { target: 'chrome', filename: 'ACULYX-chrome.zip' },
    { target: 'firefox', filename: 'ACULYX-firefox.zip' },
  ];

  const results = {};
  const errors = [];
  let success = true;

  for (const item of targets) {
    const zipPath = path.join(dir, item.filename);
    if (!fs.existsSync(zipPath)) {
      errors.push(`Missing required release archive: ${item.filename} (expected at ${zipPath})`);
      success = false;
      continue;
    }

    const res = verifyZipArchive(zipPath, item.target, options);
    results[item.target] = res;
    if (!res.success) {
      success = false;
      for (const err of res.errors) {
        errors.push(`[${item.filename}] ${err}`);
      }
    }
  }

  return {
    success,
    errors,
    results,
  };
}

// CLI execution handling
const isCli = process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1]);

if (isCli) {
  let target = 'all';
  let zipPath = '';
  let searchDir = '';

  const args = process.argv.slice(2);
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--path' && args[i + 1]) {
      zipPath = args[i + 1];
      i++;
    } else if (args[i] === '--target' && args[i + 1]) {
      target = args[i + 1];
      i++;
    } else if ((args[i] === '--dir' || args[i] === '--output-dir') && args[i + 1]) {
      searchDir = args[i + 1];
      i++;
    }
  }

  const cwd = process.cwd();
  const parentDir = path.resolve(cwd, '..');

  if (target === 'all') {
    const targetDir = searchDir || (zipPath && fs.existsSync(zipPath) && fs.statSync(zipPath).isDirectory() ? zipPath : '') || (fs.existsSync(path.join(cwd, 'release-artifacts')) ? path.join(cwd, 'release-artifacts') : '') || (fs.existsSync(path.join(parentDir, 'ACULYX-source.zip')) ? parentDir : cwd);

    console.log(`Verifying all 4 release packages in directory: ${targetDir}...`);
    const aggResult = verifyAllArchives(targetDir, { smokeExtract: true });

    if (!aggResult.success) {
      console.error('AGGREGATE VERIFICATION FAILED:');
      for (const err of aggResult.errors) {
        console.error(` - ${err}`);
      }
      process.exit(1);
    }

    console.log('✓ ALL 4 RELEASE PACKAGES (source, full, chrome, firefox) SATISFIED VERIFICATION INVARIANTS.');
    process.exit(0);
  }

  if (!zipPath) {
    if (process.env.ACULYX_ZIP_PATH) {
      zipPath = process.env.ACULYX_ZIP_PATH;
    } else {
      const candidates = [
        searchDir ? path.join(searchDir, `ACULYX-${target}.zip`) : '',
        path.join(parentDir, `ACULYX-${target}.zip`),
        path.join(cwd, `ACULYX-${target}.zip`),
        path.join(cwd, 'release-artifacts', `ACULYX-${target}.zip`),
        `D:/Projects/ACULYX-${target}.zip`,
      ].filter(Boolean);

      const found = candidates.find(p => {
        try {
          return fs.existsSync(p);
        } catch {
          return false;
        }
      });
      zipPath = found || path.join(parentDir, `ACULYX-${target}.zip`);
    }
  }

  // Auto-detect target from filename if target was not explicitly given
  if (!args.includes('--target')) {
    const base = path.basename(zipPath).toLowerCase();
    if (base.includes('chrome')) target = 'chrome';
    else if (base.includes('firefox')) target = 'firefox';
    else if (base.includes('full')) target = 'full';
    else target = 'source';
  }

  console.log(`Verifying ${zipPath} for target: ${target}...`);
  const result = verifyZipArchive(zipPath, target, { smokeExtract: true });

  console.log(`Total entries: ${result.entries.length}`);
  if (!result.success) {
    console.error('VERIFICATION FAILED:');
    for (const err of result.errors) {
      console.error(` - ${err}`);
    }
    process.exit(1);
  }

  console.log(`✓ ALL VERIFICATION INVARIANTS SATISFIED for ${target} package.`);
}
