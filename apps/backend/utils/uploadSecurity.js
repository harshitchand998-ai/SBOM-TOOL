import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { HttpError } from './validation.js';

/**
 * Strict whitelist of filenames required or inspected by the SBOM scanner engine.
 * Unsupported lockfiles (yarn/pnpm/bun) are included so `src/fileDiscovery.js` reports
 * canonical `UNSUPPORTED_PACKAGE_MANAGER` diagnostics rather than hiding failures.
 */
export const ALLOWED_UPLOAD_FILENAMES = new Set([
  'package.json',
  'package-lock.json',
  'npm-shrinkwrap.json',
  'yarn.lock',
  'pnpm-lock.yaml',
  'bun.lock',
  'bun.lockb',
]);

const FORBIDDEN_SEGMENTS = new Set([
  'node_modules',
  '.git',
  '.hg',
  '.svn',
]);

const FORBIDDEN_FILE_PATTERNS = [
  /^\.env(?:\..+)?$/i,
  /^\.npmrc$/i,
  /^id_rsa(?:\.pub)?$/i,
  /^id_ed25519(?:\.pub)?$/i,
  /\.(?:pem|key|p12|pfx|crt|sqlite|sqlite3|db|exe|dll|so|dylib|sh|bat|cmd|ps1)$/i,
];

/**
 * Normalizes and validates an uploaded file path to prevent directory traversal,
 * absolute path injection, duplicate collisions, and disallowed sensitive/executable files.
 *
 * @param {string} rawPath
 * @returns {string} Canonical forward-slash relative path inside project directory.
 */
export function sanitizeUploadRelativePath(rawPath) {
  if (typeof rawPath !== 'string' || rawPath.trim() === '') {
    throw new HttpError(400, 'Uploaded file path must be a non-empty string.', 'INVALID_UPLOAD_PATH');
  }

  if (rawPath.includes('\0') || /[\u0000-\u001f\u007f]/.test(rawPath)) {
    throw new HttpError(400, 'Uploaded file path contains invalid control characters.', 'INVALID_UPLOAD_PATH');
  }

  let normalized = rawPath.trim().replace(/\\/g, '/');

  // Reject absolute paths, UNC shares, and Windows drive prefixes
  if (normalized.startsWith('/') || /^[A-Za-z]:/.test(normalized)) {
    throw new HttpError(400, 'Absolute file paths are not allowed in project uploads.', 'INVALID_UPLOAD_PATH');
  }

  // Strip benign single leading "./"
  while (normalized.startsWith('./')) {
    normalized = normalized.slice(2);
  }

  if (!normalized) {
    throw new HttpError(400, 'Uploaded file path cannot be empty.', 'INVALID_UPLOAD_PATH');
  }

  const segments = normalized.split('/');
  for (let i = 0; i < segments.length; i++) {
    const seg = segments[i];
    if (!seg || seg === '.' || seg === '..') {
      throw new HttpError(
        400,
        'Invalid or traversing path segments ("." or "..") are not allowed.',
        'INVALID_UPLOAD_PATH'
      );
    }

    const lowerSeg = seg.toLowerCase();
    if (i < segments.length - 1 && FORBIDDEN_SEGMENTS.has(lowerSeg)) {
      throw new HttpError(
        400,
        `Directory "${seg}" is excluded from uploads for security.`,
        'FORBIDDEN_UPLOAD_PATH'
      );
    }
  }

  const fileName = segments[segments.length - 1];
  const lowerName = fileName.toLowerCase();

  if (FORBIDDEN_SEGMENTS.has(lowerName) || FORBIDDEN_FILE_PATTERNS.some((re) => re.test(lowerName))) {
    throw new HttpError(
      422,
      `Sensitive or disallowed file "${fileName}" cannot be uploaded.`,
      'FORBIDDEN_FILE_TYPE'
    );
  }

  if (!ALLOWED_UPLOAD_FILENAMES.has(lowerName)) {
    throw new HttpError(
      422,
      `Unsupported uploaded file "${fileName}". Only npm manifest/lockfile files (package.json, package-lock.json, npm-shrinkwrap.json) are accepted.`,
      'UNSUPPORTED_FILE_TYPE'
    );
  }

  return segments.join('/');
}

/**
 * Resolves relative paths alongside uploaded multer files, enforces cumulative byte/file limits,
 * detects duplicates & directory-vs-file path collisions, and returns sanitized entries.
 *
 * @param {Array<{ originalname: string, buffer: Buffer, size: number }>} files
 * @param {string|string[]|undefined} rawPathsField
 * @param {{ maxUploadBytes: number, maxUploadFiles: number }} limits
 * @returns {Array<{ relativePath: string, buffer: Buffer, size: number }>}
 */
const ALLOWED_UPLOAD_MIMETYPES = new Set([
  '',
  'application/json',
  'text/json',
  'text/plain',
  'application/octet-stream',
  'text/yaml',
  'text/x-yaml',
  'application/yaml',
  'application/x-yaml',
]);

function validateUploadedFileContentAndMime(file, relativePath) {
  const rawMime = typeof file?.mimetype === 'string'
    ? file.mimetype.split(';')[0].trim().toLowerCase()
    : '';
  if (rawMime && !ALLOWED_UPLOAD_MIMETYPES.has(rawMime)) {
    throw new HttpError(
      422,
      `Unsupported MIME type "${rawMime}" for "${relativePath}". Only npm manifest/lockfile text documents are allowed.`,
      'UNSUPPORTED_MIME_TYPE'
    );
  }

  const fileName = path.posix.basename(relativePath).toLowerCase();
  const buf = Buffer.isBuffer(file?.buffer) ? file.buffer : Buffer.alloc(0);
  if (fileName !== 'bun.lockb' && buf.includes(0)) {
    throw new HttpError(
      422,
      `Binary or corrupted content detected inside "${relativePath}".`,
      'INVALID_FILE_CONTENT'
    );
  }
}

export function validateUploadedFiles(files, rawPathsField, limits) {
  if (!Array.isArray(files) || files.length === 0) {
    throw new HttpError(400, 'At least one project file must be uploaded.', 'NO_FILES_UPLOADED');
  }

  if (files.length > limits.maxUploadFiles) {
    throw new HttpError(
      413,
      `Uploaded file count (${files.length}) exceeds maximum limit of ${limits.maxUploadFiles} files.`,
      'TOO_MANY_FILES'
    );
  }

  let providedPaths = null;
  if (rawPathsField !== undefined) {
    providedPaths = Array.isArray(rawPathsField) ? rawPathsField : [rawPathsField];
    if (providedPaths.length !== files.length) {
      throw new HttpError(
        400,
        'Uploaded relative path count does not match uploaded file count.',
        'INVALID_UPLOAD_METADATA'
      );
    }
  }

  let totalBytes = 0;
  const seenPaths = new Set();
  const seenDirs = new Set();
  const sanitizedEntries = [];

  for (let i = 0; i < files.length; i++) {
    const file = files[i];
    const size = typeof file.size === 'number' ? file.size : (file.buffer ? file.buffer.length : 0);
    totalBytes += size;

    if (totalBytes > limits.maxUploadBytes) {
      throw new HttpError(
        413,
        `Total upload size exceeds limit of ${Math.round(limits.maxUploadBytes / (1024 * 1024))} MB.`,
        'UPLOAD_TOO_LARGE'
      );
    }

    const rawPath = providedPaths ? providedPaths[i] : file.originalname;
    const relativePath = sanitizeUploadRelativePath(rawPath);
    validateUploadedFileContentAndMime(file, relativePath);
    const dedupKey = relativePath.toLowerCase();

    if (seenPaths.has(dedupKey)) {
      throw new HttpError(
        400,
        `Duplicate file path detected in upload: "${relativePath}".`,
        'DUPLICATE_UPLOAD_PATH'
      );
    }

    // Detect directory/file conflicts (e.g., file at "a" and file at "a/package.json")
    if (seenDirs.has(dedupKey)) {
      throw new HttpError(
        400,
        `Conflicting directory and file path in upload: "${relativePath}".`,
        'CONFLICTING_UPLOAD_PATH'
      );
    }

    const parts = relativePath.split('/');
    let prefix = '';
    for (let j = 0; j < parts.length - 1; j++) {
      prefix = prefix ? `${prefix}/${parts[j]}` : parts[j];
      const lowerPrefix = prefix.toLowerCase();
      if (seenPaths.has(lowerPrefix)) {
        throw new HttpError(
          400,
          `Conflicting file and directory path in upload: "${prefix}".`,
          'CONFLICTING_UPLOAD_PATH'
        );
      }
      seenDirs.add(lowerPrefix);
    }

    seenPaths.add(dedupKey);
    sanitizedEntries.push({
      relativePath,
      buffer: file.buffer,
      size,
    });
  }

  return sanitizedEntries;
}

/**
 * Safely materializes validated upload entries into an isolated temporary directory (`0o700`)
 * verifying containment via `path.resolve` before every write.
 *
 * @param {Array<{ relativePath: string, buffer: Buffer }>} entries
 * @returns {string} Absolute path to temporary workspace directory.
 */
export function materializeTempProject(entries, baseTempDir = os.tmpdir()) {
  const rootParent = baseTempDir ? path.resolve(baseTempDir) : os.tmpdir();
  if (!fs.existsSync(rootParent)) {
    fs.mkdirSync(rootParent, { recursive: true, mode: 0o700 });
  }
  const tempRoot = fs.mkdtempSync(path.join(rootParent, 'sbom-scan-'));
  fs.chmodSync(tempRoot, 0o700);
  const resolvedRoot = path.resolve(tempRoot);

  try {
    for (const entry of entries) {
      const targetPath = path.resolve(resolvedRoot, entry.relativePath);
      if (targetPath !== resolvedRoot && !targetPath.startsWith(resolvedRoot + path.sep)) {
        throw new HttpError(400, 'Resolved upload path escaped isolated workspace.', 'INVALID_UPLOAD_PATH');
      }

      const targetDir = path.dirname(targetPath);
      if (!fs.existsSync(targetDir)) {
        fs.mkdirSync(targetDir, { recursive: true, mode: 0o700 });
      }

      fs.writeFileSync(targetPath, entry.buffer, { mode: 0o600, flag: 'wx' });
    }
    return resolvedRoot;
  } catch (err) {
    cleanupTempProject(resolvedRoot);
    if (err instanceof HttpError) throw err;
    throw new HttpError(500, 'Failed to stage uploaded project files securely.', 'STAGE_UPLOAD_FAILED');
  }
}

/**
 * Recursively deletes temporary scan workspace directories.
 */
export function cleanupTempProject(tempDir) {
  if (!tempDir || typeof tempDir !== 'string') return;
  try {
    fs.rmSync(tempDir, { recursive: true, force: true });
  } catch {
    // best-effort cleanup
  }
}

/**
 * Removes stale orphaned temporary `sbom-scan-*` directories left behind by unexpected
 * process crashes without touching currently active workspaces.
 *
 * @param {string} [baseTempDir]
 * @param {number} [maxAgeMs=21600000]
 * @returns {number} Count of cleaned directories.
 */
export function cleanupOrphanedTempProjects(baseTempDir = os.tmpdir(), maxAgeMs = 6 * 60 * 60 * 1000) {
  const targetParent = baseTempDir ? path.resolve(baseTempDir) : os.tmpdir();
  if (!fs.existsSync(targetParent)) return 0;

  let removed = 0;
  const cutoff = Date.now() - maxAgeMs;
  try {
    for (const entry of fs.readdirSync(targetParent, { withFileTypes: true })) {
      if (!entry.isDirectory() || !entry.name.startsWith('sbom-scan-')) continue;
      const fullPath = path.join(targetParent, entry.name);
      try {
        const stat = fs.statSync(fullPath);
        if (stat.mtimeMs <= cutoff) {
          fs.rmSync(fullPath, { recursive: true, force: true });
          removed++;
        }
      } catch {
        // ignore concurrent deletion
      }
    }
  } catch {
    return removed;
  }
  return removed;
}

/**
 * Replaces temporary OS paths inside engine output objects/strings with a virtual `/project` root
 * so server filesystem locations never leak into persisted JSONB reports or API responses.
 */
export function redactFilesystemPaths(value, tempDir, replacement = '/project') {
  if (!tempDir) return value;
  const resolvedTemp = path.resolve(tempDir);

  if (typeof value === 'string') {
    return value.split(resolvedTemp).join(replacement).split(tempDir).join(replacement);
  }
  if (Array.isArray(value)) {
    return value.map((item) => redactFilesystemPaths(item, tempDir, replacement));
  }
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = redactFilesystemPaths(v, tempDir, replacement);
    }
    return out;
  }
  return value;
}
