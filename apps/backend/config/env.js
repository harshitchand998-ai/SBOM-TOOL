import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
export const PROJECT_ROOT = path.resolve(__dirname, '..', '..', '..');

const WEAK_PLACEHOLDERS = new Set([
  'replace-with-a-long-random-secret',
  'replace-with-a-long-random-secret-at-least-32-chars',
  'secret',
  'changeme',
  'development-secret',
]);

let ephemeralDevSecret = null;

function getEphemeralDevSecret() {
  if (!ephemeralDevSecret) {
    ephemeralDevSecret = crypto.randomBytes(32).toString('hex');
  }
  return ephemeralDevSecret;
}

/**
 * Loads KEY=VALUE entries from `.env` into `process.env` without overwriting
 * variables already set in the environment.
 *
 * @param {string} [envFilePath]
 * @returns {Record<string, string>}
 */
export function loadEnvFile(envFilePath = path.join(PROJECT_ROOT, '.env')) {
  if (!fs.existsSync(envFilePath)) {
    return {};
  }

  const raw = fs.readFileSync(envFilePath, 'utf8');
  const loaded = {};

  for (const rawLine of raw.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;

    const eqIndex = line.indexOf('=');
    if (eqIndex <= 0) continue;

    const key = line.slice(0, eqIndex).trim();
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) continue;

    let value = line.slice(eqIndex + 1).trim();
    if (
      (value.startsWith('"') && value.endsWith('"') && value.length >= 2) ||
      (value.startsWith("'") && value.endsWith("'") && value.length >= 2)
    ) {
      value = value.slice(1, -1);
    } else {
      const commentIdx = value.indexOf(' #');
      if (commentIdx !== -1) {
        value = value.slice(0, commentIdx).trim();
      }
    }

    loaded[key] = value;
    if (process.env[key] === undefined) {
      process.env[key] = value;
    }
  }

  return loaded;
}

function parsePositiveInt(rawValue, fieldName, min, max, fallback) {
  const val = rawValue !== undefined && rawValue !== null && String(rawValue).trim() !== ''
    ? Number(rawValue)
    : fallback;
  if (!Number.isInteger(val) || val < min || val > max) {
    throw new Error(`Invalid ${fieldName} configuration: "${rawValue}". Must be an integer between ${min} and ${max}.`);
  }
  return val;
}

/**
 * Resolves and validates runtime backend configuration for PostgreSQL, auth, and uploads.
 *
 * @param {object} [overrides={}]
 * @returns {object}
 */
export function loadConfig(overrides = {}) {
  if (!overrides.skipDotEnv) {
    loadEnvFile(overrides.envFilePath);
  }

  const nodeEnv = String(overrides.nodeEnv ?? process.env.NODE_ENV ?? 'development').trim() || 'development';
  const isProduction = nodeEnv === 'production';

  const port = parsePositiveInt(overrides.port ?? process.env.PORT, 'PORT', 0, 65535, 3000);
  const host = String(overrides.host ?? process.env.HOST ?? '127.0.0.1').trim() || '127.0.0.1';

  const rawDatabaseUrl = overrides.databaseUrl ?? process.env.DATABASE_URL ?? '';
  const databaseUrl = typeof rawDatabaseUrl === 'string' ? rawDatabaseUrl.trim() : '';
  if (!databaseUrl) {
    throw new Error(
      'DATABASE_URL is required (e.g. postgresql://postgres:password@localhost:5432/sbom_tool).'
    );
  }

  const dbPoolMax = parsePositiveInt(overrides.dbPoolMax ?? process.env.DB_POOL_MAX, 'DB_POOL_MAX', 1, 100, 10);
  const rawDbSsl = String(overrides.dbSsl ?? process.env.DB_SSL ?? '').trim().toLowerCase();
  const dbSsl = overrides.dbSsl === true || rawDbSsl === 'true' || rawDbSsl === '1';

  const rawTtl = overrides.sessionTtlHours ?? process.env.SESSION_TTL_HOURS ?? '24';
  const sessionTtlHours = Number(rawTtl);
  if (!Number.isFinite(sessionTtlHours) || sessionTtlHours <= 0 || sessionTtlHours > 8760) {
    throw new Error(`Invalid SESSION_TTL_HOURS configuration: "${rawTtl}". Must be a positive number <= 8760.`);
  }

  let sessionSecret = overrides.sessionSecret ?? process.env.SESSION_SECRET ?? '';
  sessionSecret = typeof sessionSecret === 'string' ? sessionSecret.trim() : '';

  const isWeakOrPlaceholder =
    !sessionSecret ||
    sessionSecret.length < 32 ||
    WEAK_PLACEHOLDERS.has(sessionSecret.toLowerCase());

  if (isProduction) {
    if (isWeakOrPlaceholder) {
      throw new Error(
        'SESSION_SECRET is missing, uses a placeholder value, or is shorter than 32 characters in production.'
      );
    }
  } else if (!sessionSecret) {
    sessionSecret = getEphemeralDevSecret();
  } else if (WEAK_PLACEHOLDERS.has(sessionSecret.toLowerCase())) {
    throw new Error(
      'SESSION_SECRET uses an insecure example placeholder. Replace it with a strong random secret.'
    );
  } else if (sessionSecret.length < 16) {
    throw new Error('SESSION_SECRET must be at least 16 characters in non-production environments.');
  }

  const maxUploadSizeMb = parsePositiveInt(
    overrides.maxUploadSizeMb ?? process.env.MAX_UPLOAD_SIZE_MB,
    'MAX_UPLOAD_SIZE_MB',
    1,
    250,
    25
  );
  const maxUploadFiles = parsePositiveInt(
    overrides.maxUploadFiles ?? process.env.MAX_UPLOAD_FILES,
    'MAX_UPLOAD_FILES',
    1,
    5000,
    500
  );
  const scanTimeoutMs = parsePositiveInt(
    overrides.scanTimeoutMs ?? process.env.SCAN_TIMEOUT_MS,
    'SCAN_TIMEOUT_MS',
    1000,
    600_000,
    120_000
  );

  const osvTimeoutMs = parsePositiveInt(
    overrides.osvTimeoutMs ?? process.env.OSV_TIMEOUT_MS,
    'OSV_TIMEOUT_MS',
    500,
    120_000,
    15_000
  );
  const osvMaxRetries = parsePositiveInt(
    overrides.osvMaxRetries ?? process.env.OSV_MAX_RETRIES,
    'OSV_MAX_RETRIES',
    0,
    10,
    3
  );

  const appOrigin = overrides.appOrigin ?? process.env.APP_ORIGIN ?? null;
  const cookieSecure = overrides.cookieSecure ?? isProduction;

  return Object.freeze({
    nodeEnv,
    isProduction,
    port,
    host,
    databaseUrl,
    dbPoolMax,
    dbSsl,
    sessionSecret,
    sessionTtlHours,
    sessionTtlMs: Math.round(sessionTtlHours * 60 * 60 * 1000),
    maxUploadSizeMb,
    maxUploadBytes: maxUploadSizeMb * 1024 * 1024,
    maxUploadFiles,
    scanTimeoutMs,
    osvTimeoutMs,
    osvMaxRetries,
    appOrigin: appOrigin ? String(appOrigin).trim() : null,
    cookieName: 'sbom_session',
    cookieSecure: Boolean(cookieSecure),
    projectRoot: PROJECT_ROOT,
    frontendDir: path.join(PROJECT_ROOT, 'apps', 'frontend'),
  });
}
