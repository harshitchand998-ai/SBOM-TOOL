import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parsePostgresUrl, resolveDatabaseSslSetting } from './database.js';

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

function parseOptionalHttpOrigin(rawValue, fieldName) {
  if (rawValue === undefined || rawValue === null) return null;
  const trimmed = String(rawValue).trim();
  if (!trimmed) return null;
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Invalid ${fieldName} configuration: must be a valid http:// or https:// URL.`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Invalid ${fieldName} configuration: must use http:// or https://.`);
  }
  return parsed.origin;
}

function parseAllowedOriginsList(rawValue) {
  if (!rawValue) return [];
  const items = Array.isArray(rawValue)
    ? rawValue
    : String(rawValue).split(',');
  const origins = [];
  for (const item of items) {
    const trimmed = String(item || '').trim();
    if (!trimmed) continue;
    if (trimmed === '*') {
      throw new Error('Wildcard "*" is not permitted in CORS_ALLOWED_ORIGINS when credentialed sessions are enabled.');
    }
    const origin = parseOptionalHttpOrigin(trimmed, 'CORS_ALLOWED_ORIGINS');
    if (origin && !origins.includes(origin.toLowerCase())) {
      origins.push(origin.toLowerCase());
    }
  }
  return origins;
}

function parseTrustProxy(rawValue, isProduction) {
  if (rawValue === undefined || rawValue === null || String(rawValue).trim() === '') {
    return isProduction ? 1 : false;
  }
  if (typeof rawValue === 'boolean' || typeof rawValue === 'number') {
    return rawValue;
  }
  const normalized = String(rawValue).trim().toLowerCase();
  if (normalized === 'false' || normalized === '0') return false;
  if (normalized === 'true') return 1;
  if (/^\d+$/.test(normalized)) {
    const hops = Number(normalized);
    if (hops >= 0 && hops <= 10) return hops;
  }
  if (normalized === 'loopback' || normalized === 'linklocal' || normalized === 'uniquelocal') {
    return normalized;
  }
  throw new Error(`Invalid TRUST_PROXY configuration: "${rawValue}".`);
}

function parseCookieSameSite(rawValue, cookieSecure) {
  const trimmed = rawValue === undefined || rawValue === null ? '' : String(rawValue).trim();
  if (!trimmed) return 'Lax';
  const normalized = trimmed.toLowerCase();
  if (normalized === 'lax') return 'Lax';
  if (normalized === 'strict') return 'Strict';
  if (normalized === 'none') {
    if (!cookieSecure) {
      throw new Error('COOKIE_SAME_SITE=None requires HTTPS/Secure cookies (production or COOKIE_SECURE=true).');
    }
    return 'None';
  }
  throw new Error(`Invalid COOKIE_SAME_SITE configuration: "${rawValue}". Expected Lax, Strict, or None.`);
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
  const defaultHost = isProduction ? '0.0.0.0' : '127.0.0.1';
  const host = String(overrides.host ?? process.env.HOST ?? defaultHost).trim() || defaultHost;

  const rawDatabaseUrl = overrides.databaseUrl ?? process.env.DATABASE_URL ?? '';
  const databaseUrl = typeof rawDatabaseUrl === 'string' ? rawDatabaseUrl.trim() : '';
  if (!databaseUrl) {
    throw new Error(
      'DATABASE_URL is required (e.g. postgresql://postgres:password@localhost:5432/sbom_tool).'
    );
  }

  const { parsedUrl: parsedDb } = parsePostgresUrl(databaseUrl, 'DATABASE_URL');

  const rawDirectDatabaseUrl = overrides.directDatabaseUrl ?? process.env.DIRECT_DATABASE_URL ?? '';
  const directDatabaseUrl = typeof rawDirectDatabaseUrl === 'string' ? rawDirectDatabaseUrl.trim() : '';
  if (directDatabaseUrl) {
    parsePostgresUrl(directDatabaseUrl, 'DIRECT_DATABASE_URL');
  }

  const dbPoolMax = parsePositiveInt(overrides.dbPoolMax ?? process.env.DB_POOL_MAX, 'DB_POOL_MAX', 1, 100, 10);
  const rawDbSsl = String(overrides.dbSsl ?? process.env.DB_SSL ?? '').trim().toLowerCase();
  const explicitDbSsl =
    overrides.dbSsl === true || rawDbSsl === 'true' || rawDbSsl === '1'
      ? true
      : overrides.dbSsl === false || rawDbSsl === 'false' || rawDbSsl === '0'
        ? false
        : undefined;
  const rawDbReject = String(
    overrides.dbSslRejectUnauthorized ?? process.env.DB_SSL_REJECT_UNAUTHORIZED ?? 'true'
  ).trim().toLowerCase();
  const explicitDbReject = overrides.dbSslRejectUnauthorized === false
    ? false
    : rawDbReject === 'false' || rawDbReject === '0'
      ? false
      : true;
  const { sslEnabled: dbSsl, rejectUnauthorized: dbSslRejectUnauthorized } = resolveDatabaseSslSetting(
    parsedDb,
    explicitDbSsl,
    explicitDbReject
  );
  const dbStatementTimeoutMs = parsePositiveInt(
    overrides.dbStatementTimeoutMs ?? process.env.DB_STATEMENT_TIMEOUT_MS,
    'DB_STATEMENT_TIMEOUT_MS',
    1000,
    600_000,
    30_000
  );
  const dbConnectionTimeoutMs = parsePositiveInt(
    overrides.dbConnectionTimeoutMs ?? process.env.DB_CONNECTION_TIMEOUT_MS,
    'DB_CONNECTION_TIMEOUT_MS',
    1000,
    120_000,
    15_000
  );
  const dbIdleTimeoutMs = parsePositiveInt(
    overrides.dbIdleTimeoutMs ?? process.env.DB_IDLE_TIMEOUT_MS,
    'DB_IDLE_TIMEOUT_MS',
    1000,
    300_000,
    30_000
  );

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

  const appOrigin = parseOptionalHttpOrigin(overrides.appOrigin ?? process.env.APP_ORIGIN, 'APP_ORIGIN');
  const frontendUrl = parseOptionalHttpOrigin(overrides.frontendUrl ?? process.env.FRONTEND_URL, 'FRONTEND_URL');
  const corsAllowedOrigins = parseAllowedOriginsList(overrides.corsAllowedOrigins ?? process.env.CORS_ALLOWED_ORIGINS);
  const trustedOrigins = Array.from(new Set([
    ...(appOrigin ? [appOrigin.toLowerCase()] : []),
    ...(frontendUrl ? [frontendUrl.toLowerCase()] : []),
    ...corsAllowedOrigins,
  ]));

  const rawCookieSecure = overrides.cookieSecure ?? process.env.COOKIE_SECURE;
  const cookieSecure = rawCookieSecure === true ||
    String(rawCookieSecure ?? '').trim().toLowerCase() === 'true' ||
    (rawCookieSecure === undefined && isProduction);
  const cookieSameSite = parseCookieSameSite(
    overrides.cookieSameSite ?? process.env.COOKIE_SAME_SITE,
    cookieSecure
  );
  const trustProxy = parseTrustProxy(overrides.trustProxy ?? process.env.TRUST_PROXY, isProduction);
  const shutdownTimeoutMs = parsePositiveInt(
    overrides.shutdownTimeoutMs ?? process.env.SHUTDOWN_TIMEOUT_MS,
    'SHUTDOWN_TIMEOUT_MS',
    1000,
    120_000,
    15_000
  );
  const rawTempDir = String(overrides.uploadTempDir ?? process.env.UPLOAD_TEMP_DIR ?? '').trim();
  const uploadTempDir = rawTempDir ? path.resolve(rawTempDir) : os.tmpdir();

  const googleClientId = String(overrides.googleClientId ?? process.env.GOOGLE_CLIENT_ID ?? '').trim();
  const googleClientSecret = String(overrides.googleClientSecret ?? process.env.GOOGLE_CLIENT_SECRET ?? '').trim();
  const googleCallbackUrl = String(overrides.googleCallbackUrl ?? process.env.GOOGLE_CALLBACK_URL ?? '').trim();

  if (googleCallbackUrl) {
    let parsedCallback;
    try {
      parsedCallback = new URL(googleCallbackUrl);
    } catch {
      throw new Error('Invalid GOOGLE_CALLBACK_URL configuration: must be a valid HTTP/HTTPS URL.');
    }
    if (parsedCallback.protocol !== 'http:' && parsedCallback.protocol !== 'https:') {
      throw new Error('Invalid GOOGLE_CALLBACK_URL configuration: must use http:// or https://.');
    }
  }

  return Object.freeze({
    nodeEnv,
    isProduction,
    port,
    host,
    trustProxy,
    shutdownTimeoutMs,
    databaseUrl,
    directDatabaseUrl: directDatabaseUrl || null,
    dbPoolMax,
    dbSsl,
    dbSslRejectUnauthorized,
    dbStatementTimeoutMs,
    dbConnectionTimeoutMs,
    dbIdleTimeoutMs,
    sessionSecret,
    sessionTtlHours,
    sessionTtlMs: Math.round(sessionTtlHours * 60 * 60 * 1000),
    maxUploadSizeMb,
    maxUploadBytes: maxUploadSizeMb * 1024 * 1024,
    maxUploadFiles,
    uploadTempDir,
    scanTimeoutMs,
    osvTimeoutMs,
    osvMaxRetries,
    appOrigin,
    frontendUrl,
    corsAllowedOrigins: Object.freeze(corsAllowedOrigins),
    trustedOrigins: Object.freeze(trustedOrigins),
    cookieName: 'sbom_session',
    cookieSecure: Boolean(cookieSecure),
    cookieSameSite,
    googleClientId: googleClientId || null,
    googleClientSecret: googleClientSecret || null,
    googleCallbackUrl: googleCallbackUrl || null,
    googleOAuthEnabled: Boolean(googleClientId && googleClientSecret && googleCallbackUrl),
    projectRoot: PROJECT_ROOT,
    frontendDir: path.join(PROJECT_ROOT, 'apps', 'frontend'),
  });
}
