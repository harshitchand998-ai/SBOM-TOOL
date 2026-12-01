/**
 * Parses and validates a PostgreSQL connection URI without ever echoing embedded credentials.
 *
 * @param {unknown} rawUrl
 * @param {string} [label='DATABASE_URL']
 * @returns {{ rawUrl: string, parsedUrl: URL }}
 */
export function parsePostgresUrl(rawUrl, label = 'DATABASE_URL') {
  if (typeof rawUrl !== 'string' || rawUrl.trim() === '') {
    throw new Error(`PostgreSQL ${label} must be configured.`);
  }

  const normalized = rawUrl.trim();
  let parsedUrl;
  try {
    parsedUrl = new URL(normalized);
  } catch {
    throw new Error(`Invalid ${label} format. Expected a valid postgresql:// connection URI.`);
  }

  if (parsedUrl.protocol !== 'postgresql:' && parsedUrl.protocol !== 'postgres:') {
    throw new Error(
      `Unsupported database protocol "${parsedUrl.protocol}". PostgreSQL (postgresql://) is required.`
    );
  }

  const dbName = parsedUrl.pathname.replace(/^\//, '');
  if (!dbName) {
    throw new Error(`${label} must specify a target database name.`);
  }

  return { rawUrl: normalized, parsedUrl };
}

/**
 * Detects whether a PostgreSQL connection URI targets a transaction-mode pooler
 * (such as Neon `-pooler` endpoints or PgBouncer query-flagged URIs).
 *
 * @param {URL} parsedUrl
 * @returns {boolean}
 */
export function isPooledPostgresUrl(parsedUrl) {
  const host = (parsedUrl?.hostname || '').toLowerCase();
  const pgbouncerFlag = (parsedUrl?.searchParams?.get('pgbouncer') || '').toLowerCase();
  return host.includes('-pooler.') || pgbouncerFlag === 'true';
}

/**
 * Resolves TLS encryption enablement and certificate verification settings from URL parameters,
 * Neon host detection, and explicit environment flags.
 *
 * @param {URL} parsedUrl
 * @param {boolean|undefined} [explicitSsl]
 * @param {boolean|undefined} [explicitRejectUnauthorized]
 * @returns {{ sslEnabled: boolean, rejectUnauthorized: boolean }}
 */
export function resolveDatabaseSslSetting(parsedUrl, explicitSsl, explicitRejectUnauthorized) {
  const host = (parsedUrl?.hostname || '').toLowerCase();
  const sslMode = (parsedUrl?.searchParams?.get('sslmode') || '').trim().toLowerCase();
  const sslParam = (parsedUrl?.searchParams?.get('ssl') || '').trim().toLowerCase();

  const urlExplicitlyDisabled =
    (sslMode === 'disable' || sslParam === 'false' || sslParam === '0') && explicitSsl !== true;
  const urlRequiresSsl =
    sslMode === 'require' ||
    sslMode === 'verify-ca' ||
    sslMode === 'verify-full' ||
    sslMode === 'prefer' ||
    sslMode === 'no-verify' ||
    sslParam === 'true' ||
    sslParam === '1' ||
    host.endsWith('.neon.tech');

  const sslEnabled = urlExplicitlyDisabled
    ? false
    : Boolean(explicitSsl === true || urlRequiresSsl);

  const rejectUnauthorized =
    sslMode === 'no-verify'
      ? false
      : explicitRejectUnauthorized !== false;

  return { sslEnabled, rejectUnauthorized };
}

function buildEffectiveConnectionString(rawUrl, parsedUrl, sslEnabled, rejectUnauthorized) {
  const sslMode = (parsedUrl.searchParams.get('sslmode') || '').trim().toLowerCase();
  // pg-connection-string overwrites `ssl.rejectUnauthorized = false` when `?sslmode=require|verify-*`
  // remains in the URI; strip conflicting sslmode only when unverified TLS was explicitly requested.
  if (sslEnabled && !rejectUnauthorized && sslMode && sslMode !== 'no-verify') {
    const cleanUrl = new URL(parsedUrl.toString());
    cleanUrl.searchParams.delete('sslmode');
    return cleanUrl.toString();
  }
  return rawUrl;
}

/**
 * Validates and builds a `pg.Pool` configuration from runtime config or connection URI,
 * supporting both local PostgreSQL and Neon pooled/direct endpoints with TLS.
 * Never embeds or echoes raw connection credentials in thrown errors.
 *
 * @param {object|string} configOrUrl
 * @returns {import('pg').PoolConfig}
 */
export function buildPoolConfig(configOrUrl) {
  const inputUrl = typeof configOrUrl === 'string'
    ? configOrUrl
    : configOrUrl?.databaseUrl;

  const { rawUrl, parsedUrl } = parsePostgresUrl(inputUrl, 'DATABASE_URL');
  const isConfigObject = typeof configOrUrl === 'object' && configOrUrl !== null;

  const explicitSsl = isConfigObject && typeof configOrUrl.dbSsl === 'boolean'
    ? configOrUrl.dbSsl
    : undefined;
  const explicitReject = isConfigObject && typeof configOrUrl.dbSslRejectUnauthorized === 'boolean'
    ? configOrUrl.dbSslRejectUnauthorized
    : undefined;

  const { sslEnabled, rejectUnauthorized } = resolveDatabaseSslSetting(
    parsedUrl,
    explicitSsl,
    explicitReject
  );
  const pooled = isPooledPostgresUrl(parsedUrl);
  const timeoutMs = isConfigObject ? (configOrUrl.dbStatementTimeoutMs ?? 30_000) : 30_000;

  const poolConfig = {
    connectionString: buildEffectiveConnectionString(rawUrl, parsedUrl, sslEnabled, rejectUnauthorized),
    max: isConfigObject ? (configOrUrl.dbPoolMax ?? 10) : 10,
    idleTimeoutMillis: isConfigObject ? (configOrUrl.dbIdleTimeoutMs ?? 30_000) : 30_000,
    connectionTimeoutMillis: isConfigObject ? (configOrUrl.dbConnectionTimeoutMs ?? 15_000) : 15_000,
    keepAlive: true,
    keepAliveInitialDelayMillis: 10_000,
    query_timeout: timeoutMs,
    application_name: 'npm-sbom-tool-backend',
  };

  // PgBouncer transaction poolers (such as Neon `-pooler`) reject `statement_timeout` as a startup param.
  if (!pooled && timeoutMs > 0) {
    poolConfig.statement_timeout = timeoutMs;
  }

  if (sslEnabled) {
    poolConfig.ssl = {
      rejectUnauthorized,
    };
  }

  return poolConfig;
}
