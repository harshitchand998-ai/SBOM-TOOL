/**
 * Validates and builds a `pg.Pool` configuration from runtime config or connection URL.
 * Never embeds or echoes raw connection credentials in thrown errors.
 *
 * @param {object|string} configOrUrl
 * @returns {import('pg').PoolConfig}
 */
export function buildPoolConfig(configOrUrl) {
  const rawUrl = typeof configOrUrl === 'string'
    ? configOrUrl
    : configOrUrl?.databaseUrl;

  if (typeof rawUrl !== 'string' || rawUrl.trim() === '') {
    throw new Error('PostgreSQL DATABASE_URL must be configured.');
  }

  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new Error('Invalid DATABASE_URL format. Expected a valid postgresql:// connection URI.');
  }

  if (parsed.protocol !== 'postgresql:' && parsed.protocol !== 'postgres:') {
    throw new Error(`Unsupported database protocol "${parsed.protocol}". PostgreSQL (postgresql://) is required.`);
  }

  const dbName = parsed.pathname.replace(/^\//, '');
  if (!dbName) {
    throw new Error('DATABASE_URL must specify a target database name.');
  }

  const poolConfig = {
    connectionString: rawUrl.trim(),
    max: typeof configOrUrl === 'object' ? (configOrUrl.dbPoolMax ?? 10) : 10,
    idleTimeoutMillis: 30_000,
    connectionTimeoutMillis: 10_000,
    application_name: 'npm-sbom-tool-backend',
  };

  if (typeof configOrUrl === 'object' && configOrUrl.dbSsl) {
    poolConfig.ssl = { rejectUnauthorized: true };
  }

  return poolConfig;
}
