import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import pg from 'pg';

const { Client } = pg;

export const TEST_SECRET = 'phase2_test_session_secret_with_at_least_32_characters_12345';

function resolvePgBinary(name) {
  const candidates = [
    path.join('/opt/homebrew/bin', name),
    path.join('/usr/local/bin', name),
    name,
  ];
  for (const bin of candidates) {
    if (bin === name || fs.existsSync(bin)) {
      return bin;
    }
  }
  return name;
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.unref();
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      server.close((err) => {
        if (err) reject(err);
        else resolve(port);
      });
    });
  });
}

function sanitizeDbName(name) {
  return name.replace(/[^a-zA-Z0-9_]/g, '_').toLowerCase();
}

/**
 * Starts an isolated PostgreSQL test database for a single test suite.
 *
 * - If `TEST_DATABASE_URL` is set in the environment, creates an isolated temporary database
 *   inside that PostgreSQL instance and drops it on `cleanup()`.
 * - Otherwise, bootstraps an ephemeral local PostgreSQL cluster inside `os.tmpdir()` using
 *   `initdb` and `pg_ctl` on an isolated ephemeral TCP port, never touching host/dev databases.
 */
export async function createIsolatedTestPostgres(options = {}) {
  const enableSsl = options?.ssl === true;
  const externalTestUrl = process.env.TEST_DATABASE_URL?.trim();
  const dbName = sanitizeDbName(`sbom_test_${process.pid}_${Math.random().toString(36).slice(2, 10)}`);

  if (externalTestUrl && !enableSsl) {
    const baseUrl = new URL(externalTestUrl);
    const adminUrl = new URL(baseUrl.toString());
    adminUrl.pathname = '/postgres';

    const adminClient = new Client({ connectionString: adminUrl.toString() });
    await adminClient.connect();
    try {
      await adminClient.query(`CREATE DATABASE "${dbName}"`);
    } finally {
      await adminClient.end();
    }

    const suiteUrl = new URL(baseUrl.toString());
    suiteUrl.pathname = `/${dbName}`;

    return {
      databaseUrl: suiteUrl.toString(),
      cleanup: async () => {
        const dropClient = new Client({ connectionString: adminUrl.toString() });
        await dropClient.connect();
        try {
          await dropClient.query(
            `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()`,
            [dbName]
          );
          await dropClient.query(`DROP DATABASE IF EXISTS "${dbName}"`);
        } finally {
          await dropClient.end();
        }
      },
    };
  }

  const initdbBin = resolvePgBinary('initdb');
  const pgCtlBin = resolvePgBinary('pg_ctl');
  const rootDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pg-'));
  const dataDir = path.join(rootDir, 'data');
  const sockDir = path.join(rootDir, 'sock');
  const logFile = path.join(rootDir, 'postgres.log');
  fs.mkdirSync(sockDir, { recursive: true, mode: 0o700 });

  const port = await getFreePort();
  let stopped = false;

  const syncStop = () => {
    if (stopped) return;
    stopped = true;
    try {
      execFileSync(pgCtlBin, ['-D', dataDir, '-m', 'immediate', '-w', 'stop'], {
        stdio: 'ignore',
      });
    } catch {
      // Ignore already-stopped errors during teardown
    }
    try {
      fs.rmSync(rootDir, { recursive: true, force: true });
    } catch {
      // Best-effort cleanup
    }
  };

  process.once('exit', syncStop);

  try {
    execFileSync(
      initdbBin,
      ['-D', dataDir, '-U', 'postgres', '-A', 'trust', '--encoding=UTF8', '--locale=C'],
      { stdio: 'pipe' }
    );

    const serverOptionsList = [
      '-h 127.0.0.1',
      `-p ${port}`,
      `-k ${sockDir}`,
      '-c shared_buffers=16MB',
      '-c max_connections=40',
      '-c fsync=off',
      '-c synchronous_commit=off',
      '-c full_page_writes=off',
    ];

    if (enableSsl) {
      const keyPath = path.join(dataDir, 'server.key');
      const crtPath = path.join(dataDir, 'server.crt');
      execFileSync(
        'openssl',
        [
          'req',
          '-new',
          '-x509',
          '-days',
          '1',
          '-nodes',
          '-out',
          crtPath,
          '-keyout',
          keyPath,
          '-subj',
          '/CN=127.0.0.1',
          '-addext',
          'subjectAltName=IP:127.0.0.1,DNS:localhost',
        ],
        { stdio: 'pipe' }
      );
      fs.chmodSync(keyPath, 0o600);
      fs.writeFileSync(
        path.join(dataDir, 'pg_hba.conf'),
        ['local all all trust', 'hostssl all all 127.0.0.1/32 trust', 'hostssl all all ::1/128 trust'].join('\n') + '\n',
        'utf8'
      );
      serverOptionsList.push('-c ssl=on', '-c ssl_cert_file=server.crt', '-c ssl_key_file=server.key');
    }

    const serverOptions = serverOptionsList.join(' ');

    execFileSync(
      pgCtlBin,
      ['-D', dataDir, '-l', logFile, '-w', '-t', '20', '-o', serverOptions, 'start'],
      { stdio: 'pipe' }
    );

    const adminClient = new Client({
      connectionString: `postgresql://postgres@127.0.0.1:${port}/postgres`,
      ...(enableSsl ? { ssl: { rejectUnauthorized: false } } : {}),
    });
    await adminClient.connect();
    try {
      await adminClient.query(`CREATE DATABASE "${dbName}"`);
    } finally {
      await adminClient.end();
    }

    return {
      databaseUrl: `postgresql://postgres@127.0.0.1:${port}/${dbName}`,
      sslEnabled: enableSsl,
      cleanup: async () => {
        process.removeListener('exit', syncStop);
        syncStop();
      },
    };
  } catch (err) {
    syncStop();
    const logContent = fs.existsSync(logFile) ? fs.readFileSync(logFile, 'utf8') : '';
    throw new Error(
      `Failed to start isolated PostgreSQL test cluster: ${err.message}\n${logContent}`
    );
  }
}

/**
 * Truncates all application tables between tests inside a migrated database.
 *
 * @param {import('pg').Pool} pool
 */
export async function resetDatabaseTables(pool) {
  await pool.query('TRUNCATE TABLE scan_results, scans, projects, sessions, users CASCADE');
}

/**
 * Reads `package.json`, lockfiles, etc. recursively from a fixture folder matching
 * frontend folder upload semantics so integration tests mirror browser uploads.
 *
 * @param {string} rootDir
 * @returns {Array<{ relativePath: string, buffer: Buffer }>}
 */
export function collectUploadableFixtureFiles(rootDir) {
  const allowedNames = new Set([
    'package.json',
    'package-lock.json',
    'npm-shrinkwrap.json',
    'yarn.lock',
    'pnpm-lock.yaml',
    'bun.lock',
    'bun.lockb',
  ]);
  const entries = [];

  function walk(dir, relPrefix) {
    const dirents = fs.readdirSync(dir, { withFileTypes: true });
    for (const dirent of dirents) {
      if (dirent.name === 'node_modules' || dirent.name === '.git') continue;
      const fullPath = path.join(dir, dirent.name);
      const relPath = relPrefix ? `${relPrefix}/${dirent.name}` : dirent.name;
      if (dirent.isDirectory()) {
        walk(fullPath, relPath);
      } else if (dirent.isFile() && allowedNames.has(dirent.name.toLowerCase())) {
        entries.push({
          relativePath: relPath,
          buffer: fs.readFileSync(fullPath),
        });
      }
    }
  }

  walk(rootDir, '');
  return entries;
}

/**
 * Builds a raw `multipart/form-data` payload preserving exact filenames/fields
 * for adversarial path traversal and header boundary security tests.
 *
 * @param {Array<{ name: string, value?: string, filename?: string, contentType?: string, data?: Buffer|string }>} parts
 * @returns {{ contentType: string, body: Buffer }}
 */
export function buildRawMultipartBody(parts) {
  const boundary = `----sbomTestBoundary${Math.random().toString(16).slice(2)}`;
  const chunks = [];

  for (const part of parts) {
    chunks.push(Buffer.from(`--${boundary}\r\n`, 'utf8'));
    if (part.filename !== undefined) {
      const ct = part.contentType || 'application/octet-stream';
      chunks.push(
        Buffer.from(
          `Content-Disposition: form-data; name="${part.name}"; filename="${part.filename}"\r\n` +
            `Content-Type: ${ct}\r\n\r\n`,
          'utf8'
        )
      );
      chunks.push(Buffer.isBuffer(part.data) ? part.data : Buffer.from(part.data ?? '', 'utf8'));
      chunks.push(Buffer.from('\r\n', 'utf8'));
    } else {
      chunks.push(
        Buffer.from(`Content-Disposition: form-data; name="${part.name}"\r\n\r\n`, 'utf8')
      );
      chunks.push(Buffer.from(String(part.value ?? ''), 'utf8'));
      chunks.push(Buffer.from('\r\n', 'utf8'));
    }
  }

  chunks.push(Buffer.from(`--${boundary}--\r\n`, 'utf8'));
  return {
    contentType: `multipart/form-data; boundary=${boundary}`,
    body: Buffer.concat(chunks),
  };
}

/**
 * Stateful cookie-jar HTTP client for integration tests against the local Express server.
 *
 * @param {string} baseUrl
 */
export function createHttpTestClient(baseUrl) {
  const cookies = new Map();

  function captureCookies(response) {
    const rawCookies = response.headers.getSetCookie
      ? response.headers.getSetCookie()
      : response.headers.get('set-cookie')
        ? [response.headers.get('set-cookie')]
        : [];

    for (const entry of rawCookies) {
      if (!entry) continue;
      const firstPart = entry.split(';')[0];
      const eqIdx = firstPart.indexOf('=');
      if (eqIdx <= 0) continue;
      const name = firstPart.slice(0, eqIdx).trim();
      const val = firstPart.slice(eqIdx + 1).trim();
      if (!val || /max-age=0/i.test(entry)) {
        cookies.delete(name);
      } else {
        cookies.set(name, val);
      }
    }
    return rawCookies;
  }

  function cookieHeader() {
    if (cookies.size === 0) return '';
    return Array.from(cookies.entries())
      .map(([k, v]) => `${k}=${v}`)
      .join('; ');
  }

  async function request(method, urlPath, options = {}) {
    const headers = new Headers(options.headers || {});
    const cookieVal = cookieHeader();
    if (cookieVal && !headers.has('cookie') && !options.skipCookies) {
      headers.set('cookie', cookieVal);
    }

    if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(method.toUpperCase()) && !options.omitOrigin) {
      if (!headers.has('origin')) {
        headers.set('origin', baseUrl);
      }
    }

    let body = options.body;
    if (options.json !== undefined) {
      body = JSON.stringify(options.json);
      if (!headers.has('content-type')) {
        headers.set('content-type', 'application/json');
      }
    }

    const res = await fetch(`${baseUrl}${urlPath}`, {
      method,
      headers,
      body,
      redirect: 'manual',
    });

    const setCookies = captureCookies(res);
    const text = await res.text();
    let json = null;
    try {
      json = text ? JSON.parse(text) : null;
    } catch {
      json = null;
    }

    return {
      status: res.status,
      headers: res.headers,
      setCookies,
      text,
      json,
    };
  }

  async function uploadParts(projectId, parts, options = {}) {
    const { contentType, body } = buildRawMultipartBody(parts);
    return request('POST', `/api/projects/${projectId}/scans`, {
      ...options,
      headers: {
        ...(options.headers || {}),
        'content-type': contentType,
      },
      body,
    });
  }

  async function uploadFiles(projectId, fileEntries, options = {}) {
    const parts = [];
    for (const entry of fileEntries) {
      parts.push({
        name: 'files',
        filename: entry.filename || path.posix.basename(entry.relativePath),
        contentType: entry.contentType || 'application/octet-stream',
        data: entry.buffer ?? entry.data ?? '',
      });
    }
    if (!options.omitPathsField) {
      for (const entry of fileEntries) {
        parts.push({
          name: 'paths',
          value: entry.relativePath,
        });
      }
    }
    return uploadParts(projectId, parts, options);
  }

  async function registerAndLogin({ name, email, password }) {
    const reg = await request('POST', '/api/auth/register', {
      json: { name, email, password },
    });
    if (reg.status !== 201) {
      throw new Error(`Register failed (${reg.status}): ${reg.text}`);
    }
    const login = await request('POST', '/api/auth/login', {
      json: { email, password },
    });
    if (login.status !== 200) {
      throw new Error(`Login failed (${login.status}): ${login.text}`);
    }
    return login.json.user;
  }

  async function waitForScan(scanId, { timeoutMs = 15000, intervalMs = 50 } = {}) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      const res = await request('GET', `/api/scans/${scanId}/status`);
      if (res.status === 200 && (res.json.scan.status === 'completed' || res.json.scan.status === 'failed')) {
        return res.json.scan;
      }
      await new Promise((r) => setTimeout(r, intervalMs));
    }
    throw new Error(`Timed out waiting for scan ${scanId} after ${timeoutMs}ms`);
  }

  return {
    cookies,
    request,
    uploadParts,
    uploadFiles,
    registerAndLogin,
    waitForScan,
    getCookie(name) {
      return cookies.get(name);
    },
    setCookie(name, value) {
      cookies.set(name, value);
    },
  };
}
