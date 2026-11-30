import assert from 'node:assert/strict';
import http from 'node:http';
import { after, before, beforeEach, describe, it } from 'node:test';
import { startServer } from '../server.js';
import {
  createHttpTestClient,
  createIsolatedTestPostgres,
  resetDatabaseTables,
  TEST_SECRET,
} from './helpers/pgTestHarness.js';

describe('Authentication API, sessions, security protections, and static UI serving (PostgreSQL)', () => {
  let pgCluster;
  let serverCtx;
  let baseUrl;

  before(async () => {
    pgCluster = await createIsolatedTestPostgres();
    serverCtx = await startServer({
      skipDotEnv: true,
      nodeEnv: 'test',
      host: '127.0.0.1',
      port: 0,
      databaseUrl: pgCluster.databaseUrl,
      sessionSecret: TEST_SECRET,
      sessionTtlHours: 24,
      rateLimitOptions: { windowMs: 60_000, maxRequests: 50 },
    });
    const addr = serverCtx.server.address();
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  beforeEach(async () => {
    await resetDatabaseTables(serverCtx.pool);
  });

  after(async () => {
    if (serverCtx) {
      await serverCtx.close();
    }
    if (pgCluster) {
      await pgCluster.cleanup();
    }
  });

  it('reports live PostgreSQL connectivity on /api/health', async () => {
    const client = createHttpTestClient(baseUrl);
    const res = await client.request('GET', '/api/health');
    assert.equal(res.status, 200);
    assert.equal(res.json.status, 'ok');
    assert.equal(res.json.database, 'connected');
  });

  it('serves static Frontend pages/assets and blocks directory traversal outside Frontend/', async () => {
    const client = createHttpTestClient(baseUrl);

    for (const route of ['/', '/index.html', '/login.html', '/dashboard.html', '/about.html']) {
      const res = await client.request('GET', route);
      assert.equal(res.status, 200, `Expected 200 for ${route}`);
      assert.match(res.text, /<!DOCTYPE html>/i);
    }

    const css = await client.request('GET', '/assets/theme.css');
    assert.equal(css.status, 200);
    assert.match(css.headers.get('content-type') || '', /text\/css/);

    const traversal = await new Promise((resolve, reject) => {
      const url = new URL(baseUrl);
      const req = http.request(
        {
          hostname: url.hostname,
          port: url.port,
          path: '/../package.json',
          method: 'GET',
        },
        (res) => {
          let body = '';
          res.on('data', (chunk) => {
            body += chunk;
          });
          res.on('end', () => resolve({ status: res.statusCode, body }));
        }
      );
      req.on('error', reject);
      req.end();
    });

    assert.ok([400, 403, 404].includes(traversal.status));
    assert.equal(traversal.body.includes('"ajv-formats"') || traversal.body.includes('"express"'), false);

    const backendLeak = await client.request('GET', '/backend/config/env.js');
    assert.equal(backendLeak.status, 404);
  });

  it('registers users with scrypt password hashing, sets HTTP-only cookie, and prevents leaks', async () => {
    const client = createHttpTestClient(baseUrl);
    const reg = await client.request('POST', '/api/auth/register', {
      json: {
        name: 'Kira Dev',
        email: 'kira@example.com',
        password: 'StrongPassword9!',
      },
    });

    assert.equal(reg.status, 201);
    assert.equal(reg.json.success, true);
    assert.equal(reg.json.user.email, 'kira@example.com');
    assert.equal(reg.json.user.passwordHash, undefined);
    assert.equal(reg.json.user.password_hash, undefined);

    const cookieHeader = reg.setCookies[0] || '';
    assert.match(cookieHeader, /HttpOnly/i);
    assert.match(cookieHeader, /SameSite=Lax/i);

    const { rows } = await serverCtx.pool.query(
      'SELECT password_hash FROM users WHERE email = $1',
      ['kira@example.com']
    );
    assert.equal(rows.length, 1);
    assert.match(rows[0].password_hash, /^scrypt\$/);

    const dup = await client.request('POST', '/api/auth/register', {
      json: {
        name: 'Kira Clone',
        email: 'KIRA@example.com',
        password: 'StrongPassword9!',
      },
    });
    assert.equal(dup.status, 409);
  });

  it('validates registration/login payloads and handles malformed JSON cleanly', async () => {
    const client = createHttpTestClient(baseUrl);

    const badEmail = await client.request('POST', '/api/auth/register', {
      json: { name: 'Bad', email: 'not-an-email', password: 'Password123!' },
    });
    assert.equal(badEmail.status, 400);

    const weakPass = await client.request('POST', '/api/auth/register', {
      json: { name: 'Weak', email: 'weak@example.com', password: 'short' },
    });
    assert.equal(weakPass.status, 400);

    const malformed = await client.request('POST', '/api/auth/login', {
      headers: { 'content-type': 'application/json' },
      body: '{"email": "broken"',
    });
    assert.equal(malformed.status, 400);
    assert.equal(malformed.json.code, 'INVALID_JSON');
  });

  it('logs in cleanly, rejects invalid credentials and SQLi attempts, and protects private routes', async () => {
    const client = createHttpTestClient(baseUrl);
    await client.request('POST', '/api/auth/register', {
      json: { name: 'Auth User', email: 'auth@example.com', password: 'ValidPass42!' },
    });

    await client.request('POST', '/api/auth/logout');
    const unauthMe = await client.request('GET', '/api/auth/me');
    assert.equal(unauthMe.status, 401);

    const unauthProt = await client.request('GET', '/api/protected');
    assert.equal(unauthProt.status, 401);

    const sqli = await client.request('POST', '/api/auth/login', {
      json: { email: "' OR 1=1 --", password: "' OR '1'='1" },
    });
    assert.ok([400, 401].includes(sqli.status));

    const quotedLookup = await client.request('POST', '/api/auth/login', {
      json: { email: "admin'--@example.com", password: "' OR '1'='1" },
    });
    assert.equal(quotedLookup.status, 401);

    const wrongPw = await client.request('POST', '/api/auth/login', {
      json: { email: 'auth@example.com', password: 'WrongPassword1!' },
    });
    assert.equal(wrongPw.status, 401);

    const login = await client.request('POST', '/api/auth/login', {
      json: { email: 'auth@example.com', password: 'ValidPass42!' },
    });
    assert.equal(login.status, 200);

    const me = await client.request('GET', '/api/auth/me');
    assert.equal(me.status, 200);
    assert.equal(me.json.authenticated, true);
    assert.equal(me.json.user.email, 'auth@example.com');

    const prot = await client.request('GET', '/api/protected');
    assert.equal(prot.status, 200);
    assert.equal(prot.json.user.email, 'auth@example.com');

    // Tampered session token must fail
    const realCookie = client.getCookie(serverCtx.config.cookieName);
    client.setCookie(serverCtx.config.cookieName, `${realCookie}_tampered`);
    const tampered = await client.request('GET', '/api/auth/me');
    assert.equal(tampered.status, 401);

    // Restore valid session and test logout invalidation
    client.setCookie(serverCtx.config.cookieName, realCookie);
    const logout = await client.request('POST', '/api/auth/logout');
    assert.equal(logout.status, 200);

    client.setCookie(serverCtx.config.cookieName, realCookie);
    const afterLogout = await client.request('GET', '/api/auth/me');
    assert.equal(afterLogout.status, 401);
  });

  it('enforces CSRF Origin, Sec-Fetch-Site, and Content-Type checks on API mutations', async () => {
    const client = createHttpTestClient(baseUrl);
    await client.registerAndLogin({
      name: 'CSRF Tester',
      email: 'csrf@example.com',
      password: 'Password99!',
    });

    const badOrigin = await client.request('POST', '/api/projects', {
      headers: { origin: 'https://evil.attacker.example' },
      json: { name: 'Evil Project' },
    });
    assert.equal(badOrigin.status, 403);
    assert.equal(badOrigin.json.code, 'CSRF_ORIGIN_MISMATCH');

    const crossSite = await client.request('POST', '/api/projects', {
      headers: { 'sec-fetch-site': 'cross-site' },
      json: { name: 'Cross Site Project' },
    });
    assert.equal(crossSite.status, 403);
    assert.equal(crossSite.json.code, 'CSRF_REJECTED');

    const plainType = await client.request('POST', '/api/projects', {
      headers: { 'content-type': 'text/plain' },
      body: '{"name":"Plain"}',
    });
    assert.equal(plainType.status, 415);

    const multipartOnAuth = await client.request('POST', '/api/auth/login', {
      headers: { 'content-type': 'multipart/form-data; boundary=abc' },
      body: '--abc--\r\n',
    });
    assert.equal(multipartOnAuth.status, 415);
  });

  it('sets Secure cookie attributes in production HTTPS mode', async () => {
    const prodServer = await startServer({
      skipDotEnv: true,
      nodeEnv: 'production',
      host: '127.0.0.1',
      port: 0,
      databaseUrl: pgCluster.databaseUrl,
      sessionSecret: 'prod_very_strong_random_session_secret_9876543210',
    });

    try {
      const prodAddr = prodServer.server.address();
      const prodUrl = `http://127.0.0.1:${prodAddr.port}`;
      const prodClient = createHttpTestClient(prodUrl);
      const reg = await prodClient.request('POST', '/api/auth/register', {
        headers: {
          origin: `https://127.0.0.1:${prodAddr.port}`,
          'x-forwarded-proto': 'https',
        },
        json: {
          name: 'Prod User',
          email: 'prod@example.com',
          password: 'ProdPassword123!',
        },
      });
      assert.equal(reg.status, 201);
      const cookie = reg.setCookies[0] || '';
      assert.match(cookie, /HttpOnly/i);
      assert.match(cookie, /SameSite=Lax/i);
      assert.match(cookie, /Secure/i);
    } finally {
      await prodServer.close();
    }
  });

  it('enforces auth rate limiting when login attempts exceed configured threshold', async () => {
    const tightServer = await startServer({
      skipDotEnv: true,
      nodeEnv: 'test',
      host: '127.0.0.1',
      port: 0,
      databaseUrl: pgCluster.databaseUrl,
      sessionSecret: TEST_SECRET,
      rateLimitOptions: { windowMs: 60_000, maxRequests: 3 },
    });

    try {
      const tightUrl = `http://127.0.0.1:${tightServer.server.address().port}`;
      const client = createHttpTestClient(tightUrl);
      for (let i = 0; i < 3; i++) {
        const res = await client.request('POST', '/api/auth/login', {
          json: { email: 'nobody@example.com', password: 'WrongPassword1!' },
        });
        assert.equal(res.status, 401);
      }
      const blocked = await client.request('POST', '/api/auth/login', {
        json: { email: 'nobody@example.com', password: 'WrongPassword1!' },
      });
      assert.equal(blocked.status, 429);
      assert.equal(blocked.json.success, false);
      assert.ok(blocked.headers.get('retry-after'));
    } finally {
      await tightServer.close();
    }
  });
});
