import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, before, beforeEach, describe, it } from 'node:test';
import { buildPoolConfig } from '../config/database.js';
import { loadConfig } from '../config/env.js';
import { startServer } from '../server.js';
import { sanitizeLogMessage } from '../utils/logSanitizer.js';
import { cleanupOrphanedTempProjects } from '../utils/uploadSecurity.js';
import {
  createHttpTestClient,
  createIsolatedTestPostgres,
  resetDatabaseTables,
  TEST_SECRET,
} from './helpers/pgTestHarness.js';

describe('Production configuration, CORS, proxy trust, SSL pooling, health checks, and cleanup', () => {
  let pgCluster;

  before(async () => {
    pgCluster = await createIsolatedTestPostgres();
  });

  after(async () => {
    if (pgCluster) await pgCluster.cleanup();
  });

  it('applies secure production defaults and validates strict CORS, SameSite=None, and SSL options', () => {
    const devCfg = loadConfig({
      skipDotEnv: true,
      nodeEnv: 'development',
      databaseUrl: pgCluster.databaseUrl,
    });
    assert.equal(devCfg.host, '127.0.0.1');
    assert.equal(devCfg.trustProxy, false);
    assert.equal(devCfg.cookieSecure, false);
    assert.equal(devCfg.cookieSameSite, 'Lax');

    const prodCfg = loadConfig({
      skipDotEnv: true,
      nodeEnv: 'production',
      databaseUrl: `${pgCluster.databaseUrl}?sslmode=require`,
      sessionSecret: 'prod_strong_random_secret_with_more_than_32_characters_xyz',
      frontendUrl: 'https://app.sbom.example/',
      corsAllowedOrigins: 'https://app.sbom.example, https://admin.sbom.example/',
      cookieSameSite: 'None',
    });
    assert.equal(prodCfg.host, '0.0.0.0');
    assert.equal(prodCfg.trustProxy, 1);
    assert.equal(prodCfg.cookieSecure, true);
    assert.equal(prodCfg.cookieSameSite, 'None');
    assert.equal(prodCfg.frontendUrl, 'https://app.sbom.example');
    assert.equal(prodCfg.dbSsl, true);

    const poolCfg = buildPoolConfig(prodCfg);
    assert.equal(poolCfg.ssl.rejectUnauthorized, true);
    assert.equal(poolCfg.statement_timeout, 30_000);

    assert.throws(
      () => loadConfig({
        skipDotEnv: true,
        nodeEnv: 'development',
        databaseUrl: pgCluster.databaseUrl,
        cookieSameSite: 'None',
        cookieSecure: false,
      }),
      /COOKIE_SAME_SITE=None requires HTTPS/i
    );

    assert.throws(
      () => loadConfig({
        skipDotEnv: true,
        nodeEnv: 'production',
        databaseUrl: pgCluster.databaseUrl,
        sessionSecret: 'prod_strong_random_secret_with_more_than_32_characters_xyz',
        corsAllowedOrigins: '*',
      }),
      /Wildcard "\*" is not permitted/i
    );
  });

  it('sanitizes secrets in log messages and cleans orphaned temporary upload workspaces safely', () => {
    const rawMsg = 'Failed connecting postgres://admin:SuperSecretPass!@db.internal:5432/sbom Bearer eyJhbGciOi.token client_secret=shh_secret';
    const clean = sanitizeLogMessage(rawMsg);
    assert.equal(clean.includes('SuperSecretPass!'), false);
    assert.equal(clean.includes('eyJhbGciOi.token'), false);
    assert.equal(clean.includes('shh_secret'), false);
    assert.match(clean, /postgresql:\/\/admin:\*\*\*@db\.internal:5432\/sbom/);

    const scratchRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'sbom-orphan-test-'));
    try {
      const staleDir = path.join(scratchRoot, 'sbom-scan-old123');
      const freshDir = path.join(scratchRoot, 'sbom-scan-fresh123');
      fs.mkdirSync(staleDir);
      fs.mkdirSync(freshDir);
      const oldDate = new Date(Date.now() - 8 * 60 * 60 * 1000);
      fs.utimesSync(staleDir, oldDate, oldDate);

      const cleaned = cleanupOrphanedTempProjects(scratchRoot, 6 * 60 * 60 * 1000);
      assert.equal(cleaned, 1);
      assert.equal(fs.existsSync(staleDir), false);
      assert.equal(fs.existsSync(freshDir), true);
    } finally {
      fs.rmSync(scratchRoot, { recursive: true, force: true });
    }
  });

  describe('Production Express CORS, proxy trust, security headers, cross-origin cookies, and health probes', () => {
    let serverCtx;
    let baseUrl;

    before(async () => {
      serverCtx = await startServer({
        skipDotEnv: true,
        nodeEnv: 'production',
        host: '127.0.0.1',
        port: 0,
        trustProxy: 1,
        databaseUrl: pgCluster.databaseUrl,
        sessionSecret: 'production_session_secret_at_least_32_characters_long_0001',
        frontendUrl: 'https://app.sbom.example',
        corsAllowedOrigins: 'https://app.sbom.example',
        cookieSameSite: 'None',
        cookieSecure: true,
        rateLimitOptions: { enabled: false },
      });
      baseUrl = `http://127.0.0.1:${serverCtx.server.address().port}`;
    });

    beforeEach(async () => {
      await resetDatabaseTables(serverCtx.pool);
    });

    after(async () => {
      if (serverCtx) await serverCtx.close();
    });

    it('enforces origin-validated CORS, proxy-aware HSTS, SameSite=None cookies, split OAuth redirects, and live/ready probes', async () => {
      const client = createHttpTestClient(baseUrl);

      // Health liveness and readiness
      const live = await client.request('GET', '/api/health/live');
      assert.equal(live.status, 200);
      assert.equal(live.json.status, 'ok');
      assert.equal(typeof live.json.uptimeSeconds, 'number');

      const health = await client.request('GET', '/api/health', {
        headers: { 'x-forwarded-proto': 'https' },
      });
      assert.equal(health.status, 200);
      assert.equal(health.json.database, 'connected');
      assert.match(health.headers.get('strict-transport-security') || '', /max-age=31536000/i);
      assert.equal(health.headers.get('cache-control'), 'no-store');

      // Preflight from allowed frontend origin succeeds cleanly
      const preflightOk = await client.request('OPTIONS', '/api/auth/register', {
        headers: { origin: 'https://app.sbom.example' },
      });
      assert.equal(preflightOk.status, 204);
      assert.equal(preflightOk.headers.get('access-control-allow-origin'), 'https://app.sbom.example');
      assert.equal(preflightOk.headers.get('access-control-allow-credentials'), 'true');

      // Preflight from unknown origin rejected
      const preflightBad = await client.request('OPTIONS', '/api/auth/register', {
        headers: { origin: 'https://evil.attacker.example' },
      });
      assert.equal(preflightBad.status, 403);
      assert.equal(preflightBad.json.code, 'CORS_FORBIDDEN');
      assert.equal(preflightBad.headers.get('access-control-allow-origin'), null);

      const badCrossPost = await client.request('POST', '/api/auth/login', {
        headers: { origin: 'https://evil.attacker.example', 'sec-fetch-site': 'cross-site' },
        json: { email: 'split@example.com', password: 'SplitStrongPassword9!' },
      });
      assert.equal(badCrossPost.status, 403);
      assert.equal(badCrossPost.json.code, 'CSRF_REJECTED');
      assert.equal(badCrossPost.headers.get('access-control-allow-origin'), null);

      // Trusted cross-site POST (split domain) succeeds with SameSite=None; Secure cookie
      const crossOriginReg = await client.request('POST', '/api/auth/register', {
        headers: {
          origin: 'https://app.sbom.example',
          'sec-fetch-site': 'cross-site',
          'x-forwarded-proto': 'https',
        },
        json: {
          name: 'Split Hosting User',
          email: 'split@example.com',
          password: 'SplitStrongPassword9!',
        },
      });
      assert.equal(crossOriginReg.status, 201);
      assert.equal(crossOriginReg.headers.get('access-control-allow-origin'), 'https://app.sbom.example');
      const setCookie = crossOriginReg.setCookies[0] || '';
      assert.match(setCookie, /SameSite=None/i);
      assert.match(setCookie, /Secure/i);
      assert.match(setCookie, /HttpOnly/i);

      // OAuth error redirect routes cleanly to configured external FRONTEND_URL
      const oauthRedir = await client.request('GET', '/api/auth/google?mode=signup');
      assert.equal(oauthRedir.status, 302);
      assert.equal(
        oauthRedir.headers.get('location'),
        'https://app.sbom.example/login.html?mode=signup&oauth_error=not_configured'
      );

      // Express trust proxy honors X-Forwarded-For IP resolution
      assert.equal(serverCtx.app.get('trust proxy'), 1);

      // Shutdown flag flips health probes cleanly to 503 during drain
      serverCtx.app.locals.isShuttingDown = true;
      const drainingHealth = await client.request('GET', '/api/health');
      const drainingLive = await client.request('GET', '/api/health/live');
      assert.equal(drainingHealth.status, 503);
      assert.equal(drainingHealth.json.status, 'shutting_down');
      assert.equal(drainingLive.status, 503);
      serverCtx.app.locals.isShuttingDown = false;
    });
  });
});
