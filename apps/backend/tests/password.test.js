import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import { after, before, beforeEach, describe, it } from 'node:test';
import { startServer } from '../server.js';
import { createGoogleOAuthClient } from '../utils/googleOAuth.js';
import {
  createHttpTestClient,
  createIsolatedTestPostgres,
  resetDatabaseTables,
  TEST_SECRET,
} from './helpers/pgTestHarness.js';

function createGoogleTokenIssuer(clientId) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = publicKey.export({ format: 'jwk' });
  jwk.kid = 'pw-test-key-1';
  jwk.alg = 'RS256';
  jwk.use = 'sig';

  const codes = new Map();
  const server = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://127.0.0.1');
    if (req.method === 'POST' && u.pathname === '/token') {
      let body = '';
      req.on('data', (d) => { body += d; });
      req.on('end', () => {
        const params = new URLSearchParams(body);
        const token = codes.get(params.get('code'));
        res.writeHead(token ? 200 : 400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(token ? { id_token: token } : { error: 'invalid_grant' }));
      });
      return;
    }
    if (req.method === 'GET' && u.pathname === '/certs') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ keys: [jwk] }));
      return;
    }
    res.writeHead(404);
    res.end();
  });

  function signIdToken({ nonce, sub, email, name }) {
    const now = Math.floor(Date.now() / 1000);
    const headerB64 = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT', kid: jwk.kid })).toString('base64url');
    const payloadB64 = Buffer.from(JSON.stringify({
      iss: 'https://accounts.google.com',
      aud: clientId,
      azp: clientId,
      sub,
      email,
      email_verified: true,
      name,
      iat: now - 10,
      exp: now + 300,
      nonce,
    })).toString('base64url');
    const sig = crypto.sign('RSA-SHA256', Buffer.from(`${headerB64}.${payloadB64}`), privateKey).toString('base64url');
    return `${headerB64}.${payloadB64}.${sig}`;
  }

  return { server, codes, signIdToken };
}

describe('Password management API: change-password, Google set-password, validation, and session invalidation', () => {
  const TEST_CLIENT_ID = 'pw-test-client.apps.googleusercontent.com';
  const TEST_CLIENT_SECRET = 'pw-test-secret';

  let pgCluster;
  let issuer;
  let serverCtx;
  let baseUrl;

  before(async () => {
    pgCluster = await createIsolatedTestPostgres();
    issuer = createGoogleTokenIssuer(TEST_CLIENT_ID);
    await new Promise((resolve) => issuer.server.listen(0, '127.0.0.1', resolve));
    const issuerPort = issuer.server.address().port;

    const googleOAuthClient = createGoogleOAuthClient({
      clientId: TEST_CLIENT_ID,
      clientSecret: TEST_CLIENT_SECRET,
      callbackUrl: 'http://127.0.0.1/api/auth/google/callback',
      authEndpoint: `http://127.0.0.1:${issuerPort}/authorize`,
      tokenEndpoint: `http://127.0.0.1:${issuerPort}/token`,
      jwksEndpoint: `http://127.0.0.1:${issuerPort}/certs`,
    });

    serverCtx = await startServer({
      skipDotEnv: true,
      nodeEnv: 'test',
      host: '127.0.0.1',
      port: 0,
      databaseUrl: pgCluster.databaseUrl,
      sessionSecret: TEST_SECRET,
      googleClientId: TEST_CLIENT_ID,
      googleClientSecret: TEST_CLIENT_SECRET,
      googleCallbackUrl: 'http://127.0.0.1/api/auth/google/callback',
      googleOAuthClient,
      rateLimitOptions: { enabled: false },
    });

    baseUrl = `http://127.0.0.1:${serverCtx.server.address().port}`;
  });

  beforeEach(async () => {
    await resetDatabaseTables(serverCtx.pool);
  });

  after(async () => {
    if (serverCtx) await serverCtx.close();
    if (issuer) await new Promise((resolve) => issuer.server.close(resolve));
    if (pgCluster) await pgCluster.cleanup();
  });

  it('rejects unauthorized requests and validates current/weak/mismatched/identical passwords', async () => {
    const anon = createHttpTestClient(baseUrl);
    const unauth = await anon.request('POST', '/api/auth/change-password', {
      json: { currentPassword: 'OldPassword1!', newPassword: 'NewPassword2!', confirmNewPassword: 'NewPassword2!' },
    });
    assert.equal(unauth.status, 401);

    const client = createHttpTestClient(baseUrl);
    await client.registerAndLogin({
      name: 'Password Policy User',
      email: 'policy@example.com',
      password: 'InitialStrong1!',
    });

    const wrongCurr = await client.request('POST', '/api/auth/change-password', {
      json: { currentPassword: 'WrongPassword1!', newPassword: 'UpdatedStrong2!', confirmNewPassword: 'UpdatedStrong2!' },
    });
    assert.equal(wrongCurr.status, 401);
    assert.equal(wrongCurr.json.code, 'INVALID_CURRENT_PASSWORD');

    const weakPass = await client.request('POST', '/api/auth/change-password', {
      json: { currentPassword: 'InitialStrong1!', newPassword: 'weak', confirmNewPassword: 'weak' },
    });
    assert.equal(weakPass.status, 400);
    assert.equal(weakPass.json.code, 'WEAK_PASSWORD');

    const mismatch = await client.request('POST', '/api/auth/change-password', {
      json: { currentPassword: 'InitialStrong1!', newPassword: 'UpdatedStrong2!', confirmNewPassword: 'DifferentStrong3!' },
    });
    assert.equal(mismatch.status, 400);
    assert.equal(mismatch.json.code, 'PASSWORD_MISMATCH');

    const samePass = await client.request('POST', '/api/auth/change-password', {
      json: { currentPassword: 'InitialStrong1!', newPassword: 'InitialStrong1!', confirmNewPassword: 'InitialStrong1!' },
    });
    assert.equal(samePass.status, 400);
    assert.equal(samePass.json.code, 'SAME_PASSWORD');

    const alreadySet = await client.request('POST', '/api/auth/set-password', {
      json: { newPassword: 'UpdatedStrong2!', confirmNewPassword: 'UpdatedStrong2!' },
    });
    assert.equal(alreadySet.status, 409);
    assert.equal(alreadySet.json.code, 'PASSWORD_ALREADY_SET');
  });

  it('updates PostgreSQL scrypt password_hash, keeps current session, revokes other sessions, and authenticates with new password', async () => {
    const primaryClient = createHttpTestClient(baseUrl);
    const reg = await primaryClient.request('POST', '/api/auth/register', {
      json: {
        name: 'Multi Session User',
        email: 'sessions@example.com',
        password: 'OldPassword123!',
      },
    });
    assert.equal(reg.status, 201);

    // Open a second independent session for the same user
    const secondaryClient = createHttpTestClient(baseUrl);
    const login2 = await secondaryClient.request('POST', '/api/auth/login', {
      json: { email: 'sessions@example.com', password: 'OldPassword123!' },
    });
    assert.equal(login2.status, 200);
    assert.equal((await secondaryClient.request('GET', '/api/auth/me')).status, 200);

    const changeRes = await primaryClient.request('POST', '/api/auth/change-password', {
      json: {
        currentPassword: 'OldPassword123!',
        newPassword: 'RotatedPassword456!',
        confirmNewPassword: 'RotatedPassword456!',
      },
    });
    assert.equal(changeRes.status, 200);
    assert.equal(changeRes.json.success, true);
    assert.equal(changeRes.json.revokedOtherSessions, 1);

    // Current session stays valid
    const primaryMe = await primaryClient.request('GET', '/api/auth/me');
    assert.equal(primaryMe.status, 200);

    // Other session must be invalidated
    const secondaryMe = await secondaryClient.request('GET', '/api/auth/me');
    assert.equal(secondaryMe.status, 401);

    // Old password rejected, new password accepted
    const verifyClient = createHttpTestClient(baseUrl);
    assert.equal(
      (await verifyClient.request('POST', '/api/auth/login', {
        json: { email: 'sessions@example.com', password: 'OldPassword123!' },
      })).status,
      401
    );
    assert.equal(
      (await verifyClient.request('POST', '/api/auth/login', {
        json: { email: 'sessions@example.com', password: 'RotatedPassword456!' },
      })).status,
      200
    );
  });

  it('requires verified Google identity before setting a local password on Google-only accounts and preserves Google sign-in', async () => {
    const googleClient1 = createHttpTestClient(baseUrl);
    const init1 = await googleClient1.request('GET', '/api/auth/google?mode=signup&format=json', {
      headers: { Accept: 'application/json' },
    });
    const url1 = new URL(init1.json.authUrl);
    issuer.codes.set('g-setpw-1', issuer.signIdToken({
      nonce: url1.searchParams.get('nonce'),
      sub: 'google-only-sub-555',
      email: 'googleonly@example.com',
      name: 'Google Only Dev',
    }));

    const cb1 = await googleClient1.request(
      'GET',
      `/api/auth/google/callback?code=g-setpw-1&state=${encodeURIComponent(url1.searchParams.get('state'))}`,
      { headers: { Accept: 'application/json' } }
    );
    assert.equal(cb1.status, 201);
    assert.equal(cb1.json.user.hasPassword, false);
    assert.equal(cb1.json.user.reauthVerified, true);

    // Calling change-password on Google-only account returns PASSWORD_NOT_SET
    const cpFail = await googleClient1.request('POST', '/api/auth/change-password', {
      json: { currentPassword: 'DoesNotExist1!', newPassword: 'NewLocalPassword9!', confirmNewPassword: 'NewLocalPassword9!' },
    });
    assert.equal(cpFail.status, 400);
    assert.equal(cpFail.json.code, 'PASSWORD_NOT_SET');

    // Expire reauth_expires_at in DB to verify guard against stale unverified session
    await serverCtx.pool.query(
      'UPDATE sessions SET reauth_expires_at = NOW() - INTERVAL \'5 minutes\' WHERE user_id = $1',
      [cb1.json.user.id]
    );

    const staleSet = await googleClient1.request('POST', '/api/auth/set-password', {
      json: { newPassword: 'NewLocalPassword9!', confirmNewPassword: 'NewLocalPassword9!' },
    });
    assert.equal(staleSet.status, 403);
    assert.equal(staleSet.json.code, 'REAUTH_REQUIRED');

    // Re-authenticate with mismatched Google account -> rejected
    const reauthMismatchInit = await googleClient1.request('GET', '/api/auth/google?intent=reauth&format=json', {
      headers: { Accept: 'application/json' },
    });
    const reauthMismatchUrl = new URL(reauthMismatchInit.json.authUrl);
    issuer.codes.set('g-reauth-bad', issuer.signIdToken({
      nonce: reauthMismatchUrl.searchParams.get('nonce'),
      sub: 'different-google-sub',
      email: 'attacker@example.com',
      name: 'Attacker',
    }));
    const mismatchCb = await googleClient1.request(
      'GET',
      `/api/auth/google/callback?code=g-reauth-bad&state=${encodeURIComponent(reauthMismatchUrl.searchParams.get('state'))}`,
      { headers: { Accept: 'application/json' } }
    );
    assert.equal(mismatchCb.status, 403);
    assert.equal(mismatchCb.json.code, 'GOOGLE_IDENTITY_MISMATCH');

    // Re-authenticate with matching Google identity -> succeeds -> set-password works!
    const reauthOkInit = await googleClient1.request('GET', '/api/auth/google?intent=reauth&format=json', {
      headers: { Accept: 'application/json' },
    });
    const reauthOkUrl = new URL(reauthOkInit.json.authUrl);
    issuer.codes.set('g-reauth-ok', issuer.signIdToken({
      nonce: reauthOkUrl.searchParams.get('nonce'),
      sub: 'google-only-sub-555',
      email: 'googleonly@example.com',
      name: 'Google Only Dev',
    }));
    const okReauthCb = await googleClient1.request(
      'GET',
      `/api/auth/google/callback?code=g-reauth-ok&state=${encodeURIComponent(reauthOkUrl.searchParams.get('state'))}`,
      { headers: { Accept: 'application/json' } }
    );
    assert.equal(okReauthCb.status, 200);
    assert.equal(okReauthCb.json.reauthenticated, true);

    const setRes = await googleClient1.request('POST', '/api/auth/set-password', {
      json: { newPassword: 'NewLocalPassword9!', confirmNewPassword: 'NewLocalPassword9!' },
    });
    assert.equal(setRes.status, 200);
    assert.equal(setRes.json.user.hasPassword, true);
    assert.equal(setRes.json.user.hasGoogleLinked, true);
    assert.equal(setRes.json.user.authProvider, 'local+google');

    // Both password login AND Google OAuth login work seamlessly afterward!
    const passLoginClient = createHttpTestClient(baseUrl);
    const pwRes = await passLoginClient.request('POST', '/api/auth/login', {
      json: { email: 'googleonly@example.com', password: 'NewLocalPassword9!' },
    });
    assert.equal(pwRes.status, 200);

    const gLoginClient = createHttpTestClient(baseUrl);
    const initG = await gLoginClient.request('GET', '/api/auth/google?mode=signin&format=json', {
      headers: { Accept: 'application/json' },
    });
    const urlG = new URL(initG.json.authUrl);
    issuer.codes.set('g-after-setpw', issuer.signIdToken({
      nonce: urlG.searchParams.get('nonce'),
      sub: 'google-only-sub-555',
      email: 'googleonly@example.com',
      name: 'Google Only Dev',
    }));
    const cbG = await gLoginClient.request(
      'GET',
      `/api/auth/google/callback?code=g-after-setpw&state=${encodeURIComponent(urlG.searchParams.get('state'))}`,
      { headers: { Accept: 'application/json' } }
    );
    assert.equal(cbG.status, 200);
    assert.equal(cbG.json.user.id, cb1.json.user.id);
  });
});
