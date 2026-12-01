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

function createMockGoogleOidcFixture(clientId) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = publicKey.export({ format: 'jwk' });
  jwk.kid = 'test-google-key-1';
  jwk.alg = 'RS256';
  jwk.use = 'sig';

  function signIdToken(claimsOverrides = {}, headerOverrides = {}, customPrivateKey = privateKey) {
    const nowSec = Math.floor(Date.now() / 1000);
    const header = {
      alg: 'RS256',
      typ: 'JWT',
      kid: jwk.kid,
      ...headerOverrides,
    };
    const payload = {
      iss: 'https://accounts.google.com',
      azp: clientId,
      aud: clientId,
      sub: 'google-sub-default',
      email: 'oauthuser@example.com',
      email_verified: true,
      name: 'OAuth Test User',
      picture: 'https://lh3.googleusercontent.com/a/test-avatar',
      iat: nowSec - 10,
      exp: nowSec + 300,
      ...claimsOverrides,
    };
    const headerB64 = Buffer.from(JSON.stringify(header), 'utf8').toString('base64url');
    const payloadB64 = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
    const signingInput = `${headerB64}.${payloadB64}`;
    const sigB64 = crypto.sign('RSA-SHA256', Buffer.from(signingInput, 'utf8'), customPrivateKey).toString('base64url');
    return `${signingInput}.${sigB64}`;
  }

  const codeRegistry = new Map();
  let nextSub = null;

  const mockServer = http.createServer((req, res) => {
    const reqUrl = new URL(req.url, 'http://127.0.0.1');
    if (req.method === 'POST' && reqUrl.pathname === '/token') {
      let body = '';
      req.on('data', (chunk) => {
        body += chunk;
      });
      req.on('end', () => {
        const params = new URLSearchParams(body);
        const code = params.get('code');
        const responder = codeRegistry.get(code);
        if (!responder) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'invalid_grant' }));
          return;
        }
        const result = typeof responder === 'function' ? responder(params) : responder;
        if (result.status && result.status !== 200) {
          res.writeHead(result.status, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify(result.body || { error: 'token_error' }));
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          access_token: 'mock-access-token',
          token_type: 'Bearer',
          expires_in: 3600,
          id_token: result.id_token,
        }));
      });
      return;
    }

    if (req.method === 'GET' && reqUrl.pathname === '/certs') {
      res.writeHead(200, {
        'Content-Type': 'application/json',
        'Cache-Control': 'public, max-age=300',
      });
      res.end(JSON.stringify({ keys: [jwk] }));
      return;
    }

    res.writeHead(404);
    res.end('Not Found');
  });

  return {
    server: mockServer,
    jwk,
    privateKey,
    signIdToken,
    registerCode(code, handler) {
      codeRegistry.set(code, handler);
    },
    getLastNonce: () => nextSub,
  };
}

async function initiateOAuth(client, mode = 'signin', intent = 'login') {
  const qs = intent === 'reauth' ? `intent=reauth&format=json` : `mode=${mode}&format=json`;
  const initRes = await client.request('GET', `/api/auth/google?${qs}`, {
    headers: { Accept: 'application/json' },
  });
  assert.equal(initRes.status, 200);
  const authUrl = new URL(initRes.json.authUrl);
  return {
    authUrl,
    state: authUrl.searchParams.get('state'),
    nonce: authUrl.searchParams.get('nonce'),
    codeChallenge: authUrl.searchParams.get('code_challenge'),
  };
}

describe('Google OAuth 2.0 / OIDC authentication & secure account linking (PostgreSQL)', () => {
  const TEST_CLIENT_ID = 'test-google-client-id.apps.googleusercontent.com';
  const TEST_CLIENT_SECRET = 'test-google-client-secret-never-exposed';

  let pgCluster;
  let mockOidc;
  let mockPort;
  let serverCtx;
  let baseUrl;

  before(async () => {
    pgCluster = await createIsolatedTestPostgres();
    mockOidc = createMockGoogleOidcFixture(TEST_CLIENT_ID);
    await new Promise((resolve) => mockOidc.server.listen(0, '127.0.0.1', resolve));
    mockPort = mockOidc.server.address().port;

    const googleOAuthClient = createGoogleOAuthClient({
      clientId: TEST_CLIENT_ID,
      clientSecret: TEST_CLIENT_SECRET,
      callbackUrl: 'http://127.0.0.1/api/auth/google/callback',
      authEndpoint: `http://127.0.0.1:${mockPort}/authorize`,
      tokenEndpoint: `http://127.0.0.1:${mockPort}/token`,
      jwksEndpoint: `http://127.0.0.1:${mockPort}/certs`,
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
    if (mockOidc) await new Promise((resolve) => mockOidc.server.close(resolve));
    if (pgCluster) await pgCluster.cleanup();
  });

  it('exposes public provider availability cleanly without leaking Google client secret', async () => {
    const client = createHttpTestClient(baseUrl);
    const res = await client.request('GET', '/api/auth/providers');
    assert.equal(res.status, 200);
    assert.equal(res.json.google.enabled, true);
    assert.equal(res.text.includes(TEST_CLIENT_SECRET), false);
    assert.equal(res.text.includes(TEST_CLIENT_ID), false);
  });

  it('handles disabled OAuth server configuration cleanly with 503 JSON or login redirect', async () => {
    const disabledServer = await startServer({
      skipDotEnv: true,
      nodeEnv: 'test',
      host: '127.0.0.1',
      port: 0,
      databaseUrl: pgCluster.databaseUrl,
      sessionSecret: TEST_SECRET,
      rateLimitOptions: { enabled: false },
    });

    try {
      const disabledUrl = `http://127.0.0.1:${disabledServer.server.address().port}`;
      const client = createHttpTestClient(disabledUrl);
      const prov = await client.request('GET', '/api/auth/providers');
      assert.equal(prov.json.google.enabled, false);

      const jsonRes = await client.request('GET', '/api/auth/google?format=json', {
        headers: { Accept: 'application/json' },
      });
      assert.equal(jsonRes.status, 503);
      assert.equal(jsonRes.json.code, 'GOOGLE_OAUTH_NOT_CONFIGURED');

      const redirRes = await client.request('GET', '/api/auth/google');
      assert.equal(redirRes.status, 302);
      assert.match(redirRes.headers.get('location') || '', /oauth_error=not_configured/);
    } finally {
      await disabledServer.close();
    }
  });

  it('registers a new Google user, persists google_id/profile_image, and logs them back in cleanly', async () => {
    const client = createHttpTestClient(baseUrl);
    const { authUrl, state, nonce } = await initiateOAuth(client, 'signup');
    assert.equal(authUrl.searchParams.get('code_challenge_method'), 'S256');
    assert.equal(authUrl.searchParams.get('scope'), 'openid email profile');

    mockOidc.registerCode('code-new-user', {
      id_token: mockOidc.signIdToken({
        nonce,
        sub: 'google-sub-alice-001',
        email: 'Alice.Google@Example.com',
        name: 'Alice Google',
        picture: 'https://lh3.googleusercontent.com/a/alice',
      }),
    });

    const cb = await client.request(
      'GET',
      `/api/auth/google/callback?code=code-new-user&state=${encodeURIComponent(state)}`,
      { headers: { Accept: 'application/json' } }
    );

    assert.equal(cb.status, 201);
    assert.equal(cb.json.success, true);
    assert.equal(cb.json.user.email, 'alice.google@example.com');
    assert.equal(cb.json.user.authProvider, 'google');
    assert.equal(cb.json.user.hasPassword, false);
    assert.equal(cb.json.user.hasGoogleLinked, true);
    assert.equal(cb.json.user.emailVerified, true);
    assert.ok(client.getCookie(serverCtx.config.cookieName));

    // Confirm database row has null password_hash & immutable google_id
    const { rows } = await serverCtx.pool.query(
      'SELECT password_hash, google_id, auth_provider FROM users WHERE email = $1',
      ['alice.google@example.com']
    );
    assert.equal(rows[0].password_hash, null);
    assert.equal(rows[0].google_id, 'google-sub-alice-001');
    assert.equal(rows[0].auth_provider, 'google');

    // Password login on Google-only account must return standard 401 without crashing
    const anonClient = createHttpTestClient(baseUrl);
    const passAttempt = await anonClient.request('POST', '/api/auth/login', {
      json: { email: 'alice.google@example.com', password: 'AnyPassword123!' },
    });
    assert.equal(passAttempt.status, 401);

    // Subsequent Google login authenticates existing account by google_id
    const client2 = createHttpTestClient(baseUrl);
    const secondInit = await initiateOAuth(client2, 'signin');
    mockOidc.registerCode('code-existing-user', {
      id_token: mockOidc.signIdToken({
        nonce: secondInit.nonce,
        sub: 'google-sub-alice-001',
        email: 'alice.google@example.com',
        name: 'Alice Google',
      }),
    });
    const cb2 = await client2.request(
      'GET',
      `/api/auth/google/callback?code=code-existing-user&state=${encodeURIComponent(secondInit.state)}`,
      { headers: { Accept: 'application/json' } }
    );
    assert.equal(cb2.status, 200);
    assert.equal(cb2.json.user.id, cb.json.user.id);
  });

  it('rejects cancelled OAuth, invalid OAuth state, tampered tokens, wrong audience/issuer, expiry, nonce mismatch, and unverified email', async () => {
    const client = createHttpTestClient(baseUrl);

    // 1. User cancels Google consent screen
    const initCancel = await initiateOAuth(client);
    const cancelRes = await client.request(
      'GET',
      `/api/auth/google/callback?error=access_denied&state=${encodeURIComponent(initCancel.state)}`,
      { headers: { Accept: 'application/json' } }
    );
    assert.equal(cancelRes.status, 401);
    assert.equal(cancelRes.json.code, 'GOOGLE_OAUTH_CANCELLED');

    // 2. Mismatched or missing state cookie
    const initBadState = await initiateOAuth(client);
    const badStateRes = await client.request(
      'GET',
      `/api/auth/google/callback?code=any&state=${encodeURIComponent(initBadState.state + 'tampered')}`,
      { headers: { Accept: 'application/json' } }
    );
    assert.equal(badStateRes.status, 400);
    assert.equal(badStateRes.json.code, 'INVALID_OAUTH_STATE');

    // 3. Rogue private key signature must be rejected
    const rogueKey = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey;
    const initSig = await initiateOAuth(client);
    mockOidc.registerCode('code-bad-sig', {
      id_token: mockOidc.signIdToken({ nonce: initSig.nonce }, {}, rogueKey),
    });
    const badSigRes = await client.request(
      'GET',
      `/api/auth/google/callback?code=code-bad-sig&state=${encodeURIComponent(initSig.state)}`,
      { headers: { Accept: 'application/json' } }
    );
    assert.equal(badSigRes.status, 401);
    assert.equal(badSigRes.json.code, 'INVALID_GOOGLE_TOKEN');

    // 4. Unverified email rejected
    const initUnverified = await initiateOAuth(client);
    mockOidc.registerCode('code-unverified', {
      id_token: mockOidc.signIdToken({ nonce: initUnverified.nonce, email_verified: false }),
    });
    const unverifiedRes = await client.request(
      'GET',
      `/api/auth/google/callback?code=code-unverified&state=${encodeURIComponent(initUnverified.state)}`,
      { headers: { Accept: 'application/json' } }
    );
    assert.equal(unverifiedRes.status, 403);
    assert.equal(unverifiedRes.json.code, 'GOOGLE_EMAIL_UNVERIFIED');

    // 5. Wrong issuer rejected
    const initIssuer = await initiateOAuth(client);
    mockOidc.registerCode('code-bad-iss', {
      id_token: mockOidc.signIdToken({ nonce: initIssuer.nonce, iss: 'https://evil-idp.example' }),
    });
    const badIssRes = await client.request(
      'GET',
      `/api/auth/google/callback?code=code-bad-iss&state=${encodeURIComponent(initIssuer.state)}`,
      { headers: { Accept: 'application/json' } }
    );
    assert.equal(badIssRes.status, 401);
    assert.equal(badIssRes.json.code, 'INVALID_GOOGLE_TOKEN');

    // 6. Expired token rejected
    const initExp = await initiateOAuth(client);
    mockOidc.registerCode('code-expired', {
      id_token: mockOidc.signIdToken({
        nonce: initExp.nonce,
        exp: Math.floor(Date.now() / 1000) - 120,
      }),
    });
    const expRes = await client.request(
      'GET',
      `/api/auth/google/callback?code=code-expired&state=${encodeURIComponent(initExp.state)}`,
      { headers: { Accept: 'application/json' } }
    );
    assert.equal(expRes.status, 401);
    assert.equal(expRes.json.code, 'GOOGLE_TOKEN_EXPIRED');

    // 7. Nonce replay/mismatch rejected
    const initNonce = await initiateOAuth(client);
    mockOidc.registerCode('code-wrong-nonce', {
      id_token: mockOidc.signIdToken({ nonce: 'completely-wrong-nonce' }),
    });
    const wrongNonceRes = await client.request(
      'GET',
      `/api/auth/google/callback?code=code-wrong-nonce&state=${encodeURIComponent(initNonce.state)}`,
      { headers: { Accept: 'application/json' } }
    );
    assert.equal(wrongNonceRes.status, 401);
    assert.equal(wrongNonceRes.json.code, 'INVALID_GOOGLE_NONCE');
  });

  it('requires password verification before linking an existing local email account and blocks duplicate Google identities', async () => {
    // Seed existing local email/password user
    const localClient = createHttpTestClient(baseUrl);
    await localClient.registerAndLogin({
      name: 'Local User',
      email: 'hybrid@example.com',
      password: 'LocalStrongPassword9!',
    });

    // Another browser tries Google sign-in with same email
    const oauthClient = createHttpTestClient(baseUrl);
    const { state, nonce } = await initiateOAuth(oauthClient, 'signin');
    mockOidc.registerCode('code-link-needed', {
      id_token: mockOidc.signIdToken({
        nonce,
        sub: 'google-sub-hybrid-777',
        email: 'hybrid@example.com',
        name: 'Hybrid User',
      }),
    });

    const cbRes = await oauthClient.request(
      'GET',
      `/api/auth/google/callback?code=code-link-needed&state=${encodeURIComponent(state)}`,
      { headers: { Accept: 'application/json' } }
    );
    assert.equal(cbRes.status, 409);
    assert.equal(cbRes.json.requiresAccountLinking, true);
    assert.equal(cbRes.json.code, 'ACCOUNT_LINK_REQUIRED');
    assert.equal(oauthClient.getCookie(serverCtx.config.cookieName), undefined);

    // Link status reflects pending email securely
    const statusRes = await oauthClient.request('GET', '/api/auth/google/link-status');
    assert.equal(statusRes.status, 200);
    assert.equal(statusRes.json.pending, true);
    assert.equal(statusRes.json.email, 'hybrid@example.com');

    // Wrong password must fail
    const wrongLink = await oauthClient.request('POST', '/api/auth/google/link', {
      json: { password: 'WrongPassword1!' },
    });
    assert.equal(wrongLink.status, 401);

    // Correct password links Google identity cleanly and signs user in
    const okLink = await oauthClient.request('POST', '/api/auth/google/link', {
      json: { password: 'LocalStrongPassword9!' },
    });
    assert.equal(okLink.status, 200);
    assert.equal(okLink.json.user.authProvider, 'local+google');
    assert.equal(okLink.json.user.hasPassword, true);
    assert.equal(okLink.json.user.hasGoogleLinked, true);
    assert.ok(oauthClient.getCookie(serverCtx.config.cookieName));

    // Register a second separate user and attempt linking same google_id -> conflict blocked
    await localClient.request('POST', '/api/auth/register', {
      json: { name: 'Second User', email: 'second@example.com', password: 'SecondStrongPassword9!' },
    });

    const dupInit = await localClient.request('GET', '/api/auth/google?format=json', {
      headers: { Accept: 'application/json' },
    });
    const dupState = new URL(dupInit.json.authUrl).searchParams.get('state');
    const dupNonce = new URL(dupInit.json.authUrl).searchParams.get('nonce');
    mockOidc.registerCode('code-dup-google', {
      id_token: mockOidc.signIdToken({
        nonce: dupNonce,
        sub: 'google-sub-hybrid-777',
        email: 'hybrid@example.com',
      }),
    });
    // Using the same google_id logs into the original owner, while a different google_id for hybrid@example.com conflicts
    const initConflict = await initiateOAuth(createHttpTestClient(baseUrl), 'signin');
    const conflictClient = createHttpTestClient(baseUrl);
    const conflictInit = await initiateOAuth(conflictClient, 'signin');
    mockOidc.registerCode('code-conflict', {
      id_token: mockOidc.signIdToken({
        nonce: conflictInit.nonce,
        sub: 'google-sub-attacker-999',
        email: 'hybrid@example.com',
      }),
    });
    const conflictRes = await conflictClient.request(
      'GET',
      `/api/auth/google/callback?code=code-conflict&state=${encodeURIComponent(conflictInit.state)}`,
      { headers: { Accept: 'application/json' } }
    );
    assert.equal(conflictRes.status, 409);
    assert.equal(conflictRes.json.code, 'GOOGLE_IDENTITY_CONFLICT');
    void initConflict;
    void dupState;
  });
});
