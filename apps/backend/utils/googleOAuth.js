import crypto from 'node:crypto';
import { HttpError, normalizeEmail, validateEmail } from './validation.js';

export const GOOGLE_AUTH_ENDPOINT = 'https://accounts.google.com/o/oauth2/v2/auth';
export const GOOGLE_TOKEN_ENDPOINT = 'https://oauth2.googleapis.com/token';
export const GOOGLE_JWKS_ENDPOINT = 'https://www.googleapis.com/oauth2/v3/certs';

const VALID_ISSUERS = new Set([
  'https://accounts.google.com',
  'accounts.google.com',
]);

function timingSafeStringEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function decodeBase64UrlJson(segment, label) {
  try {
    const raw = Buffer.from(segment, 'base64url').toString('utf8');
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('Expected JSON object');
    }
    return parsed;
  } catch {
    throw new HttpError(401, `Invalid Google identity token (${label}).`, 'INVALID_GOOGLE_TOKEN');
  }
}

function parseMaxAgeSeconds(cacheControlHeader) {
  if (typeof cacheControlHeader !== 'string') return 3600;
  const match = cacheControlHeader.match(/max-age=(\d+)/i);
  if (!match) return 3600;
  const val = Number(match[1]);
  return Number.isFinite(val) && val > 0 ? Math.min(val, 86400) : 3600;
}

function sanitizeProfileImageUrl(rawUrl) {
  if (typeof rawUrl !== 'string') return null;
  const trimmed = rawUrl.trim();
  if (!trimmed || trimmed.length > 1024) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'https:') return null;
    return parsed.toString();
  } catch {
    return null;
  }
}

/**
 * Generates cryptographically random OAuth 2.0 / OIDC parameters (state, nonce, PKCE S256).
 */
export function createOAuthChallenge() {
  const state = crypto.randomBytes(32).toString('hex');
  const nonce = crypto.randomBytes(32).toString('hex');
  const codeVerifier = crypto.randomBytes(32).toString('base64url');
  const codeChallenge = crypto.createHash('sha256').update(codeVerifier).digest('base64url');
  return { state, nonce, codeVerifier, codeChallenge };
}

/**
 * Creates a Google OAuth 2.0 + OpenID Connect client supporting authorization code exchange,
 * JWKS retrieval with caching/rotation refetch, and cryptographic ID token validation.
 *
 * @param {object} deps
 * @param {string|null} deps.clientId
 * @param {string|null} deps.clientSecret
 * @param {string|null} deps.callbackUrl
 * @param {Function} [deps.fetchFn=globalThis.fetch]
 * @param {Function} [deps.jwksProvider] Optional custom async `() => { keys: JWK[] }` for deterministic testing.
 * @param {string} [deps.authEndpoint]
 * @param {string} [deps.tokenEndpoint]
 * @param {string} [deps.jwksEndpoint]
 * @param {number} [deps.clockSkewSec=30]
 */
export function createGoogleOAuthClient({
  clientId,
  clientSecret,
  callbackUrl,
  fetchFn = globalThis.fetch,
  jwksProvider = null,
  authEndpoint = GOOGLE_AUTH_ENDPOINT,
  tokenEndpoint = GOOGLE_TOKEN_ENDPOINT,
  jwksEndpoint = GOOGLE_JWKS_ENDPOINT,
  clockSkewSec = 30,
}) {
  let cachedKeys = null;
  let cacheExpiresAtMs = 0;

  function isEnabled() {
    return Boolean(clientId && clientSecret && callbackUrl);
  }

  function assertConfigured() {
    if (!isEnabled()) {
      throw new HttpError(
        503,
        'Google Sign-In is not configured on this server yet.',
        'GOOGLE_OAUTH_NOT_CONFIGURED'
      );
    }
  }

  function buildAuthorizationUrl({ state, nonce, codeChallenge, loginHint }) {
    assertConfigured();
    const params = new URLSearchParams({
      client_id: clientId,
      redirect_uri: callbackUrl,
      response_type: 'code',
      scope: 'openid email profile',
      state,
      nonce,
      code_challenge: codeChallenge,
      code_challenge_method: 'S256',
      prompt: 'select_account',
    });
    if (typeof loginHint === 'string' && loginHint.trim()) {
      params.set('login_hint', loginHint.trim());
    }
    return `${authEndpoint}?${params.toString()}`;
  }

  async function fetchJsonWithTimeout(url, options = {}, timeoutMs = 10_000) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetchFn(url, {
        ...options,
        signal: controller.signal,
      });
      const text = await res.text();
      let data = null;
      try {
        data = text ? JSON.parse(text) : null;
      } catch {
        data = null;
      }
      return { res, data };
    } finally {
      clearTimeout(timer);
    }
  }

  async function exchangeAuthorizationCode({ code, codeVerifier }) {
    assertConfigured();
    if (typeof code !== 'string' || !code.trim()) {
      throw new HttpError(400, 'Missing Google authorization code.', 'MISSING_OAUTH_CODE');
    }

    const body = new URLSearchParams({
      code: code.trim(),
      client_id: clientId,
      client_secret: clientSecret,
      redirect_uri: callbackUrl,
      grant_type: 'authorization_code',
    });
    if (codeVerifier) {
      body.set('code_verifier', codeVerifier);
    }

    let result;
    try {
      result = await fetchJsonWithTimeout(tokenEndpoint, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Accept: 'application/json',
        },
        body: body.toString(),
      });
    } catch {
      throw new HttpError(502, 'Unable to reach Google authentication service.', 'GOOGLE_OAUTH_NETWORK_ERROR');
    }

    if (!result.res?.ok || !result.data || typeof result.data !== 'object') {
      throw new HttpError(401, 'Google authorization code could not be verified.', 'GOOGLE_TOKEN_EXCHANGE_FAILED');
    }

    if (typeof result.data.id_token !== 'string' || !result.data.id_token.trim()) {
      throw new HttpError(401, 'Google response did not contain a valid identity token.', 'INVALID_GOOGLE_TOKEN');
    }

    return result.data;
  }

  async function loadJwks(forceRefresh = false) {
    if (typeof jwksProvider === 'function') {
      const custom = await jwksProvider();
      const keys = Array.isArray(custom?.keys) ? custom.keys : [];
      if (keys.length === 0) {
        throw new HttpError(502, 'Google signing keys are temporarily unavailable.', 'GOOGLE_JWKS_UNAVAILABLE');
      }
      return keys;
    }

    if (!forceRefresh && Array.isArray(cachedKeys) && Date.now() < cacheExpiresAtMs) {
      return cachedKeys;
    }

    let result;
    try {
      result = await fetchJsonWithTimeout(jwksEndpoint, {
        method: 'GET',
        headers: { Accept: 'application/json' },
      });
    } catch {
      throw new HttpError(502, 'Unable to retrieve Google signing keys.', 'GOOGLE_JWKS_UNAVAILABLE');
    }

    const keys = Array.isArray(result.data?.keys) ? result.data.keys : [];
    if (!result.res?.ok || keys.length === 0) {
      throw new HttpError(502, 'Google signing keys are temporarily unavailable.', 'GOOGLE_JWKS_UNAVAILABLE');
    }

    const maxAgeSec = parseMaxAgeSeconds(result.res.headers?.get?.('cache-control'));
    cachedKeys = keys;
    cacheExpiresAtMs = Date.now() + maxAgeSec * 1000;
    return keys;
  }

  async function findSigningJwk(kid, alg) {
    let keys = await loadJwks(false);
    let match = keys.find((k) => k && k.kid === kid && (!k.alg || k.alg === alg));
    if (!match && !jwksProvider) {
      keys = await loadJwks(true);
      match = keys.find((k) => k && k.kid === kid && (!k.alg || k.alg === alg));
    }
    return match || null;
  }

  /**
   * Cryptographically verifies a Google OpenID Connect ID token against Google JWKS,
   * validates issuer, audience, expiration, nonce, and verified email claims.
   */
  async function verifyIdToken(idToken, { expectedNonce } = {}) {
    assertConfigured();
    if (typeof idToken !== 'string' || idToken.length > 16384) {
      throw new HttpError(401, 'Invalid Google identity token.', 'INVALID_GOOGLE_TOKEN');
    }

    const parts = idToken.split('.');
    if (parts.length !== 3 || parts.some((p) => !p)) {
      throw new HttpError(401, 'Malformed Google identity token.', 'INVALID_GOOGLE_TOKEN');
    }

    const [headerB64, payloadB64, sigB64] = parts;
    const header = decodeBase64UrlJson(headerB64, 'header');
    const payload = decodeBase64UrlJson(payloadB64, 'payload');

    if (header.alg !== 'RS256' && header.alg !== 'ES256') {
      throw new HttpError(401, 'Unsupported Google token signature algorithm.', 'INVALID_GOOGLE_TOKEN');
    }
    if (typeof header.kid !== 'string' || !header.kid.trim()) {
      throw new HttpError(401, 'Google token is missing key identifier.', 'INVALID_GOOGLE_TOKEN');
    }

    const jwk = await findSigningJwk(header.kid, header.alg);
    if (!jwk) {
      throw new HttpError(401, 'Unable to match Google token signing key.', 'INVALID_GOOGLE_TOKEN');
    }

    let signatureVerified = false;
    try {
      const publicKey = crypto.createPublicKey({ key: jwk, format: 'jwk' });
      const signingInput = Buffer.from(`${headerB64}.${payloadB64}`, 'utf8');
      const signature = Buffer.from(sigB64, 'base64url');
      if (header.alg === 'RS256') {
        signatureVerified = crypto.verify('RSA-SHA256', signingInput, publicKey, signature);
      } else {
        signatureVerified = crypto.verify(
          'sha256',
          signingInput,
          { key: publicKey, dsaEncoding: 'ieee-p1363' },
          signature
        );
      }
    } catch {
      signatureVerified = false;
    }

    if (!signatureVerified) {
      throw new HttpError(401, 'Google identity token signature check failed.', 'INVALID_GOOGLE_TOKEN');
    }

    const nowSec = Math.floor(Date.now() / 1000);

    if (typeof payload.iss !== 'string' || !VALID_ISSUERS.has(payload.iss)) {
      throw new HttpError(401, 'Invalid Google token issuer.', 'INVALID_GOOGLE_TOKEN');
    }

    const audOk = Array.isArray(payload.aud)
      ? payload.aud.includes(clientId) && (!payload.azp || payload.azp === clientId)
      : payload.aud === clientId;
    if (!audOk) {
      throw new HttpError(401, 'Google token audience mismatch.', 'INVALID_GOOGLE_TOKEN');
    }

    if (typeof payload.exp !== 'number' || !Number.isFinite(payload.exp) || payload.exp <= nowSec - clockSkewSec) {
      throw new HttpError(401, 'Google identity token has expired.', 'GOOGLE_TOKEN_EXPIRED');
    }

    if (payload.nbf !== undefined) {
      if (typeof payload.nbf !== 'number' || !Number.isFinite(payload.nbf) || payload.nbf > nowSec + clockSkewSec) {
        throw new HttpError(401, 'Google identity token is not yet valid.', 'INVALID_GOOGLE_TOKEN');
      }
    }

    if (payload.iat !== undefined) {
      if (typeof payload.iat !== 'number' || !Number.isFinite(payload.iat) || payload.iat > nowSec + clockSkewSec + 300) {
        throw new HttpError(401, 'Google identity token issued-at claim is invalid.', 'INVALID_GOOGLE_TOKEN');
      }
    }

    if (expectedNonce !== undefined) {
      if (typeof payload.nonce !== 'string' || !timingSafeStringEqual(payload.nonce, expectedNonce)) {
        throw new HttpError(401, 'Google token nonce mismatch.', 'INVALID_GOOGLE_NONCE');
      }
    }

    if (typeof payload.sub !== 'string' || !payload.sub.trim() || payload.sub.length > 255) {
      throw new HttpError(401, 'Google token is missing subject identifier.', 'INVALID_GOOGLE_TOKEN');
    }

    if (payload.email_verified !== true) {
      throw new HttpError(
        403,
        'Your Google account email address is not verified and cannot be used to sign in.',
        'GOOGLE_EMAIL_UNVERIFIED'
      );
    }

    const emailCheck = validateEmail(normalizeEmail(payload.email || ''));
    if (!emailCheck.valid) {
      throw new HttpError(401, 'Google token does not contain a valid email address.', 'INVALID_GOOGLE_TOKEN');
    }

    const rawName = typeof payload.name === 'string' ? payload.name.trim() : '';
    const safeName = (rawName.replace(/[\u0000-\u001f\u007f]/g, '') || emailCheck.value.split('@')[0] || 'Google User').slice(0, 100);

    return {
      googleId: payload.sub.trim(),
      email: emailCheck.value,
      emailVerified: true,
      name: safeName.length >= 2 ? safeName : `${safeName} User`.slice(0, 100),
      profileImage: sanitizeProfileImageUrl(payload.picture),
    };
  }

  return {
    isEnabled,
    buildAuthorizationUrl,
    exchangeAuthorizationCode,
    verifyIdToken,
  };
}
