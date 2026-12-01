import crypto from 'node:crypto';

/**
 * Parses an HTTP Cookie header string into a key-value map.
 *
 * @param {string|undefined} cookieHeader
 * @returns {Record<string, string>}
 */
export function parseCookies(cookieHeader) {
  const cookies = {};
  if (typeof cookieHeader !== 'string' || cookieHeader.trim() === '') {
    return cookies;
  }

  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;

    const rawName = part.slice(0, idx).trim();
    const rawValue = part.slice(idx + 1).trim();
    if (!rawName) continue;

    try {
      cookies[rawName] = decodeURIComponent(rawValue);
    } catch {
      cookies[rawName] = rawValue;
    }
  }

  return cookies;
}

/**
 * Formats a Set-Cookie header string for an HTTP-only session cookie.
 *
 * @param {string} name
 * @param {string} value
 * @param {object} [options={}]
 * @returns {string}
 */
export function formatCookieHeader(name, value, options = {}) {
  const segments = [`${name}=${encodeURIComponent(value)}`];
  segments.push(`Path=${options.path || '/'}`);

  if (typeof options.maxAgeSeconds === 'number' && Number.isFinite(options.maxAgeSeconds)) {
    const maxAge = Math.max(0, Math.floor(options.maxAgeSeconds));
    segments.push(`Max-Age=${maxAge}`);
    if (options.expires instanceof Date) {
      segments.push(`Expires=${options.expires.toUTCString()}`);
    }
  } else if (options.expires instanceof Date) {
    segments.push(`Expires=${options.expires.toUTCString()}`);
  }

  if (options.httpOnly !== false) {
    segments.push('HttpOnly');
  }

  segments.push(`SameSite=${options.sameSite || 'Lax'}`);

  if (options.secure) {
    segments.push('Secure');
  }

  return segments.join('; ');
}

function resolveCookiePolicy(config, req = null) {
  const sameSite = config.cookieSameSite || 'Lax';
  const isHttps = Boolean(
    sameSite === 'None' ||
    config.cookieSecure ||
    req?.secure ||
    req?.headers?.['x-forwarded-proto'] === 'https'
  );
  return { sameSite, isHttps };
}

/**
 * Attaches the authenticated session cookie onto an Express response.
 */
export function setSessionCookie(res, token, config, req = null) {
  const { sameSite, isHttps } = resolveCookiePolicy(config, req);
  const maxAgeSeconds = Math.floor(config.sessionTtlMs / 1000);
  const expires = new Date(Date.now() + config.sessionTtlMs);

  const headerValue = formatCookieHeader(config.cookieName, token, {
    path: '/',
    httpOnly: true,
    sameSite,
    secure: isHttps,
    maxAgeSeconds,
    expires,
  });

  res.append('Set-Cookie', headerValue);
}

/**
 * Clears any named cookie from the browser cleanly using the same security attributes.
 */
export function clearNamedCookie(res, cookieName, config, req = null) {
  const { sameSite, isHttps } = resolveCookiePolicy(config, req);

  const headerValue = formatCookieHeader(cookieName, '', {
    path: '/',
    httpOnly: true,
    sameSite,
    secure: isHttps,
    maxAgeSeconds: 0,
    expires: new Date(0),
  });

  res.append('Set-Cookie', headerValue);
}

/**
 * Clears the session cookie from the browser.
 */
export function clearSessionCookie(res, config, req = null) {
  clearNamedCookie(res, config.cookieName, config, req);
}

/**
 * Signs a short-lived JSON payload using HMAC-SHA256 for ephemeral OAuth state/link cookies.
 */
export function signCookiePayload(payload, secret, ttlMs = 10 * 60 * 1000) {
  const envelope = {
    ...payload,
    exp: Date.now() + ttlMs,
  };
  const bodyB64 = Buffer.from(JSON.stringify(envelope), 'utf8').toString('base64url');
  const sigB64 = crypto.createHmac('sha256', secret).update(bodyB64).digest('base64url');
  return `${bodyB64}.${sigB64}`;
}

/**
 * Verifies an HMAC-SHA256 signed ephemeral cookie payload and rejects expired or tampered cookies.
 */
export function verifySignedCookiePayload(rawValue, secret) {
  if (typeof rawValue !== 'string' || !rawValue.includes('.')) return null;
  const parts = rawValue.split('.');
  if (parts.length !== 2 || !parts[0] || !parts[1]) return null;

  const [bodyB64, providedSig] = parts;
  const expectedSig = crypto.createHmac('sha256', secret).update(bodyB64).digest('base64url');
  const bufA = Buffer.from(providedSig, 'utf8');
  const bufB = Buffer.from(expectedSig, 'utf8');
  if (bufA.length !== bufB.length || !crypto.timingSafeEqual(bufA, bufB)) {
    return null;
  }

  try {
    const parsed = JSON.parse(Buffer.from(bodyB64, 'base64url').toString('utf8'));
    if (!parsed || typeof parsed !== 'object' || typeof parsed.exp !== 'number' || parsed.exp <= Date.now()) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

/**
 * Writes an HMAC-signed HttpOnly SameSite=Lax cookie onto the response.
 */
export function setSignedEphemeralCookie(res, cookieName, payload, config, req = null, ttlMs = 10 * 60 * 1000) {
  const { sameSite, isHttps } = resolveCookiePolicy(config, req);
  const signedValue = signCookiePayload(payload, config.sessionSecret, ttlMs);
  const maxAgeSeconds = Math.max(1, Math.floor(ttlMs / 1000));
  const expires = new Date(Date.now() + ttlMs);

  const headerValue = formatCookieHeader(cookieName, signedValue, {
    path: '/',
    httpOnly: true,
    sameSite,
    secure: isHttps,
    maxAgeSeconds,
    expires,
  });

  res.append('Set-Cookie', headerValue);
}
