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

/**
 * Attaches the authenticated session cookie onto an Express response.
 */
export function setSessionCookie(res, token, config, req = null) {
  const isHttps = Boolean(
    config.cookieSecure ||
    req?.secure ||
    req?.headers?.['x-forwarded-proto'] === 'https'
  );
  const maxAgeSeconds = Math.floor(config.sessionTtlMs / 1000);
  const expires = new Date(Date.now() + config.sessionTtlMs);

  const headerValue = formatCookieHeader(config.cookieName, token, {
    path: '/',
    httpOnly: true,
    sameSite: 'Lax',
    secure: isHttps,
    maxAgeSeconds,
    expires,
  });

  res.append('Set-Cookie', headerValue);
}

/**
 * Clears the session cookie from the browser.
 */
export function clearSessionCookie(res, config, req = null) {
  const isHttps = Boolean(
    config.cookieSecure ||
    req?.secure ||
    req?.headers?.['x-forwarded-proto'] === 'https'
  );

  const headerValue = formatCookieHeader(config.cookieName, '', {
    path: '/',
    httpOnly: true,
    sameSite: 'Lax',
    secure: isHttps,
    maxAgeSeconds: 0,
    expires: new Date(0),
  });

  res.append('Set-Cookie', headerValue);
}
