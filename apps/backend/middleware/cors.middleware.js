function parseOrigin(urlValue) {
  if (typeof urlValue !== 'string' || !urlValue.trim()) return null;
  try {
    const parsed = new URL(urlValue);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
    return parsed.origin.toLowerCase();
  } catch {
    return null;
  }
}

/**
 * Enforces strict origin-validated CORS for `/api/*` routes.
 * Allows credentialed cross-origin requests strictly from explicitly configured
 * origins (`FRONTEND_URL`, `APP_ORIGIN`, `CORS_ALLOWED_ORIGINS`) — never wildcards.
 *
 * @param {object} config
 */
export function createCorsMiddleware(config) {
  const allowedOrigins = new Set(config.trustedOrigins || []);

  return function corsProtection(req, res, next) {
    res.setHeader('Vary', 'Origin');

    const rawOrigin = req.headers.origin;
    if (!rawOrigin) {
      if (req.method === 'OPTIONS') {
        return res.status(204).end();
      }
      return next();
    }

    const requestOrigin = parseOrigin(rawOrigin);
    const protocol = (config.cookieSecure || req.secure || req.headers['x-forwarded-proto'] === 'https')
      ? 'https'
      : 'http';
    const hostHeader = req.get?.('host') || req.headers.host;
    const sameHostOrigin = hostHeader ? parseOrigin(`${protocol}://${hostHeader}`) : null;

    const isSameOrigin = Boolean(requestOrigin && sameHostOrigin && requestOrigin === sameHostOrigin);
    const isAllowed = Boolean(requestOrigin && (isSameOrigin || allowedOrigins.has(requestOrigin)));

    if (!isAllowed) {
      if (req.method === 'OPTIONS') {
        return res.status(403).json({
          success: false,
          error: 'Cross-origin preflight request rejected by CORS policy.',
          code: 'CORS_FORBIDDEN',
        });
      }
      // Omit Access-Control-Allow-* headers; downstream CSRF middleware handles state-changing rejections.
      return next();
    }

    res.setHeader('Access-Control-Allow-Origin', rawOrigin);
    res.setHeader('Access-Control-Allow-Credentials', 'true');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-Requested-With');
    res.setHeader('Access-Control-Max-Age', '600');

    if (req.method === 'OPTIONS') {
      return res.status(204).end();
    }

    return next();
  };
}
