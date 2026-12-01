const STATE_CHANGING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
const MULTIPART_UPLOAD_PATH_RE = /^\/projects\/[^/]+\/scans\/?$/;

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
 * Enforces same-origin and explicitly trusted cross-origin validation on state-changing
 * `/api` requests to defend cookie-based sessions against CSRF attacks while supporting
 * multipart uploads on `/api/projects/:id/scans` and split-origin frontend deployments.
 *
 * @param {object} config
 */
export function createCsrfMiddleware(config) {
  const configuredTrustedOrigins = new Set(config.trustedOrigins || []);

  return function csrfProtection(req, res, next) {
    if (!STATE_CHANGING_METHODS.has(req.method)) {
      return next();
    }

    const hostHeader = req.get?.('host') || req.headers.host;
    const protocol = (config.cookieSecure || req.secure || req.headers['x-forwarded-proto'] === 'https')
      ? 'https'
      : 'http';
    const hostOrigin = hostHeader ? parseOrigin(`${protocol}://${hostHeader}`) : null;

    const allowedOrigins = new Set(configuredTrustedOrigins);
    if (hostOrigin) {
      allowedOrigins.add(hostOrigin);
    }

    const originHeader = req.headers.origin;
    const requestOrigin = originHeader !== undefined ? parseOrigin(originHeader) : null;
    const secFetchSite = typeof req.headers['sec-fetch-site'] === 'string'
      ? req.headers['sec-fetch-site'].toLowerCase()
      : '';

    const isExplicitTrustedCrossOrigin = Boolean(
      requestOrigin && configuredTrustedOrigins.has(requestOrigin)
    );

    if (secFetchSite === 'cross-site' && !isExplicitTrustedCrossOrigin) {
      return res.status(403).json({
        success: false,
        error: 'Cross-site state-changing request rejected by CSRF protection.',
        code: 'CSRF_REJECTED',
      });
    }

    if (originHeader !== undefined) {
      if (!requestOrigin || !allowedOrigins.has(requestOrigin)) {
        return res.status(403).json({
          success: false,
          error: 'Origin mismatch rejected by CSRF protection.',
          code: 'CSRF_ORIGIN_MISMATCH',
        });
      }
    } else if (req.headers.referer !== undefined) {
      const refererOrigin = parseOrigin(req.headers.referer);
      if (!refererOrigin || !allowedOrigins.has(refererOrigin)) {
        return res.status(403).json({
          success: false,
          error: 'Referer mismatch rejected by CSRF protection.',
          code: 'CSRF_REFERER_MISMATCH',
        });
      }
    }

    const contentType = String(req.headers['content-type'] || '').toLowerCase();
    const allowsMultipart = MULTIPART_UPLOAD_PATH_RE.test(req.path || '');

    if (
      contentType.startsWith('application/x-www-form-urlencoded') ||
      contentType.startsWith('text/plain') ||
      (!allowsMultipart && contentType.startsWith('multipart/form-data'))
    ) {
      return res.status(415).json({
        success: false,
        error: allowsMultipart
          ? 'Unsupported Content-Type for scan upload.'
          : 'Unsupported Content-Type. Expected application/json.',
        code: 'UNSUPPORTED_MEDIA_TYPE',
      });
    }

    return next();
  };
}
