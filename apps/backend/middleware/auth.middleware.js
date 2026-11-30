import { clearSessionCookie, parseCookies } from '../utils/cookies.js';

/**
 * Builds authentication middlewares for verifying async PostgreSQL session cookies.
 *
 * @param {object} deps
 * @param {ReturnType<import('../services/session.service.js').createSessionService>} deps.sessionService
 * @param {object} deps.config
 */
export function createAuthMiddleware({ sessionService, config }) {
  /**
   * Optionally resolves session user when a valid cookie is present.
   */
  async function attachAuth(req, _res, next) {
    const cookies = parseCookies(req.headers.cookie);
    const token = cookies[config.cookieName];

    if (!token) {
      req.user = null;
      req.session = null;
      return next();
    }

    const verified = await sessionService.verifySessionToken(token);
    if (!verified) {
      req.user = null;
      req.session = null;
      return next();
    }

    req.user = verified.user;
    req.session = verified.session;
    req.sessionToken = token;
    return next();
  }

  /**
   * Protects endpoints by requiring a valid, non-expired server session.
   */
  async function requireAuth(req, res, next) {
    const cookies = parseCookies(req.headers.cookie);
    const token = cookies[config.cookieName];

    if (!token) {
      return res.status(401).json({
        success: false,
        authenticated: false,
        error: 'Authentication required.',
        code: 'UNAUTHORIZED',
      });
    }

    const verified = await sessionService.verifySessionToken(token);
    if (!verified) {
      clearSessionCookie(res, config, req);
      return res.status(401).json({
        success: false,
        authenticated: false,
        error: 'Session is invalid or has expired.',
        code: 'SESSION_EXPIRED',
      });
    }

    req.user = verified.user;
    req.session = verified.session;
    req.sessionToken = token;
    return next();
  }

  return { attachAuth, requireAuth };
}
