import { clearSessionCookie, parseCookies, setSessionCookie } from '../utils/cookies.js';

/**
 * Creates Express controller handlers for authentication workflows.
 *
 * @param {object} deps
 * @param {ReturnType<import('../services/auth.service.js').createAuthService>} deps.authService
 * @param {ReturnType<import('../services/session.service.js').createSessionService>} deps.sessionService
 * @param {object} deps.config
 */
export function createAuthController({ authService, sessionService, config }) {
  async function register(req, res) {
    const { user, rawToken } = await authService.registerUser(req.body);
    setSessionCookie(res, rawToken, config, req);

    return res.status(201).json({
      success: true,
      message: 'Registration successful',
      user,
    });
  }

  async function login(req, res) {
    const { user, rawToken } = await authService.loginUser(req.body);
    setSessionCookie(res, rawToken, config, req);

    return res.status(200).json({
      success: true,
      message: 'Login successful',
      user,
    });
  }

  async function logout(req, res) {
    const cookies = parseCookies(req.headers.cookie);
    const token = cookies[config.cookieName];
    if (token) {
      await sessionService.deleteSessionByToken(token);
    }

    clearSessionCookie(res, config, req);

    return res.status(200).json({
      success: true,
      message: 'Logout successful',
    });
  }

  async function me(req, res) {
    return res.status(200).json({
      authenticated: true,
      user: req.user,
    });
  }

  return {
    register,
    login,
    logout,
    me,
  };
}
