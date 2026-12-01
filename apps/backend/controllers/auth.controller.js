import { ALLOWED_UPLOAD_FILENAMES } from '../utils/uploadSecurity.js';
import {
  clearNamedCookie,
  clearSessionCookie,
  parseCookies,
  setSessionCookie,
  setSignedEphemeralCookie,
  verifySignedCookiePayload,
} from '../utils/cookies.js';

export const OAUTH_STATE_COOKIE = 'sbom_oauth_state';
export const OAUTH_LINK_COOKIE = 'sbom_oauth_link';

const OAUTH_ERROR_QUERY_MAP = {
  GOOGLE_OAUTH_CANCELLED: 'access_denied',
  INVALID_OAUTH_STATE: 'invalid_state',
  MISSING_OAUTH_CODE: 'missing_code',
  GOOGLE_EMAIL_UNVERIFIED: 'unverified_email',
  GOOGLE_TOKEN_EXPIRED: 'token_expired',
  INVALID_GOOGLE_TOKEN: 'invalid_token',
  INVALID_GOOGLE_NONCE: 'invalid_nonce',
  GOOGLE_IDENTITY_CONFLICT: 'identity_conflict',
  DUPLICATE_GOOGLE_IDENTITY: 'duplicate_identity',
  GOOGLE_IDENTITY_MISMATCH: 'identity_mismatch',
  GOOGLE_OAUTH_NOT_CONFIGURED: 'not_configured',
  ACCOUNT_LINK_CONFLICT: 'link_conflict',
};

function prefersJson(req) {
  if (req.query?.format === 'json') return true;
  const accept = String(req.headers.accept || '').toLowerCase();
  return accept.includes('application/json') && !accept.includes('text/html');
}

function resolveFrontendRedirect(config, relativePath) {
  const cleanPath = String(relativePath || '/').startsWith('/')
    ? String(relativePath || '/')
    : `/${String(relativePath || '')}`;
  return config.frontendUrl ? `${config.frontendUrl}${cleanPath}` : cleanPath;
}

/**
 * Creates Express controller handlers for authentication, Google OAuth, and password management workflows.
 *
 * @param {object} deps
 * @param {ReturnType<import('../services/auth.service.js').createAuthService>} deps.authService
 * @param {ReturnType<import('../services/session.service.js').createSessionService>} deps.sessionService
 * @param {object} deps.config
 */
export function createAuthController({ authService, sessionService, config }) {
  async function providersConfig(_req, res) {
    return res.status(200).json({
      success: true,
      google: {
        enabled: Boolean(config.googleOAuthEnabled),
      },
      upload: {
        maxUploadSizeMb: config.maxUploadSizeMb,
        maxUploadFiles: config.maxUploadFiles,
        allowedFilenames: Array.from(ALLOWED_UPLOAD_FILENAMES),
      },
    });
  }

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
    clearNamedCookie(res, OAUTH_STATE_COOKIE, config, req);
    clearNamedCookie(res, OAUTH_LINK_COOKIE, config, req);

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

  async function startGoogleAuth(req, res) {
    const mode = req.query?.mode === 'signup' ? 'signup' : 'signin';
    const intent = req.query?.intent === 'reauth' ? 'reauth' : 'login';

    try {
      const { authUrl, statePayload } = authService.startGoogleAuth({
        mode,
        intent,
        currentUser: req.user || null,
      });

      setSignedEphemeralCookie(res, OAUTH_STATE_COOKIE, statePayload, config, req, 10 * 60 * 1000);

      if (prefersJson(req)) {
        return res.status(200).json({ success: true, authUrl });
      }
      return res.redirect(302, authUrl);
    } catch (err) {
      if (prefersJson(req)) {
        throw err;
      }
      const errSlug = OAUTH_ERROR_QUERY_MAP[err?.code] || 'oauth_failed';
      return res.redirect(302, resolveFrontendRedirect(config, `/login.html?mode=${mode}&oauth_error=${encodeURIComponent(errSlug)}`));
    }
  }

  async function googleCallback(req, res) {
    const cookies = parseCookies(req.headers.cookie);
    const statePayload = verifySignedCookiePayload(cookies[OAUTH_STATE_COOKIE], config.sessionSecret);
    clearNamedCookie(res, OAUTH_STATE_COOKIE, config, req);

    try {
      const outcome = await authService.completeGoogleCallback({
        code: req.query?.code,
        state: req.query?.state,
        oauthError: req.query?.error,
        statePayload,
        currentUser: req.user || null,
        currentSession: req.session || null,
      });

      if (outcome.status === 'reauthenticated') {
        if (prefersJson(req)) {
          return res.status(200).json({
            success: true,
            reauthenticated: true,
            user: outcome.user,
          });
        }
        return res.redirect(302, resolveFrontendRedirect(config, '/dashboard.html?account=1&reauth=verified'));
      }

      if (outcome.status === 'link_required') {
        setSignedEphemeralCookie(res, OAUTH_LINK_COOKIE, outcome.linkPayload, config, req, 10 * 60 * 1000);
        if (prefersJson(req)) {
          return res.status(409).json({
            success: false,
            requiresAccountLinking: true,
            email: outcome.email,
            code: 'ACCOUNT_LINK_REQUIRED',
            error: 'An account with this email already exists. Verify your password to link Google Sign-In.',
          });
        }
        return res.redirect(302, resolveFrontendRedirect(config, '/login.html?link_google=1'));
      }

      setSessionCookie(res, outcome.rawToken, config, req);
      if (prefersJson(req)) {
        return res.status(outcome.created ? 201 : 200).json({
          success: true,
          user: outcome.user,
        });
      }
      return res.redirect(302, resolveFrontendRedirect(config, '/dashboard.html'));
    } catch (err) {
      clearNamedCookie(res, OAUTH_LINK_COOKIE, config, req);
      if (prefersJson(req)) {
        throw err;
      }
      const errSlug = OAUTH_ERROR_QUERY_MAP[err?.code] || 'oauth_failed';
      const fallbackPath = statePayload?.intent === 'reauth'
        ? `/dashboard.html?account=1&oauth_error=${encodeURIComponent(errSlug)}`
        : `/login.html?mode=signin&oauth_error=${encodeURIComponent(errSlug)}`;
      return res.redirect(302, resolveFrontendRedirect(config, fallbackPath));
    }
  }

  async function googleLinkStatus(req, res) {
    const cookies = parseCookies(req.headers.cookie);
    const linkPayload = verifySignedCookiePayload(cookies[OAUTH_LINK_COOKIE], config.sessionSecret);
    if (!linkPayload) {
      return res.status(200).json({
        pending: false,
        email: null,
      });
    }
    return res.status(200).json({
      pending: true,
      email: linkPayload.email,
    });
  }

  async function cancelGoogleLink(req, res) {
    clearNamedCookie(res, OAUTH_LINK_COOKIE, config, req);
    return res.status(200).json({ success: true });
  }

  async function completeGoogleLink(req, res) {
    const cookies = parseCookies(req.headers.cookie);
    const linkPayload = verifySignedCookiePayload(cookies[OAUTH_LINK_COOKIE], config.sessionSecret);
    if (!linkPayload) {
      return res.status(400).json({
        success: false,
        error: 'Your Google linking request has expired. Please continue with Google again.',
        code: 'GOOGLE_LINK_EXPIRED',
      });
    }

    const password = req.body && typeof req.body === 'object' ? req.body.password : undefined;
    const { user, rawToken } = await authService.linkGoogleAccount({
      linkPayload,
      password,
    });

    clearNamedCookie(res, OAUTH_LINK_COOKIE, config, req);
    setSessionCookie(res, rawToken, config, req);

    return res.status(200).json({
      success: true,
      message: 'Google account verified and linked successfully.',
      user,
    });
  }

  async function changePassword(req, res) {
    const result = await authService.changePassword({
      userId: req.user.id,
      currentSessionId: req.session.id,
      payload: req.body,
    });

    return res.status(200).json({
      success: true,
      message: 'Password updated successfully.',
      revokedOtherSessions: result.revokedOtherSessions,
      user: result.user,
    });
  }

  async function setPassword(req, res) {
    const result = await authService.setPasswordForGoogleUser({
      userId: req.user.id,
      currentSession: req.session,
      payload: req.body,
    });

    return res.status(200).json({
      success: true,
      message: 'Password created successfully. You can now sign in with either Google or your password.',
      revokedOtherSessions: result.revokedOtherSessions,
      user: result.user,
    });
  }

  return {
    providersConfig,
    register,
    login,
    logout,
    me,
    startGoogleAuth,
    googleCallback,
    googleLinkStatus,
    cancelGoogleLink,
    completeGoogleLink,
    changePassword,
    setPassword,
  };
}
