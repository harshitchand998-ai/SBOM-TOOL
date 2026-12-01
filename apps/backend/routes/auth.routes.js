import express from 'express';

/**
 * Mounts authentication, Google OAuth, and password-management routes under `/api/auth`.
 *
 * @param {object} deps
 * @param {ReturnType<import('../controllers/auth.controller.js').createAuthController>} deps.authController
 * @param {Function} deps.requireAuth
 * @param {Function} deps.attachAuth
 * @param {Function} [deps.authRateLimiter]
 * @returns {import('express').Router}
 */
export function createAuthRoutes({ authController, requireAuth, attachAuth, authRateLimiter }) {
  const router = express.Router();
  const limitMiddleware = authRateLimiter || ((_req, _res, next) => next());
  const optionalAuth = attachAuth || ((_req, _res, next) => next());

  router.get('/providers', authController.providersConfig);
  router.post('/register', limitMiddleware, authController.register);
  router.post('/login', limitMiddleware, authController.login);
  router.post('/logout', authController.logout);
  router.get('/me', requireAuth, authController.me);

  router.get('/google', limitMiddleware, optionalAuth, authController.startGoogleAuth);
  router.get('/google/callback', limitMiddleware, optionalAuth, authController.googleCallback);
  router.get('/google/link-status', authController.googleLinkStatus);
  router.post('/google/link', limitMiddleware, authController.completeGoogleLink);
  router.post('/google/link/cancel', authController.cancelGoogleLink);

  router.post('/change-password', limitMiddleware, requireAuth, authController.changePassword);
  router.post('/set-password', limitMiddleware, requireAuth, authController.setPassword);

  return router;
}
