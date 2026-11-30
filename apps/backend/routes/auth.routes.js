import express from 'express';

/**
 * Mounts authentication routes under `/api/auth`.
 *
 * @param {object} deps
 * @param {ReturnType<import('../controllers/auth.controller.js').createAuthController>} deps.authController
 * @param {Function} deps.requireAuth
 * @param {Function} [deps.authRateLimiter]
 * @returns {import('express').Router}
 */
export function createAuthRoutes({ authController, requireAuth, authRateLimiter }) {
  const router = express.Router();
  const limitMiddleware = authRateLimiter || ((_req, _res, next) => next());

  router.post('/register', limitMiddleware, authController.register);
  router.post('/login', limitMiddleware, authController.login);
  router.post('/logout', authController.logout);
  router.get('/me', requireAuth, authController.me);

  return router;
}
