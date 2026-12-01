import fs from 'node:fs';
import path from 'node:path';
import express from 'express';
import { createAuthController } from './controllers/auth.controller.js';
import { createProjectController } from './controllers/project.controller.js';
import { createScanController } from './controllers/scan.controller.js';
import { createAuthMiddleware } from './middleware/auth.middleware.js';
import { createCorsMiddleware } from './middleware/cors.middleware.js';
import { createCsrfMiddleware } from './middleware/csrf.middleware.js';
import { errorHandler, notFoundApiHandler } from './middleware/error.middleware.js';
import { createRateLimiter } from './middleware/rateLimit.middleware.js';
import { createAuthRoutes } from './routes/auth.routes.js';
import { createProjectRoutes } from './routes/project.routes.js';
import { createProjectScanRoutes, createScanRoutes } from './routes/scan.routes.js';
import { createAuthService } from './services/auth.service.js';
import { createProjectService } from './services/project.service.js';
import { createScanService } from './services/scan.service.js';
import { createSessionService } from './services/session.service.js';
import { createUploadMiddleware } from './uploads/upload.middleware.js';
import { createGoogleOAuthClient } from './utils/googleOAuth.js';

/**
 * Creates and configures the Express 5 application backed by PostgreSQL.
 *
 * @param {object} deps
 * @param {import('pg').Pool} deps.pool
 * @param {object} deps.config
 * @param {object} [deps.rateLimitOptions]
 * @param {Function} [deps.scanExecutor]
 * @param {Function} [deps.reportGenerator]
 * @param {object} [deps.scanOptions]
 * @param {object} [deps.googleOAuthClient]
 * @returns {import('express').Express}
 */
export function createApp({
  pool,
  config,
  rateLimitOptions = {},
  scanExecutor,
  reportGenerator,
  scanOptions,
  googleOAuthClient,
}) {
  if (!pool) throw new Error('PostgreSQL pool is required to create Express app.');
  if (!config) throw new Error('Configuration object is required to create Express app.');

  const app = express();
  app.disable('x-powered-by');
  if (config.trustProxy !== undefined) {
    app.set('trust proxy', config.trustProxy);
  }

  app.locals.isShuttingDown = false;

  const resolvedGoogleOAuth = googleOAuthClient || createGoogleOAuthClient({
    clientId: config.googleClientId,
    clientSecret: config.googleClientSecret,
    callbackUrl: config.googleCallbackUrl,
  });

  const sessionService = createSessionService({
    pool,
    sessionSecret: config.sessionSecret,
    sessionTtlMs: config.sessionTtlMs,
  });
  const authService = createAuthService({
    pool,
    sessionService,
    googleOAuthClient: resolvedGoogleOAuth,
  });
  const projectService = createProjectService({ pool });
  const scanService = createScanService({
    pool,
    config,
    scanExecutor,
    reportGenerator,
    scanOptions,
  });

  const { attachAuth, requireAuth } = createAuthMiddleware({ sessionService, config });
  const authController = createAuthController({ authService, sessionService, config });
  const projectController = createProjectController({ projectService });
  const scanController = createScanController({ scanService });
  const uploadMiddleware = createUploadMiddleware(config);

  const authRateLimiter = createRateLimiter({
    windowMs: rateLimitOptions.windowMs ?? 15 * 60 * 1000,
    maxRequests: rateLimitOptions.maxRequests ?? 100,
    enabled: rateLimitOptions.enabled !== false,
  });

  // Security headers across all HTTP responses
  app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    if (
      config.isProduction &&
      (req.secure || req.headers['x-forwarded-proto'] === 'https')
    ) {
      res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    }
    next();
  });

  // Strict origin-validated CORS + JSON parsing + CSRF protection on `/api/*`
  app.use('/api', (_req, res, next) => {
    res.setHeader('Cache-Control', 'no-store');
    next();
  });
  app.use('/api', createCorsMiddleware(config));
  app.use('/api', express.json({ limit: '100kb' }));
  app.use('/api', createCsrfMiddleware(config));

  // Lightweight process liveness endpoint (transitions to 503 during shutdown)
  app.get('/api/health/live', (_req, res) => {
    if (app.locals.isShuttingDown) {
      return res.status(503).json({
        status: 'shutting_down',
        timestamp: new Date().toISOString(),
      });
    }
    return res.status(200).json({
      status: 'ok',
      uptimeSeconds: Math.floor(process.uptime()),
      timestamp: new Date().toISOString(),
    });
  });

  // Readiness health endpoint checking shutdown drain state and PostgreSQL connectivity
  app.get('/api/health', async (_req, res) => {
    if (app.locals.isShuttingDown) {
      return res.status(503).json({
        status: 'shutting_down',
        database: 'draining',
        timestamp: new Date().toISOString(),
      });
    }

    try {
      const { rows } = await pool.query('SELECT 1 AS ok');
      if (!rows[0] || rows[0].ok !== 1) {
        return res.status(503).json({
          status: 'error',
          database: 'unavailable',
          timestamp: new Date().toISOString(),
        });
      }

      return res.status(200).json({
        status: 'ok',
        database: 'connected',
        uptimeSeconds: Math.floor(process.uptime()),
        timestamp: new Date().toISOString(),
      });
    } catch {
      return res.status(503).json({
        status: 'error',
        database: 'unavailable',
        timestamp: new Date().toISOString(),
      });
    }
  });

  app.use('/api/auth', createAuthRoutes({ authController, requireAuth, attachAuth, authRateLimiter }));

  app.get('/api/protected', requireAuth, (req, res) => {
    return res.status(200).json({
      success: true,
      user: {
        id: req.user.id,
        email: req.user.email,
      },
    });
  });

  app.use('/api/projects/:projectId/scans', createProjectScanRoutes({
    scanController,
    uploadMiddleware,
    requireAuth,
  }));
  app.get('/api/projects/:projectId/comparisons', requireAuth, scanController.listProjectComparisons);
  app.use('/api/projects', createProjectRoutes({ projectController, requireAuth }));
  app.use('/api/scans', createScanRoutes({ scanController, requireAuth }));

  // Reject unmatched /api routes before static asset fallback
  app.use('/api', notFoundApiHandler);

  // Serve static frontend files when bundled together in unified hosting mode
  const resolvedFrontendDir = path.resolve(config.frontendDir);
  if (fs.existsSync(resolvedFrontendDir)) {
    app.use((req, res, next) => {
      if (req.method !== 'GET' && req.method !== 'HEAD') {
        return res.status(405).type('text/plain').send('Method Not Allowed');
      }

      let decodedPath;
      try {
        decodedPath = decodeURIComponent(req.path || '/');
      } catch {
        return res.status(400).type('text/plain').send('Bad Request');
      }

      if (
        decodedPath.includes('\0') ||
        decodedPath.includes('..') ||
        decodedPath.includes('\\') ||
        /(?:^|\/)\./.test(decodedPath) ||
        decodedPath === '/serve.js' ||
        decodedPath === '/package.json' ||
        decodedPath.startsWith('/scripts/')
      ) {
        return res.status(404).type('text/plain').send('404 Not Found');
      }

      const candidate = path.resolve(resolvedFrontendDir, '.' + (decodedPath === '/' ? '/index.html' : decodedPath));
      if (candidate !== resolvedFrontendDir && !candidate.startsWith(resolvedFrontendDir + path.sep)) {
        return res.status(404).type('text/plain').send('404 Not Found');
      }

      return next();
    });

    app.use(express.static(resolvedFrontendDir, {
      index: ['index.html'],
      dotfiles: 'ignore',
      redirect: false,
    }));
  }

  app.use((_req, res) => {
    res.status(404).type('text/plain').send('404 Not Found');
  });

  app.use(errorHandler);

  app.locals.pool = pool;
  app.locals.config = config;
  app.locals.sessionService = sessionService;
  app.locals.authService = authService;
  app.locals.projectService = projectService;
  app.locals.scanService = scanService;
  app.locals.stopTimers = () => authRateLimiter.stop();

  return app;
}
