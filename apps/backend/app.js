import path from 'node:path';
import express from 'express';
import { createAuthController } from './controllers/auth.controller.js';
import { createProjectController } from './controllers/project.controller.js';
import { createScanController } from './controllers/scan.controller.js';
import { createAuthMiddleware } from './middleware/auth.middleware.js';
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
 * @returns {import('express').Express}
 */
export function createApp({
  pool,
  config,
  rateLimitOptions = {},
  scanExecutor,
  reportGenerator,
  scanOptions,
}) {
  if (!pool) throw new Error('PostgreSQL pool is required to create Express app.');
  if (!config) throw new Error('Configuration object is required to create Express app.');

  const app = express();
  app.disable('x-powered-by');

  const sessionService = createSessionService({
    pool,
    sessionSecret: config.sessionSecret,
    sessionTtlMs: config.sessionTtlMs,
  });
  const authService = createAuthService({ pool, sessionService });
  const projectService = createProjectService({ pool });
  const scanService = createScanService({
    pool,
    config,
    scanExecutor,
    reportGenerator,
    scanOptions,
  });

  const { requireAuth } = createAuthMiddleware({ sessionService, config });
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
  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'same-origin');
    next();
  });

  // Parse JSON strictly for JSON routes (leaves multipart/form-data intact for Multer)
  app.use('/api', express.json({ limit: '100kb' }));
  app.use('/api', createCsrfMiddleware(config));

  // Health endpoint checking PostgreSQL connectivity (zero leaked credentials/paths)
  app.get('/api/health', async (_req, res) => {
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

  app.use('/api/auth', createAuthRoutes({ authController, requireAuth, authRateLimiter }));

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

  // Guard static surface strictly to safe Frontend files
  const resolvedFrontendDir = path.resolve(config.frontendDir);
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
      decodedPath === '/serve.js'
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
