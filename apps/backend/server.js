import dns from 'node:dns';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createApp } from './app.js';
import { loadConfig } from './config/env.js';
import { closeDatabase, initializeDatabase } from './database/connection.js';
import { sanitizeLogMessage } from './utils/logSanitizer.js';
import { cleanupOrphanedTempProjects } from './utils/uploadSecurity.js';

// Prefer IPv4 first on dual-stack hosts so external OSV/OAuth calls do not stall on broken IPv6 routes.
if (typeof dns.setDefaultResultOrder === 'function') {
  dns.setDefaultResultOrder('ipv4first');
}

const __filename = fileURLToPath(import.meta.url);

/**
 * Boots the Express server, initializes PostgreSQL pool & migrations,
 * recovers interrupted scans, schedules expired-session cleanup,
 * and configures ordered graceful shutdown.
 *
 * @param {object} [overrides={}]
 */
export async function startServer(overrides = {}) {
  const config = loadConfig(overrides);
  const pool = await initializeDatabase(config);
  const app = createApp({
    pool,
    config,
    rateLimitOptions: overrides.rateLimitOptions,
    scanExecutor: overrides.scanExecutor,
    reportGenerator: overrides.reportGenerator,
    scanOptions: overrides.scanOptions,
    googleOAuthClient: overrides.googleOAuthClient,
  });

  if (overrides.recoverInterruptedScans !== false) {
    await app.locals.scanService.recoverInterruptedScans();
    cleanupOrphanedTempProjects(config.uploadTempDir);
  }

  await app.locals.sessionService.purgeExpiredSessions();
  const purgeIntervalMs = overrides.purgeIntervalMs ?? 60 * 60 * 1000;
  const purgeTimer = setInterval(() => {
    app.locals.sessionService.purgeExpiredSessions().catch(() => {
      // ignore background cleanup failures during shutdown
    });
  }, purgeIntervalMs);
  if (typeof purgeTimer.unref === 'function') {
    purgeTimer.unref();
  }

  const server = await new Promise((resolve, reject) => {
    const srv = app.listen(config.port, config.host, () => resolve(srv));
    srv.on('error', reject);
  });

  // Align keep-alive timeout above standard 60s cloud reverse proxy / ALB timeouts
  server.keepAliveTimeout = 65_000;
  server.headersTimeout = 66_000;

  let closePromise = null;
  async function close() {
    if (closePromise) return closePromise;
    closePromise = (async () => {
      app.locals.isShuttingDown = true;
      clearInterval(purgeTimer);
      app.locals.stopTimers();

      // Stop accepting new connections first and release idle keep-alive sockets immediately
      await new Promise((resolve) => {
        server.close(() => resolve());
        server.closeIdleConnections?.();
      });

      // Allow active background scan jobs a bounded drain window before tearing down DB connections
      const shutdownTimeoutMs = overrides.shutdownTimeoutMs ?? config.shutdownTimeoutMs ?? 15_000;
      let drainTimer = null;
      try {
        await Promise.race([
          app.locals.scanService.waitForActiveScans(),
          new Promise((resolve) => {
            drainTimer = setTimeout(resolve, shutdownTimeoutMs);
            if (typeof drainTimer.unref === 'function') {
              drainTimer.unref();
            }
          }),
        ]);
      } finally {
        if (drainTimer) clearTimeout(drainTimer);
      }

      await closeDatabase(pool);
    })();
    return closePromise;
  }

  return { app, server, pool, config, close };
}

const isDirectExecution = process.argv[1] && path.resolve(process.argv[1]) === __filename;
if (isDirectExecution) {
  startServer()
    .then(({ config, server, close }) => {
      const addr = server.address();
      const port = typeof addr === 'object' && addr ? addr.port : config.port;
      console.log(`npm-sbom-tool server running at http://${config.host}:${port}/`);
      console.log(`Environment: ${config.nodeEnv}`);

      let signalHandled = false;
      const handleSignal = async (signal) => {
        if (signalHandled) return;
        signalHandled = true;
        console.log(`[backend] Received ${signal}, draining connections cleanly...`);
        try {
          await close();
          process.exit(0);
        } catch (err) {
          console.error('[backend] Graceful shutdown error:', sanitizeLogMessage(err));
          process.exit(1);
        }
      };

      process.once('SIGINT', () => handleSignal('SIGINT'));
      process.once('SIGTERM', () => handleSignal('SIGTERM'));
    })
    .catch((err) => {
      console.error(`Failed to start backend server: ${sanitizeLogMessage(err)}`);
      process.exit(1);
    });
}
