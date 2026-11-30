import dns from 'node:dns';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadConfig } from './config/env.js';
import { closeDatabase, initializeDatabase } from './database/connection.js';
import { createApp } from './app.js';

// Prefer IPv4 first on dual-stack hosts so external OSV API calls do not stall on broken IPv6 routes.
if (typeof dns.setDefaultResultOrder === 'function') {
  dns.setDefaultResultOrder('ipv4first');
}

const __filename = fileURLToPath(import.meta.url);

/**
 * Boots the Express server, initializes PostgreSQL pool & migrations,
 * schedules expired-session cleanup, and handles clean teardown on shutdown.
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
  });

  if (overrides.recoverInterruptedScans !== false) {
    await app.locals.scanService.recoverInterruptedScans();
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

  let closed = false;
  async function close() {
    if (closed) return;
    closed = true;
    clearInterval(purgeTimer);
    app.locals.stopTimers();

    await app.locals.scanService.waitForActiveScans();

    await new Promise((resolve) => {
      server.close(() => resolve());
    });
    await closeDatabase(pool);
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

      const handleSignal = async () => {
        await close();
        process.exit(0);
      };
      process.once('SIGINT', handleSignal);
      process.once('SIGTERM', handleSignal);
    })
    .catch((err) => {
      console.error(`Failed to start backend server: ${err.message}`);
      process.exit(1);
    });
}
