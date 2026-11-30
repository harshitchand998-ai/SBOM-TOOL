/**
 * Lightweight in-memory sliding-window rate limiter for authentication routes.
 *
 * @param {object} [options={}]
 * @param {number} [options.windowMs=900000] - Window duration (default 15 minutes).
 * @param {number} [options.maxRequests=60] - Max requests per IP per window.
 * @param {string} [options.message='Too many requests. Please try again later.']
 */
export function createRateLimiter(options = {}) {
  const windowMs = options.windowMs ?? 15 * 60 * 1000;
  const maxRequests = options.maxRequests ?? 60;
  const message = options.message ?? 'Too many authentication attempts. Please try again later.';
  const enabled = options.enabled !== false;

  const hits = new Map();

  const cleanupTimer = setInterval(() => {
    const cutoff = Date.now() - windowMs;
    for (const [key, timestamps] of hits.entries()) {
      const fresh = timestamps.filter((ts) => ts > cutoff);
      if (fresh.length === 0) {
        hits.delete(key);
      } else {
        hits.set(key, fresh);
      }
    }
  }, Math.min(windowMs, 60_000));

  if (typeof cleanupTimer.unref === 'function') {
    cleanupTimer.unref();
  }

  function middleware(req, res, next) {
    if (!enabled) return next();

    const key = req.ip || req.socket?.remoteAddress || 'unknown';
    const now = Date.now();
    const cutoff = now - windowMs;

    const existing = hits.get(key) || [];
    const recent = existing.filter((ts) => ts > cutoff);

    if (recent.length >= maxRequests) {
      const retryAfterSeconds = Math.max(1, Math.ceil((recent[0] + windowMs - now) / 1000));
      res.set('Retry-After', String(retryAfterSeconds));
      return res.status(429).json({
        success: false,
        error: message,
      });
    }

    recent.push(now);
    hits.set(key, recent);
    return next();
  }

  middleware.reset = () => hits.clear();
  middleware.stop = () => clearInterval(cleanupTimer);

  return middleware;
}
