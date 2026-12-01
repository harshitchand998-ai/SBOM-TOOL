import multer from 'multer';
import { sanitizeLogMessage } from '../utils/logSanitizer.js';
import { HttpError } from '../utils/validation.js';

const DEFAULT_CODES_BY_STATUS = {
  400: 'BAD_REQUEST',
  401: 'UNAUTHORIZED',
  403: 'FORBIDDEN',
  404: 'NOT_FOUND',
  409: 'CONFLICT',
  413: 'UPLOAD_TOO_LARGE',
  415: 'UNSUPPORTED_MEDIA_TYPE',
  422: 'UNPROCESSABLE_ENTITY',
  429: 'RATE_LIMIT_EXCEEDED',
  500: 'INTERNAL_ERROR',
};

/**
 * Fallback 404 handler for unmatched `/api/*` routes.
 */
export function notFoundApiHandler(req, res) {
  res.status(404).json({
    success: false,
    error: `API endpoint not found: ${req.method} ${req.path}`,
    code: 'NOT_FOUND',
  });
}

/**
 * Centralized Express error handler.
 * Maps Multer upload errors, JSON parse failures, PostgreSQL errors, and HttpErrors
 * cleanly without exposing SQL, credentials, stack traces, or filesystem paths.
 */
export function errorHandler(err, _req, res, _next) {
  if (res.headersSent) {
    return;
  }

  if (err?.type === 'entity.parse.failed' || (err instanceof SyntaxError && err.status === 400)) {
    return res.status(400).json({
      success: false,
      error: 'Malformed JSON request body.',
      code: 'INVALID_JSON',
    });
  }

  if (err?.type === 'entity.too.large') {
    return res.status(413).json({
      success: false,
      error: 'Request payload exceeds size limit.',
      code: 'PAYLOAD_TOO_LARGE',
    });
  }

  if (err instanceof multer.MulterError) {
    if (err.code === 'LIMIT_FILE_SIZE') {
      return res.status(413).json({
        success: false,
        error: 'Uploaded file exceeds maximum allowed upload size.',
        code: 'UPLOAD_TOO_LARGE',
      });
    }
    if (err.code === 'LIMIT_FILE_COUNT' || err.code === 'LIMIT_PART_COUNT') {
      return res.status(413).json({
        success: false,
        error: 'Uploaded project exceeds maximum allowed number of files.',
        code: 'TOO_MANY_FILES',
      });
    }
    return res.status(400).json({
      success: false,
      error: `Invalid multipart upload: ${err.code || 'UPLOAD_ERROR'}.`,
      code: err.code || 'UPLOAD_ERROR',
    });
  }

  if (err instanceof HttpError) {
    const payload = {
      success: false,
      error: err.message,
      code: err.code || DEFAULT_CODES_BY_STATUS[err.statusCode] || 'ERROR',
    };
    if (err.details) {
      payload.details = err.details;
    }
    return res.status(err.statusCode).json(payload);
  }

  // Handle common PostgreSQL input/constraint/availability errors cleanly without leaking SQL or URIs
  if (err?.code === '22P02') {
    return res.status(400).json({
      success: false,
      error: 'Invalid identifier format.',
      code: 'INVALID_ID',
    });
  }

  if (err?.code === '57014' || /query read timeout/i.test(String(err?.message || ''))) {
    console.error('[backend:db:timeout]', sanitizeLogMessage(err));
    return res.status(504).json({
      success: false,
      error: 'Database query timed out. Please retry.',
      code: 'QUERY_TIMEOUT',
    });
  }

  const transientDbCodes = new Set([
    '08000',
    '08001',
    '08003',
    '08004',
    '08006',
    '53300',
    '57P01',
    '57P02',
    '57P03',
    'ECONNREFUSED',
    'ECONNRESET',
    'ETIMEDOUT',
  ]);
  if (err?.name === 'DatabaseError' || transientDbCodes.has(err?.code)) {
    console.error('[backend:db:unavailable]', sanitizeLogMessage(err));
    return res.status(503).json({
      success: false,
      error: 'Database service temporarily unavailable. Please retry shortly.',
      code: 'DATABASE_UNAVAILABLE',
    });
  }

  console.error('[backend:error]', sanitizeLogMessage(err || 'Unexpected internal error'));

  return res.status(500).json({
    success: false,
    error: 'Internal server error.',
    code: 'INTERNAL_ERROR',
  });
}
