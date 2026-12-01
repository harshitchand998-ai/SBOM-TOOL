/**
 * Strips database credentials, bearer tokens, cookie headers, and secret tokens from
 * server logs so sensitive values never leak in hosting platform log streams.
 *
 * @param {unknown} input
 * @returns {string}
 */
export function sanitizeLogMessage(input) {
  const raw = input instanceof Error ? input.message : String(input ?? '');
  return raw
    .replace(/\bpostgres(?:ql)?:\/\/([^:@\s]+):([^@\s]+)@/gi, 'postgresql://$1:***@')
    .replace(/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+/gi, '$1 [REDACTED]')
    .replace(/(client_secret|session_secret|password|cookie|token)=([^&\s;]+)/gi, '$1=[REDACTED]')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 500);
}
