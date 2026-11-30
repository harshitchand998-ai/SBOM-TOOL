import crypto from 'node:crypto';
import { promisify } from 'node:util';

const scryptAsync = promisify(crypto.scrypt);

const SCRYPT_PARAMS = Object.freeze({
  N: 16384,
  r: 8,
  p: 1,
  keyLen: 64,
  saltBytes: 16,
  maxmem: 32 * 1024 * 1024,
});

const MAX_ALLOWED_N = 65536;
const MAX_ALLOWED_R = 16;
const MAX_ALLOWED_P = 4;

/**
 * Hashes a plaintext password using Node.js `crypto.scrypt` and a random salt.
 * Output format: `scrypt$N=16384,r=8,p=1$<saltHex>$<derivedHex>`
 *
 * @param {string} password
 * @returns {Promise<string>}
 */
export async function hashPassword(password) {
  if (typeof password !== 'string' || password.length === 0) {
    throw new TypeError('Password must be a non-empty string.');
  }

  const salt = crypto.randomBytes(SCRYPT_PARAMS.saltBytes).toString('hex');
  const derivedKey = await scryptAsync(password, salt, SCRYPT_PARAMS.keyLen, {
    N: SCRYPT_PARAMS.N,
    r: SCRYPT_PARAMS.r,
    p: SCRYPT_PARAMS.p,
    maxmem: SCRYPT_PARAMS.maxmem,
  });

  return `scrypt$N=${SCRYPT_PARAMS.N},r=${SCRYPT_PARAMS.r},p=${SCRYPT_PARAMS.p}$${salt}$${derivedKey.toString('hex')}`;
}

/**
 * Verifies a plaintext password against a stored scrypt hash using constant-time comparison.
 *
 * @param {string} password
 * @param {string} storedHash
 * @returns {Promise<boolean>}
 */
export async function verifyPassword(password, storedHash) {
  if (typeof password !== 'string' || typeof storedHash !== 'string' || password.length === 0 || storedHash.length === 0) {
    return false;
  }

  try {
    const parts = storedHash.split('$');
    if (parts.length !== 4 || parts[0] !== 'scrypt') {
      return false;
    }

    const paramPairs = Object.fromEntries(
      parts[1].split(',').map((entry) => {
        const [k, v] = entry.split('=');
        return [k, Number(v)];
      })
    );

    const N = paramPairs.N;
    const r = paramPairs.r;
    const p = paramPairs.p;
    const saltHex = parts[2];
    const hashHex = parts[3];

    if (
      !Number.isInteger(N) || N < 1024 || N > MAX_ALLOWED_N || (N & (N - 1)) !== 0 ||
      !Number.isInteger(r) || r < 1 || r > MAX_ALLOWED_R ||
      !Number.isInteger(p) || p < 1 || p > MAX_ALLOWED_P ||
      !/^[0-9a-f]{16,}$/i.test(saltHex) ||
      !/^[0-9a-f]{32,}$/i.test(hashHex) ||
      hashHex.length % 2 !== 0
    ) {
      return false;
    }

    const expectedBuf = Buffer.from(hashHex, 'hex');
    const derivedBuf = await scryptAsync(password, saltHex, expectedBuf.length, {
      N,
      r,
      p,
      maxmem: SCRYPT_PARAMS.maxmem,
    });

    if (derivedBuf.length !== expectedBuf.length) {
      return false;
    }

    return crypto.timingSafeEqual(derivedBuf, expectedBuf);
  } catch {
    return false;
  }
}

/**
 * Valid dummy scrypt hash used to equalize login latency when an email is unknown.
 */
export const DUMMY_PASSWORD_HASH = await hashPassword('DummyTimingMitigation!987654');
