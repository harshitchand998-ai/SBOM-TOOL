/**
 * Structured HTTP error carrying status code, canonical error code, and safe validation details.
 */
export class HttpError extends Error {
  constructor(statusCode, message, codeOrDetails = null, extraDetails = null) {
    super(message);
    this.name = 'HttpError';
    this.statusCode = statusCode;

    if (codeOrDetails && typeof codeOrDetails === 'object') {
      this.code = codeOrDetails.code || null;
      this.details = codeOrDetails;
    } else {
      this.code = codeOrDetails;
      this.details = extraDetails;
    }
  }
}

const EMAIL_PATTERN = /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+$/i;
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

/**
 * Validates UUID identifier syntax (returns normalized lowercase UUID or throws HttpError(400)).
 */
export function validateUuid(value, label = 'identifier') {
  if (typeof value !== 'string' || !UUID_PATTERN.test(value.trim())) {
    throw new HttpError(400, `Invalid ${label} format.`, 'INVALID_ID');
  }
  return value.trim().toLowerCase();
}

/**
 * Normalizes an email address for unique storage and lookup.
 */
export function normalizeEmail(email) {
  if (typeof email !== 'string') return '';
  return email.trim().toLowerCase();
}

/**
 * Validates and normalizes display name input.
 */
export function validateName(name) {
  if (typeof name !== 'string') {
    return { valid: false, error: 'Full name is required.' };
  }
  const trimmed = name.trim();
  if (trimmed.length < 2 || trimmed.length > 100) {
    return { valid: false, error: 'Full name must be between 2 and 100 characters.' };
  }
  if (/[\u0000-\u001f\u007f]/.test(trimmed)) {
    return { valid: false, error: 'Full name contains invalid characters.' };
  }
  return { valid: true, value: trimmed };
}

/**
 * Validates and normalizes email input.
 */
export function validateEmail(email) {
  if (typeof email !== 'string') {
    return { valid: false, error: 'Valid email address is required.' };
  }
  const normalized = normalizeEmail(email);
  if (!normalized || normalized.length > 254 || !EMAIL_PATTERN.test(normalized)) {
    return { valid: false, error: 'Please provide a valid email address.' };
  }
  return { valid: true, value: normalized };
}

/**
 * Enforces password complexity policy (minimum 8 chars, mixed character classes).
 */
export function validatePasswordStrength(password) {
  if (typeof password !== 'string') {
    return { valid: false, error: 'Password is required.' };
  }
  if (password.includes('\0')) {
    return { valid: false, error: 'Password contains invalid null characters.' };
  }
  if (password.length < 8) {
    return { valid: false, error: 'Password must be at least 8 characters long.' };
  }
  if (password.length > 128) {
    return { valid: false, error: 'Password must not exceed 128 characters.' };
  }
  if (/^\s+$/.test(password)) {
    return { valid: false, error: 'Password cannot consist only of whitespace.' };
  }
  const hasLetter = /[A-Za-z]/.test(password);
  const hasDigitOrSymbol = /[0-9!@#$%^&*()_+\-=[\]{};':"\\|,.<>/?`~]/.test(password);
  if (!hasLetter || !hasDigitOrSymbol) {
    return {
      valid: false,
      error: 'Password must contain at least one letter and one number or symbol.',
    };
  }
  return { valid: true, value: password };
}

/**
 * Validates registration payload and throws HttpError(400) when invalid.
 */
export function validateRegisterInput(body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    throw new HttpError(400, 'Request body must be a JSON object.', 'INVALID_REQUEST');
  }

  const nameRes = validateName(body.name);
  if (!nameRes.valid) {
    throw new HttpError(400, nameRes.error, 'VALIDATION_ERROR', { field: 'name' });
  }

  const emailRes = validateEmail(body.email);
  if (!emailRes.valid) {
    throw new HttpError(400, emailRes.error, 'VALIDATION_ERROR', { field: 'email' });
  }

  const passRes = validatePasswordStrength(body.password);
  if (!passRes.valid) {
    throw new HttpError(400, passRes.error, 'VALIDATION_ERROR', { field: 'password' });
  }

  return {
    name: nameRes.value,
    email: emailRes.value,
    password: passRes.value,
  };
}

/**
 * Validates login payload and throws HttpError(400) when fields are missing or invalid.
 */
export function validateLoginInput(body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    throw new HttpError(400, 'Request body must be a JSON object.', 'INVALID_REQUEST');
  }

  const emailRes = validateEmail(body.email);
  if (!emailRes.valid) {
    throw new HttpError(400, emailRes.error, 'VALIDATION_ERROR', { field: 'email' });
  }

  if (typeof body.password !== 'string' || body.password.length === 0) {
    throw new HttpError(400, 'Password is required.', 'VALIDATION_ERROR', { field: 'password' });
  }
  if (body.password.length > 128) {
    throw new HttpError(400, 'Password exceeds maximum allowed length.', 'VALIDATION_ERROR', { field: 'password' });
  }

  return {
    email: emailRes.value,
    password: body.password,
  };
}

/**
 * Validates project creation input (`name`, optional `description`).
 */
export function validateCreateProjectInput(body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    throw new HttpError(400, 'Request body must be a JSON object.', 'INVALID_REQUEST');
  }

  if (typeof body.name !== 'string' || body.name.trim() === '') {
    throw new HttpError(400, 'Project name is required.', 'VALIDATION_ERROR', { field: 'name' });
  }

  const name = body.name.trim();
  if (name.length > 150) {
    throw new HttpError(400, 'Project name must not exceed 150 characters.', 'VALIDATION_ERROR', { field: 'name' });
  }
  if (/[\u0000-\u001f\u007f]/.test(name)) {
    throw new HttpError(400, 'Project name contains invalid control characters.', 'VALIDATION_ERROR', { field: 'name' });
  }

  let description = null;
  if (body.description !== undefined && body.description !== null) {
    if (typeof body.description !== 'string') {
      throw new HttpError(400, 'Project description must be a string.', 'VALIDATION_ERROR', { field: 'description' });
    }
    const trimmedDesc = body.description.trim();
    if (trimmedDesc.length > 2000) {
      throw new HttpError(400, 'Project description must not exceed 2000 characters.', 'VALIDATION_ERROR', { field: 'description' });
    }
    description = trimmedDesc || null;
  }

  return { name, description };
}

/**
 * Validates partial project update payload (`name` and/or `description`).
 */
export function validateUpdateProjectInput(body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    throw new HttpError(400, 'Request body must be a JSON object.', 'INVALID_REQUEST');
  }

  const hasName = body.name !== undefined;
  const hasDesc = body.description !== undefined;

  if (!hasName && !hasDesc) {
    throw new HttpError(400, 'At least one field (name or description) must be provided.', 'VALIDATION_ERROR');
  }

  const updates = {};
  if (hasName) {
    if (typeof body.name !== 'string' || body.name.trim() === '') {
      throw new HttpError(400, 'Project name cannot be empty.', 'VALIDATION_ERROR', { field: 'name' });
    }
    const name = body.name.trim();
    if (name.length > 150 || /[\u0000-\u001f\u007f]/.test(name)) {
      throw new HttpError(400, 'Invalid project name.', 'VALIDATION_ERROR', { field: 'name' });
    }
    updates.name = name;
  }

  if (hasDesc) {
    if (body.description === null) {
      updates.description = null;
    } else if (typeof body.description !== 'string') {
      throw new HttpError(400, 'Project description must be a string.', 'VALIDATION_ERROR', { field: 'description' });
    } else {
      const trimmedDesc = body.description.trim();
      if (trimmedDesc.length > 2000) {
        throw new HttpError(400, 'Project description must not exceed 2000 characters.', 'VALIDATION_ERROR', { field: 'description' });
      }
      updates.description = trimmedDesc || null;
    }
  }

  return updates;
}

/**
 * Parses and validates pagination query params (`limit`, `offset`).
 */
export function parsePagination(query = {}) {
  const rawLimit = query.limit !== undefined ? Number(query.limit) : 20;
  const rawOffset = query.offset !== undefined ? Number(query.offset) : 0;

  if (!Number.isInteger(rawLimit) || rawLimit < 1 || rawLimit > 100) {
    throw new HttpError(400, 'Query parameter "limit" must be an integer between 1 and 100.', 'INVALID_PAGINATION');
  }
  if (!Number.isInteger(rawOffset) || rawOffset < 0) {
    throw new HttpError(400, 'Query parameter "offset" must be a non-negative integer.', 'INVALID_PAGINATION');
  }

  return { limit: rawLimit, offset: rawOffset };
}

/**
 * Validates change-password payload (`currentPassword`, `newPassword`, `confirmNewPassword`).
 */
export function validateChangePasswordInput(body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    throw new HttpError(400, 'Request body must be a JSON object.', 'INVALID_REQUEST');
  }

  if (typeof body.currentPassword !== 'string' || body.currentPassword.length === 0) {
    throw new HttpError(400, 'Current password is required.', 'VALIDATION_ERROR', { field: 'currentPassword' });
  }
  if (body.currentPassword.length > 128) {
    throw new HttpError(400, 'Current password exceeds maximum allowed length.', 'VALIDATION_ERROR', { field: 'currentPassword' });
  }

  const newPassRes = validatePasswordStrength(body.newPassword);
  if (!newPassRes.valid) {
    throw new HttpError(400, newPassRes.error, 'WEAK_PASSWORD', { field: 'newPassword' });
  }

  if (typeof body.confirmNewPassword !== 'string' || body.confirmNewPassword.length === 0) {
    throw new HttpError(400, 'Please confirm your new password.', 'VALIDATION_ERROR', { field: 'confirmNewPassword' });
  }
  if (newPassRes.value !== body.confirmNewPassword) {
    throw new HttpError(400, 'New password and confirmation do not match.', 'PASSWORD_MISMATCH', { field: 'confirmNewPassword' });
  }
  if (body.currentPassword === newPassRes.value) {
    throw new HttpError(400, 'New password must be different from your current password.', 'SAME_PASSWORD', { field: 'newPassword' });
  }

  return {
    currentPassword: body.currentPassword,
    newPassword: newPassRes.value,
  };
}

/**
 * Validates initial password setup payload for Google-only accounts.
 */
export function validateSetPasswordInput(body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    throw new HttpError(400, 'Request body must be a JSON object.', 'INVALID_REQUEST');
  }

  const newPassRes = validatePasswordStrength(body.newPassword);
  if (!newPassRes.valid) {
    throw new HttpError(400, newPassRes.error, 'WEAK_PASSWORD', { field: 'newPassword' });
  }

  if (typeof body.confirmNewPassword !== 'string' || body.confirmNewPassword.length === 0) {
    throw new HttpError(400, 'Please confirm your new password.', 'VALIDATION_ERROR', { field: 'confirmNewPassword' });
  }
  if (newPassRes.value !== body.confirmNewPassword) {
    throw new HttpError(400, 'New password and confirmation do not match.', 'PASSWORD_MISMATCH', { field: 'confirmNewPassword' });
  }

  return {
    newPassword: newPassRes.value,
  };
}

/**
 * Validates password confirmation payload when linking a Google identity to a local account.
 */
export function validateGoogleLinkInput(body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    throw new HttpError(400, 'Request body must be a JSON object.', 'INVALID_REQUEST');
  }

  if (typeof body.password !== 'string' || body.password.length === 0) {
    throw new HttpError(400, 'Your existing account password is required to link Google.', 'VALIDATION_ERROR', { field: 'password' });
  }
  if (body.password.length > 128) {
    throw new HttpError(400, 'Password exceeds maximum allowed length.', 'VALIDATION_ERROR', { field: 'password' });
  }

  return { password: body.password };
}
