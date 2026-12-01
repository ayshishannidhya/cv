/**
 * Input Validation & Safe Error Mapping for LockMaster Auth
 */

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

export function validateEmail(email) {
  const cleaned = (email || '').trim().toLowerCase();
  if (!cleaned) {
    return { valid: false, value: '', error: 'Email address is required.' };
  }
  if (cleaned.length > 254 || !EMAIL_REGEX.test(cleaned)) {
    return { valid: false, value: cleaned, error: 'Please enter a valid email address.' };
  }
  return { valid: true, value: cleaned, error: null };
}

export function validateName(name) {
  const cleaned = (name || '').trim();
  if (!cleaned) {
    return { valid: false, value: '', error: 'Full name is required.' };
  }
  if (cleaned.length < 2 || cleaned.length > 80) {
    return { valid: false, value: cleaned, error: 'Name must be between 2 and 80 characters.' };
  }
  return { valid: true, value: cleaned, error: null };
}

export function validatePassword(password, { requireComplexity = true } = {}) {
  if (!password) {
    return { valid: false, error: 'Password is required.' };
  }
  if (password.length < 8) {
    return { valid: false, error: 'Password must be at least 8 characters long.' };
  }
  if (password.length > 128) {
    return { valid: false, error: 'Password must not exceed 128 characters.' };
  }
  if (requireComplexity) {
    if (!/[A-Z]/.test(password) || !/[a-z]/.test(password) || !/[0-9]/.test(password)) {
      return {
        valid: false,
        error: 'Password must include uppercase, lowercase, and at least one number.',
      };
    }
  }
  return { valid: true, error: null };
}

export function validateRegistrationInput({ name, email, password, confirmPassword }) {
  const nameCheck = validateName(name);
  if (!nameCheck.valid) return nameCheck;

  const emailCheck = validateEmail(email);
  if (!emailCheck.valid) return emailCheck;

  const passwordCheck = validatePassword(password, { requireComplexity: true });
  if (!passwordCheck.valid) return passwordCheck;

  if (confirmPassword !== undefined && password !== confirmPassword) {
    return { valid: false, error: 'Passwords do not match.' };
  }

  return {
    valid: true,
    value: {
      name: nameCheck.value,
      email: emailCheck.value,
      password,
    },
    error: null,
  };
}

/**
 * Map raw Supabase Auth errors to safe, user-friendly messages without
 * leaking internal database or infrastructure details.
 */
export function mapAuthError(error, fallback = 'Authentication request failed. Please try again.') {
  const msg = (error?.message || '').toLowerCase();

  if (msg.includes('invalid login credentials')) {
    return 'Invalid email or password.';
  }
  if (msg.includes('email not confirmed')) {
    return 'Please verify your email address before signing in. Check your inbox for the verification link.';
  }
  if (msg.includes('already registered') || msg.includes('user already exists')) {
    return 'An account with this email already exists. Please sign in or reset your password.';
  }
  if (msg.includes('rate limit') || msg.includes('too many requests')) {
    return 'Too many attempts. Please wait a moment and try again.';
  }
  if (msg.includes('bad_oauth_state') || msg.includes('oauth state not found') || msg.includes('state not found or expired')) {
    return 'Your Google sign-in session expired or was interrupted. Please click Continue with Google to try again.';
  }
  if (msg.includes('expired') || msg.includes('otp_expired')) {
    return 'This link has expired. Please request a new one.';
  }
  if (msg.includes('invalid') && (msg.includes('token') || msg.includes('link') || msg.includes('code'))) {
    return 'This verification or reset link is invalid or has already been used.';
  }
  if (msg.includes('same_password') || msg.includes('different from the old password')) {
    return 'New password must be different from your previous password.';
  }

  return error?.message || fallback;
}
