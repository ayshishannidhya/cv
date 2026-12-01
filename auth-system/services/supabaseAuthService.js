import { getSupabaseClient, isSupabaseConfigured, supabase } from '../config/supabaseClient';
import {
  getEmailVerificationRedirectUrl,
  getPasswordResetRedirectUrl,
} from '../config/authConfig';
import {
  validateEmail,
  validatePassword,
  validateRegistrationInput,
  mapAuthError,
} from '../validation/authValidation';

/**
 * Format a Supabase user into the LockMaster session user object.
 */
export function toLockMasterUser(supaUser) {
  if (!supaUser) return null;
  const emailVerified = Boolean(supaUser.email_confirmed_at || supaUser.confirmed_at);
  return {
    userId: supaUser.id,
    email: supaUser.email,
    username:
      supaUser.user_metadata?.full_name ||
      supaUser.user_metadata?.username ||
      supaUser.email?.split('@')[0] ||
      'User',
    emailVerified,
    provider: 'supabase',
  };
}

/**
 * Register a new user with email verification link (no OTP, no unverified login).
 */
export async function registerWithEmail({ name, email, password, confirmPassword }) {
  const client = getSupabaseClient();
  const validation = validateRegistrationInput({ name, email, password, confirmPassword });
  if (!validation.valid) {
    throw new Error(validation.error);
  }

  const { name: cleanName, email: cleanEmail, password: validPassword } = validation.value;

  const { data, error } = await client.auth.signUp({
    email: cleanEmail,
    password: validPassword,
    options: {
      emailRedirectTo: getEmailVerificationRedirectUrl(),
      data: {
        full_name: cleanName,
        username: cleanName,
      },
    },
  });

  if (error) {
    throw new Error(mapAuthError(error, 'Registration failed.'));
  }

  // Supabase returns empty identities array when email already exists (with enumeration protection)
  if (data?.user && Array.isArray(data.user.identities) && data.user.identities.length === 0) {
    throw new Error(
      'An account with this email already exists. Please sign in or reset your password.'
    );
  }

  // Never activate an unverified session automatically
  if (data?.session && !data.user?.email_confirmed_at) {
    await client.auth.signOut();
  }

  return {
    status: 'verification_sent',
    email: cleanEmail,
    message: `Verification link sent to ${cleanEmail}. Please check your inbox and verify your email before signing in.`,
  };
}

/**
 * Resend verification link for an unverified account.
 */
export async function resendVerificationEmail(email) {
  const client = getSupabaseClient();
  const emailCheck = validateEmail(email);
  if (!emailCheck.valid) {
    throw new Error(emailCheck.error);
  }

  const { error } = await client.auth.resend({
    type: 'signup',
    email: emailCheck.value,
    options: {
      emailRedirectTo: getEmailVerificationRedirectUrl(),
    },
  });

  if (error) {
    throw new Error(mapAuthError(error, 'Could not resend verification email.'));
  }

  return {
    message: `A new verification link has been sent to ${emailCheck.value}.`,
  };
}

/**
 * Sign in with email and password. Blocks unverified accounts.
 */
export async function loginWithEmail({ email, password }) {
  const client = getSupabaseClient();
  const emailCheck = validateEmail(email);
  if (!emailCheck.valid) {
    throw new Error(emailCheck.error);
  }
  if (!password) {
    throw new Error('Password is required.');
  }

  const { data, error } = await client.auth.signInWithPassword({
    email: emailCheck.value,
    password,
  });

  if (error) {
    const err = new Error(mapAuthError(error, 'Invalid email or password.'));
    err.unverified = (error.message || '').toLowerCase().includes('email not confirmed');
    err.email = emailCheck.value;
    throw err;
  }

  const user = data?.user;
  if (!user || (!user.email_confirmed_at && !user.confirmed_at)) {
    await client.auth.signOut();
    const err = new Error(
      'Your email is not verified yet. Please click the verification link sent to your inbox.'
    );
    err.unverified = true;
    err.email = emailCheck.value;
    throw err;
  }

  // Ensure profile record exists in public.profiles (best-effort; RLS protects access)
  await ensureUserProfile(user);

  return {
    session: data.session,
    token: data.session?.access_token,
    user: toLockMasterUser(user),
  };
}

/**
 * Send password reset email link.
 */
export async function sendPasswordResetEmail(email) {
  const client = getSupabaseClient();
  const emailCheck = validateEmail(email);
  if (!emailCheck.valid) {
    throw new Error(emailCheck.error);
  }

  const { error } = await client.auth.resetPasswordForEmail(emailCheck.value, {
    redirectTo: getPasswordResetRedirectUrl(),
  });

  if (error) {
    throw new Error(mapAuthError(error, 'Unable to send password reset email.'));
  }

  return {
    message: `If an account exists for ${emailCheck.value}, a password reset link has been sent.`,
  };
}

/**
 * Update password during recovery flow (after clicking reset link).
 */
export async function updateUserPassword({ newPassword, confirmPassword }) {
  const client = getSupabaseClient();
  const pwCheck = validatePassword(newPassword, { requireComplexity: true });
  if (!pwCheck.valid) {
    throw new Error(pwCheck.error);
  }
  if (newPassword !== confirmPassword) {
    throw new Error('Passwords do not match.');
  }

  const { data, error } = await client.auth.updateUser({
    password: newPassword,
  });

  if (error) {
    throw new Error(mapAuthError(error, 'Failed to update password.'));
  }

  return {
    user: toLockMasterUser(data?.user),
    message: 'Your password has been updated successfully.',
  };
}

/**
 * Sign in with Google OAuth via Supabase Auth.
 * Redirects to /auth/callback on the current origin (e.g. http://localhost:5173/auth/callback).
 */
export async function signInWithGoogle() {
  const client = getSupabaseClient();
  const redirectTo = getEmailVerificationRedirectUrl();

  // Pre-flight check: verify Google provider is enabled in Supabase before redirecting
  try {
    const supabaseUrl = import.meta.env.VITE_SUPABASE_URL?.trim();
    const supabaseAnonKey = import.meta.env.VITE_SUPABASE_ANON_KEY?.trim();
    const settingsRes = await fetch(`${supabaseUrl}/auth/v1/settings`, {
      headers: { apikey: supabaseAnonKey },
    });
    if (settingsRes.ok) {
      const settings = await settingsRes.json();
      if (settings?.external && settings.external.google === false) {
        throw new Error(
          'Google Sign-In is not enabled in Supabase yet. Enable Google under Authentication → Providers and add your Google Client ID & Secret.'
        );
      }
    }
  } catch (err) {
    if (err.message?.includes('not enabled in Supabase')) {
      throw err;
    }
    // Ignore transient pre-flight network error and let signInWithOAuth proceed
  }

  const { data, error } = await client.auth.signInWithOAuth({
    provider: 'google',
    options: {
      redirectTo,
      queryParams: {
        access_type: 'offline',
        prompt: 'select_account',
      },
    },
  });

  if (error) {
    throw new Error(mapAuthError(error, 'Failed to start Google Sign-In.'));
  }

  if (!data?.url) {
    throw new Error('Google OAuth redirect URL was not returned by Supabase.');
  }

  return data;
}

// Cache in-flight PKCE exchanges by code so React StrictMode double-mount never exchanges twice
const inFlightCodeExchanges = new Map();

/**
 * Handle email verification, Google OAuth, and password reset callbacks from Supabase redirect URLs.
 * Supports PKCE (?code=...), hash fragments (#access_token=...&type=...), and error/cancellation params.
 */
export async function handleAuthRedirectCallback(currentUrl = window.location.href) {
  const client = getSupabaseClient();
  const url = new URL(currentUrl);
  const searchParams = url.searchParams;
  const hashParams = new URLSearchParams(url.hash.replace(/^#/, ''));

  const errorCode = searchParams.get('error') || hashParams.get('error');
  const errorDesc = searchParams.get('error_description') || hashParams.get('error_description');

  if (errorCode || errorDesc) {
    if (errorCode === 'access_denied') {
      throw new Error('Google Sign-In was cancelled.');
    }
    throw new Error(
      mapAuthError(
        { message: errorDesc || errorCode },
        'Authentication failed, or this link is invalid or expired.'
      )
    );
  }

  const type = searchParams.get('type') || hashParams.get('type');

  // 1. Check if Supabase's detectSessionInUrl already processed the callback
  const { data: existingData, error: sessionErr } = await client.auth.getSession();
  if (sessionErr) {
    throw new Error(mapAuthError(sessionErr, 'Unable to verify authentication session.'));
  }
  if (existingData?.session?.user) {
    await ensureUserProfile(existingData.session.user);
    return {
      type: type || 'oauth',
      session: existingData.session,
      user: toLockMasterUser(existingData.session.user),
      message:
        type === 'recovery'
          ? 'Reset link verified. Please choose a new password.'
          : 'Signed in successfully.',
    };
  }

  // 2. Otherwise exchange PKCE code once (deduplicated for React StrictMode)
  const code = searchParams.get('code');
  if (code) {
    let exchangePromise = inFlightCodeExchanges.get(code);
    if (!exchangePromise) {
      exchangePromise = Promise.race([
        client.auth.exchangeCodeForSession(code),
        new Promise((_, reject) =>
          setTimeout(() => reject(new Error('Authentication timed out. Please try again.')), 12000)
        ),
      ]).finally(() => {
        inFlightCodeExchanges.delete(code);
      });
      inFlightCodeExchanges.set(code, exchangePromise);
    }

    const { data, error } = await exchangePromise;
    if (error) {
      throw new Error(
        mapAuthError(error, 'This link is invalid, expired, or has already been used.')
      );
    }
    if (data?.user) {
      await ensureUserProfile(data.user);
    }
    return {
      type: type || 'oauth',
      session: data?.session,
      user: toLockMasterUser(data?.user),
      message:
        type === 'recovery'
          ? 'Reset link verified. Please choose a new password.'
          : 'Signed in successfully.',
    };
  }

  throw new Error('No authentication session or code found. Please try signing in again.');
}

/**
 * Securely sign out and clear Supabase session.
 */
export async function logoutSession() {
  if (!isSupabaseConfigured() || !supabase) return;
  await supabase.auth.signOut();
}

/**
 * Retrieve current verified Supabase session (if any).
 */
export async function getVerifiedSession() {
  if (!isSupabaseConfigured() || !supabase) return null;
  const { data, error } = await supabase.auth.getSession();
  if (error || !data?.session?.user) return null;

  const user = data.session.user;
  if (!user.email_confirmed_at && !user.confirmed_at) {
    return null;
  }

  return {
    session: data.session,
    token: data.session.access_token,
    user: toLockMasterUser(user),
  };
}

/**
 * Subscribe to Supabase Auth state changes.
 */
export function subscribeToAuthChanges(callback) {
  if (!isSupabaseConfigured() || !supabase) {
    return () => {};
  }
  const {
    data: { subscription },
  } = supabase.auth.onAuthStateChange((event, session) => {
    callback(event, session);
  });
  return () => subscription.unsubscribe();
}

/**
 * Best-effort profile sync to public.profiles (protected by RLS: auth.uid() = id).
 */
async function ensureUserProfile(supaUser) {
  if (!supabase || !supaUser) return;
  try {
    const fullName =
      supaUser.user_metadata?.full_name ||
      supaUser.user_metadata?.username ||
      supaUser.email?.split('@')[0] ||
      'User';

    await supabase.from('profiles').upsert(
      {
        id: supaUser.id,
        full_name: fullName,
        email: supaUser.email,
        updated_at: new Date().toISOString(),
      },
      { onConflict: 'id' }
    );
  } catch {
    // Non-fatal if profiles table hasn't been created yet
  }
}
