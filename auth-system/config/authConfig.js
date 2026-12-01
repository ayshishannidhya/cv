/**
 * Authentication Configuration & Redirect URLs
 * Supports both local development and production deployment domains.
 */

export const AUTH_ROUTES = {
  LOGIN: '/login',
  REGISTER: '/register',
  CALLBACK: '/auth/callback',
  RESET_PASSWORD: '/reset-password',
  DASHBOARD: '/',
};

export function getAppBaseUrl() {
  const configured = import.meta.env.VITE_APP_URL?.trim();
  if (configured) {
    return configured.replace(/\/+$/, '');
  }
  if (typeof window !== 'undefined' && window.location?.origin) {
    return window.location.origin;
  }
  return 'http://localhost:5173';
}

export function getEmailVerificationRedirectUrl() {
  return `${getAppBaseUrl()}${AUTH_ROUTES.CALLBACK}`;
}

export function getPasswordResetRedirectUrl() {
  return `${getAppBaseUrl()}${AUTH_ROUTES.RESET_PASSWORD}`;
}
