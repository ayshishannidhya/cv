/**
 * Authentication Configuration & Redirect URLs
 * Never redirects deployed users to localhost.
 */

export const AUTH_ROUTES = {
  LOGIN: '/login',
  REGISTER: '/register',
  CALLBACK: '/auth/callback',
  RESET_PASSWORD: '/reset-password',
  DASHBOARD: '/',
};

export const PRODUCTION_APP_URL = 'https://lockmaster-delta.vercel.app';
export const LOCAL_DEV_URL = 'http://localhost:5173';

function isLocalhostHostname(hostname = '') {
  return (
    hostname === 'localhost' ||
    hostname === '127.0.0.1' ||
    hostname === '[::1]'
  );
}

function isLocalhostUrl(url = '') {
  try {
    return isLocalhostHostname(new URL(url).hostname);
  } catch {
    return url.includes('localhost') || url.includes('127.0.0.1');
  }
}

export function getAppBaseUrl() {
  const configured = import.meta.env?.VITE_APP_URL?.trim()?.replace(/\/+$/, '') || '';

  if (typeof window !== 'undefined' && window.location?.origin) {
    const { origin, hostname } = window.location;

    // Only allow localhost redirects when actually running on localhost
    if (isLocalhostHostname(hostname)) {
      return origin;
    }

    // Deployed environment: never allow a localhost VITE_APP_URL to leak into redirects
    if (configured && !isLocalhostUrl(configured)) {
      return configured;
    }

    return origin || PRODUCTION_APP_URL;
  }

  if (configured && !(import.meta.env?.PROD && isLocalhostUrl(configured))) {
    return configured;
  }

  return import.meta.env?.PROD ? PRODUCTION_APP_URL : LOCAL_DEV_URL;
}

export function getEmailVerificationRedirectUrl() {
  return `${getAppBaseUrl()}${AUTH_ROUTES.CALLBACK}`;
}

export function getPasswordResetRedirectUrl() {
  return `${getAppBaseUrl()}${AUTH_ROUTES.RESET_PASSWORD}`;
}
