const TOKEN_KEY = 'jwt_token';
const USER_KEY = 'user';

export function saveLocalSession(user) {
  clearLocalSession();
  sessionStorage.setItem(USER_KEY, JSON.stringify(user));
}

export function clearLocalSession() {
  sessionStorage.removeItem(TOKEN_KEY);
  sessionStorage.removeItem(USER_KEY);
  localStorage.removeItem(TOKEN_KEY);
  localStorage.removeItem(USER_KEY);
}

export function restoreLocalSession() {
  try {
    const user = JSON.parse(sessionStorage.getItem(USER_KEY));
    return user?.username ? { user } : null;
  } catch {
    clearLocalSession();
    return null;
  }
}
