const TOKEN_KEY = 'jwt_token';
const USER_KEY = 'user';

export function getLocalToken() {
  return sessionStorage.getItem(TOKEN_KEY);
}

export function saveLocalSession(token, user) {
  sessionStorage.setItem(TOKEN_KEY, token);
  sessionStorage.setItem(USER_KEY, JSON.stringify(user));
}

export function clearLocalSession() {
  sessionStorage.removeItem(TOKEN_KEY);
  sessionStorage.removeItem(USER_KEY);
  localStorage.removeItem(TOKEN_KEY);
  localStorage.removeItem(USER_KEY);
}

export function restoreLocalSession() {
  const token = getLocalToken() || localStorage.getItem(TOKEN_KEY);
  const user = getLocalToken() ? sessionStorage.getItem(USER_KEY) : localStorage.getItem(USER_KEY);
  if (!token || !user) return null;

  try {
    const restored = JSON.parse(user);
    if (!restored?.username) throw new Error('Invalid saved user');
    saveLocalSession(token, restored);
    localStorage.removeItem(TOKEN_KEY);
    localStorage.removeItem(USER_KEY);
    return { token, user: restored };
  } catch {
    clearLocalSession();
    return null;
  }
}
