import { createContext, useContext, useState, useEffect } from 'react';
import { isDemoModeEnabled, DEMO_SESSION_KEY, createDemoUserSession } from '../config/demoMode';

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [token, setToken] = useState(null);
  const [isDemoSession, setIsDemoSession] = useState(false);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    // Restore demo session only when VITE_DEMO_MODE=true
    if (isDemoModeEnabled()) {
      const savedDemo = sessionStorage.getItem(DEMO_SESSION_KEY);
      if (savedDemo) {
        try {
          const parsed = JSON.parse(savedDemo);
          setToken(parsed.token);
          setUser(parsed.user);
          setIsDemoSession(true);
          setLoading(false);
          return;
        } catch {
          sessionStorage.removeItem(DEMO_SESSION_KEY);
        }
      }
    }

    // Restore real backend JWT session from localStorage
    const savedToken = localStorage.getItem('jwt_token');
    const savedUser = localStorage.getItem('user');
    if (savedToken && savedUser) {
      try {
        setToken(savedToken);
        setUser(JSON.parse(savedUser));
        setIsDemoSession(false);
      } catch {
        localStorage.removeItem('jwt_token');
        localStorage.removeItem('user');
      }
    }
    setLoading(false);
  }, []);

  const login = (tokenValue, userData) => {
    localStorage.setItem('jwt_token', tokenValue);
    localStorage.setItem('user', JSON.stringify(userData));
    setToken(tokenValue);
    setUser(userData);
    setIsDemoSession(false);
  };

  const loginDemo = (usernameInput) => {
    if (!isDemoModeEnabled()) {
      throw new Error('Demo mode is disabled.');
    }
    const session = createDemoUserSession(usernameInput);
    sessionStorage.setItem(DEMO_SESSION_KEY, JSON.stringify(session));
    setToken(session.token);
    setUser(session.user);
    setIsDemoSession(true);
    return session;
  };

  const logout = () => {
    localStorage.removeItem('jwt_token');
    localStorage.removeItem('user');
    sessionStorage.removeItem(DEMO_SESSION_KEY);
    setToken(null);
    setUser(null);
    setIsDemoSession(false);
  };

  const isAuthenticated = !!token;

  return (
    <AuthContext.Provider
      value={{
        user,
        token,
        loading,
        isAuthenticated,
        isDemoSession,
        demoModeEnabled: isDemoModeEnabled(),
        login,
        loginDemo,
        logout,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
}
