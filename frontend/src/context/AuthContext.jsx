import { createContext, useContext, useState, useEffect } from 'react';
import { isDemoModeEnabled, DEMO_SESSION_KEY, createDemoUserSession } from '../config/demoMode';
import { isSupabaseConfigured } from '../../../auth-system/config/supabaseClient';
import {
  getVerifiedSession,
  logoutSession,
  subscribeToAuthChanges,
  toLockMasterUser,
} from '../../../auth-system/services/supabaseAuthService';

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [token, setToken] = useState(null);
  const [isDemoSession, setIsDemoSession] = useState(false);
  const [loading, setLoading] = useState(true);
  const supabaseEnabled = isSupabaseConfigured();

  useEffect(() => {
    let mounted = true;

    async function initAuth() {
      // 1. Restore Supabase verified session if configured
      if (supabaseEnabled) {
        try {
          const supaSession = await getVerifiedSession();
          if (mounted && supaSession) {
            setToken(supaSession.token);
            setUser(supaSession.user);
            setIsDemoSession(false);
            setLoading(false);
            return;
          }
        } catch {
          // Fall through to other session checks
        }
      }

      // 2. Restore demo session only when VITE_DEMO_MODE=true
      if (isDemoModeEnabled()) {
        const savedDemo = sessionStorage.getItem(DEMO_SESSION_KEY);
        if (savedDemo) {
          try {
            const parsed = JSON.parse(savedDemo);
            if (mounted) {
              setToken(parsed.token);
              setUser(parsed.user);
              setIsDemoSession(true);
              setLoading(false);
            }
            return;
          } catch {
            sessionStorage.removeItem(DEMO_SESSION_KEY);
          }
        }
      }

      // 3. Restore real backend JWT session from localStorage
      const savedToken = localStorage.getItem('jwt_token');
      const savedUser = localStorage.getItem('user');
      if (savedToken && savedUser) {
        try {
          if (mounted) {
            setToken(savedToken);
            setUser(JSON.parse(savedUser));
            setIsDemoSession(false);
          }
        } catch {
          localStorage.removeItem('jwt_token');
          localStorage.removeItem('user');
        }
      }

      if (mounted) setLoading(false);
    }

    initAuth();

    const unsubscribe = subscribeToAuthChanges((event, session) => {
      if (!mounted) return;
      if (event === 'SIGNED_OUT') {
        setToken(null);
        setUser(null);
        setIsDemoSession(false);
        setLoading(false);
        return;
      }
      if (
        (event === 'INITIAL_SESSION' || event === 'SIGNED_IN' || event === 'TOKEN_REFRESHED' || event === 'USER_UPDATED') &&
        session?.user
      ) {
        const mapped = toLockMasterUser(session.user);
        if (mapped?.emailVerified) {
          setToken(session.access_token);
          setUser(mapped);
          setIsDemoSession(false);
          setLoading(false);
        }
      }
    });

    return () => {
      mounted = false;
      unsubscribe();
    };
  }, [supabaseEnabled]);

  const login = (tokenValue, userData) => {
    if (userData?.provider !== 'supabase') {
      localStorage.setItem('jwt_token', tokenValue);
      localStorage.setItem('user', JSON.stringify(userData));
    }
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

  const logout = async () => {
    localStorage.removeItem('jwt_token');
    localStorage.removeItem('user');
    sessionStorage.removeItem(DEMO_SESSION_KEY);
    await logoutSession();
    setToken(null);
    setUser(null);
    setIsDemoSession(false);
  };

  const isAuthenticated = !!token && (user?.provider !== 'supabase' || Boolean(user?.emailVerified));

  return (
    <AuthContext.Provider
      value={{
        user,
        token,
        loading,
        isAuthenticated,
        isDemoSession,
        demoModeEnabled: isDemoModeEnabled(),
        supabaseEnabled,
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
