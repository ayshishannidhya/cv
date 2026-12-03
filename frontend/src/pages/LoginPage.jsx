import { useState, useEffect } from 'react';
import { useNavigate, Link, useLocation, Navigate } from 'react-router-dom';
import { motion } from 'framer-motion';
import { Mail, Lock, ArrowRight, Eye, EyeOff, Check } from 'lucide-react';
import { toast } from 'react-hot-toast';
import { useAuth } from '../context/AuthContext';
import { authAPI } from '../services/api';
import NetworkBackground from '../components/NetworkBackground';
import {
  loginWithEmail,
  resendVerificationEmail,
  sendPasswordResetEmail,
  signInWithGoogle,
} from '../../../auth-system/services/supabaseAuthService';

function CloudVaultMark({ size = 44 }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 26 26"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-hidden="true"
    >
      <path
        d="M7.5 19.25H18.4C20.8 19.25 22.75 17.34 22.75 14.98C22.75 12.82 21.11 11.04 19 10.75C18.38 7.62 15.62 5.25 12.3 5.25C8.52 5.25 5.45 8.31 5.45 12.09C5.45 12.24 5.46 12.39 5.47 12.54C4.18 13.11 3.25 14.4 3.25 15.9C3.25 17.75 4.75 19.25 6.6 19.25H7.5Z"
        stroke="#f5f2eb"
        strokeWidth="1.8"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <circle cx="13" cy="12.6" r="1.65" fill="#f5f2eb" />
      <path
        d="M13 14.25V16.65"
        stroke="#f5f2eb"
        strokeWidth="1.8"
        strokeLinecap="round"
      />
    </svg>
  );
}

function GoogleIcon() {
  return (
    <svg width="16" height="16" viewBox="0 0 24 24" aria-hidden="true">
      <path
        fill="#EA4335"
        d="M12 5.04c1.64 0 3.12.56 4.28 1.66l3.2-3.2C17.54 1.68 14.96.6 12 .6 7.46.6 3.55 3.21 1.64 7.02l3.73 2.9C6.25 7.21 8.88 5.04 12 5.04z"
      />
      <path
        fill="#4285F4"
        d="M23.49 12.27c0-.86-.08-1.69-.22-2.49H12v4.71h6.45c-.28 1.5-1.12 2.77-2.39 3.62l3.69 2.86c2.16-1.99 3.74-4.92 3.74-8.7z"
      />
      <path
        fill="#FBBC05"
        d="M5.37 14.08A7.12 7.12 0 0 1 4.98 12c0-.72.13-1.42.39-2.08L1.64 7.02A11.38 11.38 0 0 0 .6 12c0 1.84.44 3.58 1.04 4.98l3.73-2.9z"
      />
      <path
        fill="#34A853"
        d="M12 23.4c3.24 0 5.96-1.07 7.95-2.91l-3.69-2.86c-1.07.72-2.44 1.15-4.26 1.15-3.12 0-5.75-2.17-6.63-5.08l-3.73 2.9C3.55 20.79 7.46 23.4 12 23.4z"
      />
    </svg>
  );
}

function AppleIcon() {
  return (
    <svg width="16" height="16" viewBox="0 0 24 24" fill="#f5f2eb" aria-hidden="true">
      <path d="M16.365 1.43c0 1.14-.493 2.27-1.177 3.08-.744.9-1.99 1.57-2.987 1.57-.12 0-.23-.02-.3-.03-.01-.06-.04-.22-.04-.39 0-1.15.572-2.27 1.206-2.98.804-.94 2.142-1.64 3.248-1.68.03.13.05.28.05.43zm4.565 15.71c-.03.07-.463 1.58-1.518 3.12-.945 1.34-1.94 2.71-3.43 2.71-1.517 0-1.9-.88-3.63-.88-1.698 0-2.302.91-3.67.91-1.377 0-2.332-1.26-3.428-2.8-1.287-1.82-2.323-4.63-2.323-7.28 0-4.28 2.797-6.55 5.552-6.55 1.448 0 2.675.95 3.6.95.865 0 2.222-1.01 3.902-1.01.613 0 2.886.06 4.374 2.19-.13.09-2.383 1.37-2.383 4.19 0 3.26 2.854 4.42 2.955 4.45z" />
    </svg>
  );
}

export default function LoginPage() {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [rememberMe, setRememberMe] = useState(true);
  const [forgotMode, setForgotMode] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [infoMessage, setInfoMessage] = useState('');
  const [unverifiedEmail, setUnverifiedEmail] = useState('');

  const { login, loginDemo, demoModeEnabled, supabaseEnabled, isAuthenticated, loading: authLoading } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();

  useEffect(() => {
    if (location.state?.verifiedMessage) {
      setInfoMessage(location.state.verifiedMessage);
    }
  }, [location.state]);

  if (authLoading) {
    return (
      <div className="loading-screen">
        <div className="loading-spinner" />
        <p>Restoring session...</p>
      </div>
    );
  }

  if (isAuthenticated) {
    return <Navigate to="/" replace />;
  }

  const handleSubmit = async (e) => {
    e.preventDefault();
    setLoading(true);
    setError('');
    setInfoMessage('');
    setUnverifiedEmail('');

    // Forgot Password Flow (Supabase Auth)
    if (forgotMode) {
      if (!supabaseEnabled) {
        setError('Password reset requires Supabase Auth configuration.');
        setLoading(false);
        return;
      }
      try {
        const res = await sendPasswordResetEmail(username);
        setInfoMessage(res.message);
      } catch (err) {
        setError(err.message || 'Unable to send reset link.');
      } finally {
        setLoading(false);
      }
      return;
    }

    // Supabase Auth Flow (active when VITE_DEMO_MODE is false and Supabase is configured)
    if (!demoModeEnabled && supabaseEnabled) {
      try {
        const result = await loginWithEmail({ email: username, password });
        login(result.token, result.user);
        toast.success('Signed in');
        navigate('/');
      } catch (err) {
        setError(err.message || 'Invalid email or password.');
        if (err.unverified && err.email) {
          setUnverifiedEmail(err.email);
        }
      } finally {
        setLoading(false);
      }
      return;
    }

    // Demo Mode Flow (VITE_DEMO_MODE=true)
    if (demoModeEnabled) {
      setTimeout(() => {
        try {
          loginDemo(username || 'demo.presenter');
          toast.success('Signed into local demo workspace');
          navigate('/');
        } catch (err) {
          setError(err.message || 'Demo login failed.');
        } finally {
          setLoading(false);
        }
      }, 300);
      return;
    }

    // Legacy Spring Boot Backend Auth Fallback (when Supabase is not configured)
    try {
      const response = await authAPI.login({ username, password });
      const { token, username: uname, userId } = response.data;
      const keyVaultError = await login(token, { username: uname, userId }, password);
      if (keyVaultError) toast.error(keyVaultError);
      navigate('/');
    } catch (err) {
      setError(err.response?.data?.error || 'Invalid credentials or server unavailable.');
    } finally {
      setLoading(false);
    }
  };

  const handleResendVerification = async () => {
    if (!unverifiedEmail) return;
    setLoading(true);
    setError('');
    try {
      const res = await resendVerificationEmail(unverifiedEmail);
      setInfoMessage(res.message);
      setUnverifiedEmail('');
    } catch (err) {
      setError(err.message || 'Failed to resend verification email.');
    } finally {
      setLoading(false);
    }
  };

  const handleQuickDemo = () => {
    if (!demoModeEnabled) return;
    setLoading(true);
    setError('');
    setTimeout(() => {
      loginDemo(username || 'demo.presenter');
      toast.success('Entered local demo workspace');
      navigate('/');
      setLoading(false);
    }, 250);
  };

  const handleGoogleSignIn = async () => {
    setError('');
    setInfoMessage('');

    // Real Supabase Google OAuth when Supabase is configured and Demo Mode is off
    if (supabaseEnabled && !demoModeEnabled) {
      setLoading(true);
      try {
        await signInWithGoogle();
        // Browser will redirect to Google; reset loading if still on page after 8s
        setTimeout(() => setLoading(false), 8000);
      } catch (err) {
        setError(err.message || 'Google Sign-In failed. Please try again.');
        setLoading(false);
      }
      return;
    }

    // Demo Mode fallback when VITE_DEMO_MODE=true
    if (demoModeEnabled) {
      setLoading(true);
      setTimeout(() => {
        loginDemo(username || 'google.user');
        toast.success('Signed in with Google (Demo)');
        navigate('/');
        setLoading(false);
      }, 250);
      return;
    }

    setError('Google Sign-In requires Supabase configuration (VITE_SUPABASE_URL and VITE_SUPABASE_ANON_KEY).');
  };

  const handleSocialDemo = (provider) => {
    if (!demoModeEnabled) {
      setError(`${provider} sign-in is only available when local demo mode is enabled.`);
      return;
    }
    setLoading(true);
    setError('');
    setTimeout(() => {
      loginDemo(username || `${provider.toLowerCase()}.user`);
      toast.success(`Signed in with ${provider} (Demo)`);
      navigate('/');
      setLoading(false);
    }, 250);
  };

  return (
    <div className="auth-page">
      <NetworkBackground />

      <motion.div
        className="auth-shell auth-shell-unboxed"
        initial={{ opacity: 0, y: 8 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.32, ease: [0.22, 1, 0.36, 1] }}
      >
        <div className="auth-header auth-header-unboxed">
          <div className="auth-mark-floating">
            <CloudVaultMark size={44} />
          </div>
          <h1>{forgotMode ? 'Reset Password' : 'CloudVault'}</h1>
        </div>

        <form onSubmit={handleSubmit} className="auth-form">
          <div className="form-group">
            <label htmlFor="login-username">Work Email</label>
            <div className="input-wrapper input-unboxed">
              <Mail size={14} strokeWidth={1.5} />
              <input
                id="login-username"
                type="text"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="employee@company.com"
                required={!demoModeEnabled || forgotMode}
                disabled={loading}
                autoComplete="username"
              />
            </div>
          </div>

          {!forgotMode && (
            <>
              <div className="form-group">
                <div className="form-label-row">
                  <label htmlFor="login-password">Password</label>
                  <button
                    type="button"
                    onClick={() => {
                      setForgotMode(true);
                      setError('');
                      setInfoMessage('');
                    }}
                    style={{
                      background: 'none',
                      border: 'none',
                      color: 'rgba(232, 226, 213, 0.72)',
                      fontSize: '13px',
                      cursor: 'pointer',
                      padding: 0,
                    }}
                  >
                    Forgot password?
                  </button>
                </div>
                <div className="input-wrapper input-unboxed">
                  <Lock size={14} strokeWidth={1.5} />
                  <input
                    id="login-password"
                    type={showPassword ? 'text' : 'password'}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="••••••••••••"
                    required={!demoModeEnabled}
                    disabled={loading}
                    autoComplete="current-password"
                  />
                  <button
                    type="button"
                    className="input-visibility-btn"
                    onClick={() => setShowPassword((prev) => !prev)}
                    aria-label={showPassword ? 'Hide password' : 'Show password'}
                    tabIndex={-1}
                  >
                    {showPassword ? (
                      <EyeOff size={14} strokeWidth={1.5} />
                    ) : (
                      <Eye size={14} strokeWidth={1.5} />
                    )}
                  </button>
                </div>
              </div>

              <div className="auth-options-row">
                <label className="checkbox-label checkbox-mono">
                  <input
                    type="checkbox"
                    checked={rememberMe}
                    onChange={(e) => setRememberMe(e.target.checked)}
                    className="sr-only-checkbox"
                  />
                  <span className={`custom-checkbox ${rememberMe ? 'checked' : ''}`} aria-hidden="true">
                    {rememberMe && <Check size={10} strokeWidth={2.4} />}
                  </span>
                  <span>Remember me</span>
                </label>
              </div>
            </>
          )}

          {error && (
            <motion.div
              className="auth-error"
              initial={{ opacity: 0, y: -4 }}
              animate={{ opacity: 1, y: 0 }}
            >
              <div>{error}</div>
              {unverifiedEmail && (
                <button
                  type="button"
                  onClick={handleResendVerification}
                  style={{
                    marginTop: '0.5rem',
                    background: 'none',
                    border: 'none',
                    color: '#f5f2eb',
                    textDecoration: 'underline',
                    fontSize: '13px',
                    cursor: 'pointer',
                    padding: 0,
                  }}
                >
                  Resend verification link
                </button>
              )}
            </motion.div>
          )}

          {infoMessage && (
            <motion.div
              className="auth-status"
              initial={{ opacity: 0, y: -4 }}
              animate={{ opacity: 1, y: 0 }}
            >
              {infoMessage}
            </motion.div>
          )}

          <motion.button
            type="submit"
            className="btn-cream-primary btn-full"
            disabled={loading}
            whileTap={{ scale: 0.99 }}
          >
            {loading ? (
              <div className="btn-spinner-dark" />
            ) : forgotMode ? (
              <>
                <span>Send Reset Link</span>
                <ArrowRight size={15} />
              </>
            ) : (
              <>
                <span>{demoModeEnabled ? 'Sign In (Demo Mode)' : 'Sign In'}</span>
                <ArrowRight size={15} />
              </>
            )}
          </motion.button>

          {forgotMode && (
            <button
              type="button"
              className="btn-cream-secondary btn-full"
              onClick={() => {
                setForgotMode(false);
                setError('');
                setInfoMessage('');
              }}
              disabled={loading}
            >
              Back to Sign In
            </button>
          )}
        </form>

        {!forgotMode && (
          <>
            <div className="auth-divider">or</div>

            <div className="auth-social-stack">
              <button
                type="button"
                className="btn-social-auth btn-full"
                onClick={handleGoogleSignIn}
                disabled={loading}
              >
                <GoogleIcon />
                <span>Continue with Google</span>
              </button>

              <button
                type="button"
                className="btn-social-auth btn-full"
                onClick={() => handleSocialDemo('Apple')}
                disabled={loading}
              >
                <AppleIcon />
                <span>Continue with Apple</span>
              </button>

              {demoModeEnabled && (
                <motion.button
                  type="button"
                  className="btn-cream-secondary btn-full"
                  onClick={handleQuickDemo}
                  disabled={loading}
                  whileTap={{ scale: 0.99 }}
                >
                  <span>Enter Demo Workspace</span>
                </motion.button>
              )}
            </div>
          </>
        )}

        <div className="auth-footer auth-footer-unboxed">
          <p>
            New to CloudVault? <Link to="/register">Create an account</Link>
          </p>
        </div>
      </motion.div>
    </div>
  );
}
