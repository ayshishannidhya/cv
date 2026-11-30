import { useState } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import { motion } from 'framer-motion';
import { Mail, Lock, ArrowRight, Eye, EyeOff, Check } from 'lucide-react';
import toast from 'react-hot-toast';
import { useAuth } from '../context/AuthContext';
import { authAPI } from '../services/api';
import NetworkBackground from '../components/NetworkBackground';

function CloudVaultMark({ size = 24 }) {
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
        stroke="#F4F4F5"
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <circle cx="13" cy="12.6" r="1.55" fill="#F4F4F5" />
      <path
        d="M13 14.15V16.65"
        stroke="#F4F4F5"
        strokeWidth="1.5"
        strokeLinecap="round"
      />
    </svg>
  );
}

export default function LoginPage() {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [rememberMe, setRememberMe] = useState(true);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const { login, loginDemo, demoModeEnabled } = useAuth();
  const navigate = useNavigate();

  const handleSubmit = async (e) => {
    e.preventDefault();
    setLoading(true);
    setError('');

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

    try {
      const response = await authAPI.login({ username, password });
      const { token, username: uname, userId } = response.data;
      login(token, { username: uname, userId });
      navigate('/');
    } catch (err) {
      setError(err.response?.data?.error || 'Invalid credentials or server unavailable.');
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

  return (
    <div className="auth-page">
      <NetworkBackground />

      <div className="auth-corner-brand">
        <CloudVaultMark size={20} />
        <span>CloudVault</span>
      </div>

      <motion.div
        className="auth-shell"
        initial={{ opacity: 0, y: 10 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.36, ease: [0.22, 1, 0.36, 1] }}
      >
        <div className="auth-card auth-card-mono">
          <div className="auth-header auth-header-mono">
            <div className="auth-logo-mono">
              <CloudVaultMark size={24} />
            </div>
            <h1>Sign in to CloudVault</h1>
          </div>

          <form onSubmit={handleSubmit} className="auth-form">
            <div className="form-group">
              <label htmlFor="login-username">Work Email</label>
              <div className="input-wrapper input-mono">
                <Mail size={14} strokeWidth={1.5} />
                <input
                  id="login-username"
                  type="text"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  placeholder="employee@company.com"
                  required={!demoModeEnabled}
                  disabled={loading}
                  autoComplete="username"
                />
              </div>
            </div>

            <div className="form-group">
              <label htmlFor="login-password">Password</label>
              <div className="input-wrapper input-mono">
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

            {error && (
              <motion.div
                className="auth-error"
                initial={{ opacity: 0, y: -4 }}
                animate={{ opacity: 1, y: 0 }}
              >
                {error}
              </motion.div>
            )}

            <motion.button
              type="submit"
              className="btn-mono-primary btn-full"
              disabled={loading}
              whileHover={{ y: -1 }}
              whileTap={{ scale: 0.99 }}
            >
              {loading ? (
                <div className="btn-spinner-dark" />
              ) : (
                <>
                  <span>{demoModeEnabled ? 'Sign In (Demo Mode)' : 'Sign In'}</span>
                  <ArrowRight size={15} />
                </>
              )}
            </motion.button>
          </form>

          {demoModeEnabled && (
            <>
              <div className="auth-divider">or</div>
              <motion.button
                type="button"
                className="btn-mono-secondary btn-full"
                onClick={handleQuickDemo}
                disabled={loading}
                whileHover={{ y: -1 }}
                whileTap={{ scale: 0.99 }}
              >
                <span>Enter Demo Workspace</span>
              </motion.button>
            </>
          )}

          <div className="auth-footer auth-footer-mono">
            <p>
              Don&apos;t have an account? <Link to="/register">Create account</Link>
            </p>
          </div>
        </div>
      </motion.div>
    </div>
  );
}
