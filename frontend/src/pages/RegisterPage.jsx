import { useState } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import { motion } from 'framer-motion';
import { User, Lock, Mail, Shield, ArrowRight } from 'lucide-react';
import toast from 'react-hot-toast';
import { useAuth } from '../context/AuthContext';
import { authAPI } from '../services/api';
import { generateAndStoreKeyPair } from '../crypto/cryptoUtils';

export default function RegisterPage() {
  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [loading, setLoading] = useState(false);
  const [status, setStatus] = useState('');
  const [error, setError] = useState('');
  const { login, loginDemo, demoModeEnabled } = useAuth();
  const navigate = useNavigate();

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');

    if (password !== confirmPassword) {
      setError('Passwords do not match');
      return;
    }

    setLoading(true);

    if (demoModeEnabled) {
      try {
        setStatus('Generating local RSA-2048 key pair...');
        await generateAndStoreKeyPair(username || 'demo.presenter');
        loginDemo(username || 'demo.presenter');
        toast.success('Demo account created locally');
        navigate('/');
      } catch (err) {
        setError(err.message || 'Demo registration failed');
      } finally {
        setLoading(false);
        setStatus('');
      }
      return;
    }

    try {
      setStatus('Generating RSA-2048 key pair in browser...');
      const rsaPublicKey = await generateAndStoreKeyPair(username);

      setStatus('Creating your encrypted account...');
      const response = await authAPI.register({
        username,
        email: email || undefined,
        password,
        rsaPublicKey,
      });

      const { token, username: uname, userId } = response.data;
      login(token, { username: uname, userId });
      navigate('/');
    } catch (err) {
      setError(err.response?.data?.error || err.message || 'Registration failed');
    } finally {
      setLoading(false);
      setStatus('');
    }
  };

  return (
    <div className="auth-page">
      <div className="auth-ambient">
        <div className="auth-grid-bg" />
        <div className="ambient-orb ambient-orb-1" />
        <div className="ambient-orb ambient-orb-2" />
      </div>

      <motion.div
        className="auth-shell"
        initial={{ opacity: 0, y: 16 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.4, ease: [0.22, 1, 0.36, 1] }}
      >
        {demoModeEnabled && (
          <div className="auth-demo-banner">
            <span className="demo-pill">
              <span className="demo-dot" />
              Development Demo
            </span>
            <span>Local frontend session active</span>
          </div>
        )}

        <div className="auth-card">
          <div className="auth-header">
            <div className="auth-logo-ring">
              <Shield size={24} strokeWidth={1.8} />
            </div>
            <h1>Create your vault</h1>
            <p className="auth-subtitle">
              Your RSA-2048 private key is generated and stored in your browser
            </p>
          </div>

          <form onSubmit={handleSubmit} className="auth-form">
            <div className="form-group">
              <label htmlFor="reg-username">Username</label>
              <div className="input-wrapper">
                <User size={16} />
                <input
                  id="reg-username"
                  type="text"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  placeholder="Choose a username"
                  required
                  minLength={3}
                  disabled={loading}
                />
              </div>
            </div>

            <div className="form-group">
              <label htmlFor="reg-email">Email (optional)</label>
              <div className="input-wrapper">
                <Mail size={16} />
                <input
                  id="reg-email"
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="name@company.com"
                  disabled={loading}
                />
              </div>
            </div>

            <div className="form-group">
              <label htmlFor="reg-password">Password</label>
              <div className="input-wrapper">
                <Lock size={16} />
                <input
                  id="reg-password"
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Minimum 6 characters"
                  required
                  minLength={6}
                  disabled={loading}
                />
              </div>
            </div>

            <div className="form-group">
              <label htmlFor="reg-confirm">Confirm Password</label>
              <div className="input-wrapper">
                <Shield size={16} />
                <input
                  id="reg-confirm"
                  type="password"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  placeholder="Re-enter your password"
                  required
                  disabled={loading}
                />
              </div>
            </div>

            {error && <div className="auth-error">{error}</div>}
            {status && <div className="auth-status">{status}</div>}

            <motion.button
              type="submit"
              className="btn-primary btn-full"
              disabled={loading}
              whileHover={{ y: -1 }}
              whileTap={{ scale: 0.99 }}
            >
              {loading ? (
                <div className="btn-spinner" />
              ) : (
                <>
                  <span>Create Secure Account</span>
                  <ArrowRight size={15} />
                </>
              )}
            </motion.button>
          </form>

          <div className="auth-footer">
            <p>
              Already have an account? <Link to="/login">Sign in</Link>
            </p>
          </div>

          <div className="auth-security-note">
            <Lock size={13} />
            <span>Private keys never leave your browser</span>
          </div>
        </div>
      </motion.div>
    </div>
  );
}
