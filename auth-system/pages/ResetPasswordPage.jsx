import { useEffect, useState } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import { Lock, ArrowRight, Eye, EyeOff } from 'lucide-react';
import toast from 'react-hot-toast';
import { handleAuthRedirectCallback, updateUserPassword } from '../services/supabaseAuthService';
import { isSupabaseConfigured } from '../config/supabaseClient';
import NetworkBackground from '../../frontend/src/components/NetworkBackground';

export default function ResetPasswordPage() {
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [checkingLink, setCheckingLink] = useState(true);
  const [linkValid, setLinkValid] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const navigate = useNavigate();

  useEffect(() => {
    let active = true;

    async function verifyRecoveryLink() {
      if (!isSupabaseConfigured()) {
        if (!active) return;
        setError('Supabase Auth is not configured.');
        setCheckingLink(false);
        return;
      }

      try {
        await handleAuthRedirectCallback(window.location.href);
        if (!active) return;
        setLinkValid(true);
      } catch (err) {
        if (!active) return;
        setError(err.message || 'Password reset link is invalid or has expired.');
        setLinkValid(false);
      } finally {
        if (active) setCheckingLink(false);
      }
    }

    verifyRecoveryLink();
    return () => {
      active = false;
    };
  }, []);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');
    setLoading(true);

    try {
      const res = await updateUserPassword({ newPassword, confirmPassword });
      toast.success(res.message);
      navigate('/login', {
        replace: true,
        state: { verifiedMessage: 'Password updated. Please sign in with your new password.' },
      });
    } catch (err) {
      setError(err.message || 'Unable to reset password.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="auth-page">
      <NetworkBackground />
      <div className="auth-shell-unboxed">
        <div className="auth-header-unboxed">
          <h1>Reset Password</h1>
        </div>

        {checkingLink ? (
          <div style={{ textAlign: 'center', color: '#e8e2d5', fontSize: '15px' }}>
            <div className="loading-spinner" style={{ margin: '0 auto 1rem' }} />
            <p>Validating reset link...</p>
          </div>
        ) : !linkValid ? (
          <div>
            {error && <div className="auth-error" style={{ marginBottom: '1rem' }}>{error}</div>}
            <Link to="/login" className="btn-cream-primary btn-full" style={{ textDecoration: 'none' }}>
              Return to Sign In
            </Link>
          </div>
        ) : (
          <form onSubmit={handleSubmit} className="auth-form">
            <div className="form-group">
              <label htmlFor="reset-password">New Password</label>
              <div className="input-wrapper input-unboxed">
                <Lock size={14} strokeWidth={1.5} />
                <input
                  id="reset-password"
                  type={showPassword ? 'text' : 'password'}
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  placeholder="Min 8 chars, upper, lower, number"
                  required
                  disabled={loading}
                />
                <button
                  type="button"
                  className="input-visibility-btn"
                  onClick={() => setShowPassword((prev) => !prev)}
                  aria-label={showPassword ? 'Hide password' : 'Show password'}
                  tabIndex={-1}
                >
                  {showPassword ? <EyeOff size={14} strokeWidth={1.5} /> : <Eye size={14} strokeWidth={1.5} />}
                </button>
              </div>
            </div>

            <div className="form-group">
              <label htmlFor="reset-confirm">Confirm New Password</label>
              <div className="input-wrapper input-unboxed">
                <Lock size={14} strokeWidth={1.5} />
                <input
                  id="reset-confirm"
                  type={showPassword ? 'text' : 'password'}
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  placeholder="Re-enter new password"
                  required
                  disabled={loading}
                />
              </div>
            </div>

            {error && <div className="auth-error">{error}</div>}

            <button type="submit" className="btn-cream-primary btn-full" disabled={loading}>
              {loading ? (
                <div className="btn-spinner-dark" />
              ) : (
                <>
                  <span>Update Password</span>
                  <ArrowRight size={15} />
                </>
              )}
            </button>
          </form>
        )}

        <div className="auth-footer-unboxed">
          <p>
            <Link to="/login">Back to Sign In</Link>
          </p>
        </div>
      </div>
    </div>
  );
}
