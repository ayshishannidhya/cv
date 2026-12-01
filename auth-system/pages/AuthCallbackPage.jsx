import { useEffect, useState } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import { CheckCircle2, AlertCircle } from 'lucide-react';
import { handleAuthRedirectCallback } from '../services/supabaseAuthService';
import { isSupabaseConfigured } from '../config/supabaseClient';
import { useAuth } from '../../frontend/src/context/AuthContext';
import NetworkBackground from '../../frontend/src/components/NetworkBackground';

export default function AuthCallbackPage() {
  const [status, setStatus] = useState('verifying'); // verifying | success | error
  const [message, setMessage] = useState('Completing sign-in...');
  const navigate = useNavigate();
  const { login } = useAuth();

  useEffect(() => {
    let active = true;

    async function processCallback() {
      if (!isSupabaseConfigured()) {
        if (!active) return;
        setStatus('error');
        setMessage('Supabase Auth is not configured in this environment.');
        return;
      }

      try {
        const result = await handleAuthRedirectCallback(window.location.href);
        if (!active) return;

        // Clean OAuth/PKCE params from the address bar so refreshes don't re-exchange
        window.history.replaceState({}, document.title, window.location.pathname);

        if (result.type === 'recovery') {
          navigate('/reset-password', { replace: true });
          return;
        }

        if (result.session?.access_token && result.user) {
          login(result.session.access_token, result.user);
          setStatus('success');
          setMessage('Signed in successfully. Redirecting to workspace...');
          navigate('/', { replace: true });
          return;
        }

        setStatus('success');
        setMessage(result.message || 'Email verified successfully. Redirecting...');
        setTimeout(() => {
          if (active) {
            navigate('/login', {
              replace: true,
              state: { verifiedMessage: 'Email verified successfully. You can now sign in.' },
            });
          }
        }, 1200);
      } catch (err) {
        if (!active) return;
        window.history.replaceState({}, document.title, window.location.pathname);
        setStatus('error');
        setMessage(err.message || 'Authentication failed, or this link is invalid or expired.');
      }
    }

    processCallback();
    return () => {
      active = false;
    };
  }, [navigate, login]);

  return (
    <div className="auth-page">
      <NetworkBackground />
      <div className="auth-shell-unboxed" style={{ textAlign: 'center' }}>
        <div className="auth-header-unboxed">
          <div className="auth-mark-floating">
            {status === 'verifying' && <div className="loading-spinner" />}
            {status === 'success' && <CheckCircle2 size={40} style={{ color: '#f5f2eb' }} />}
            {status === 'error' && <AlertCircle size={40} style={{ color: 'var(--danger)' }} />}
          </div>
          <h1>
            {status === 'verifying'
              ? 'Signing in...'
              : status === 'success'
              ? 'Verified'
              : 'Sign-In Failed'}
          </h1>
        </div>

        <p style={{ color: '#e8e2d5', fontSize: '15px', marginBottom: '1.5rem' }}>{message}</p>

        {status !== 'verifying' && (
          <Link to="/login" className="btn-cream-primary btn-full" style={{ textDecoration: 'none' }}>
            Back to Sign In
          </Link>
        )}
      </div>
    </div>
  );
}
