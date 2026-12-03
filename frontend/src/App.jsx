import { Component } from 'react';
import { BrowserRouter, Routes, Route } from 'react-router-dom';
import { Toaster } from 'react-hot-toast';
import { AuthProvider } from './context/AuthContext';
import ProtectedRoute from './components/ProtectedRoute';
import LoginPage from './pages/LoginPage';
import RegisterPage from './pages/RegisterPage';
import DashboardPage from './pages/DashboardPage';
import AuthCallbackPage from '../../auth-system/pages/AuthCallbackPage';
import ResetPasswordPage from '../../auth-system/pages/ResetPasswordPage';

class AppErrorBoundary extends Component {
  constructor(props) {
    super(props);
    this.state = { hasError: false, message: '' };
  }

  static getDerivedStateFromError(error) {
    return { hasError: true, message: error?.message || 'An unexpected error occurred.' };
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="loading-screen" style={{ padding: '2rem', textAlign: 'center' }}>
          <h2 style={{ color: '#f5f2eb', marginBottom: '0.5rem' }}>Something went wrong</h2>
          <p style={{ color: '#a19e96', maxWidth: '420px', marginBottom: '1.25rem' }}>
            {this.state.message}
          </p>
          <button
            type="button"
            className="btn-cream-primary"
            onClick={() => {
              this.setState({ hasError: false, message: '' });
              window.location.href = '/login';
            }}
          >
            Return to Sign In
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}

export default function App() {
  return (
    <AppErrorBoundary>
      <AuthProvider>
        <BrowserRouter>
          <Toaster
            position="top-center"
            toastOptions={{
              duration: 3200,
              style: {
                background: '#111318',
                color: '#F4F4F5',
                border: '1px solid #262932',
                borderRadius: '10px',
                fontSize: '0.84rem',
                fontFamily: '-apple-system, BlinkMacSystemFont, "Segoe UI", "Noto Sans", Helvetica, Arial, sans-serif',
                padding: '10px 14px',
                boxShadow: '0 16px 32px rgba(0, 0, 0, 0.6)',
              },
              success: {
                iconTheme: { primary: '#34D399', secondary: '#111318' },
              },
              error: {
                iconTheme: { primary: '#F87171', secondary: '#111318' },
              },
            }}
          />
          <Routes>
            <Route path="/login" element={<LoginPage />} />
            <Route path="/register" element={<RegisterPage />} />
            <Route path="/auth/callback" element={<AuthCallbackPage />} />
            <Route path="/reset-password" element={<ResetPasswordPage />} />
            <Route
              path="/*"
              element={
                <ProtectedRoute>
                  <DashboardPage />
                </ProtectedRoute>
              }
            />
          </Routes>
        </BrowserRouter>
      </AuthProvider>
    </AppErrorBoundary>
  );
}
