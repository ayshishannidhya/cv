import { BrowserRouter, Routes, Route } from 'react-router-dom';
import { Toaster } from 'react-hot-toast';
import { AuthProvider } from './context/AuthContext';
import ProtectedRoute from './components/ProtectedRoute';
import LoginPage from './pages/LoginPage';
import RegisterPage from './pages/RegisterPage';
import DashboardPage from './pages/DashboardPage';
import AuthCallbackPage from '../../auth-system/pages/AuthCallbackPage';
import ResetPasswordPage from '../../auth-system/pages/ResetPasswordPage';

export default function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Toaster
          position="top-right"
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
  );
}
