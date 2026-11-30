import { useAuth } from '../context/AuthContext';
import { useNavigate } from 'react-router-dom';
import { Shield, LogOut } from 'lucide-react';

export default function Navbar() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();

  const handleLogout = () => {
    logout();
    navigate('/login');
  };

  return (
    <nav className="navbar">
      <div className="navbar-brand">
        <div className="navbar-logo">
          <Shield size={24} />
          <span>CloudVault</span>
        </div>
      </div>
      <div className="navbar-user">
        <div className="navbar-user-info">
          <div className="user-avatar">{user?.username?.charAt(0).toUpperCase()}</div>
          <span className="user-name">{user?.username}</span>
        </div>
        <button className="btn-logout" onClick={handleLogout}>
          <LogOut size={16} />
          Logout
        </button>
      </div>
    </nav>
  );
}
