import { useState, useEffect, useCallback, useMemo, useRef } from 'react';
import { useNavigate, useLocation } from 'react-router-dom';
import { motion, AnimatePresence } from 'framer-motion';
import {
  LayoutDashboard, FolderLock, Users, Share2, ShieldCheck, Settings, ListChecks,
  Search, Bell, LogOut, Plus, Key, Lock,
  Menu, ChevronDown, User, CheckCircle2
} from 'lucide-react';
import { toast } from 'react-hot-toast';
import { useAuth } from '../context/AuthContext';
import { fileAPI, researchFiles } from '../services/api';
import { formatFileSize } from '../utils/formatFileSize';
import { canDeleteForEveryone, canDownload } from '../utils/filePermissions';
import { loadDemoFiles, saveDemoFiles } from '../config/demoMode';
import NetworkBackground from '../components/NetworkBackground';
import FileTable from '../components/FileTable';
import UploadModal from '../components/UploadModal';
import ShareModal from '../components/ShareModal';
import FileDetailsModal from '../components/FileDetailsModal';
import AuditHistory from '../components/AuditHistory';
import KeyRecoveryPanel from '../components/KeyRecoveryPanel';

const pageVariants = {
  initial: { opacity: 0, y: 6 },
  in: { opacity: 1, y: 0 },
  out: { opacity: 0, y: -6 },
};

function attachmentName(disposition, fallback) {
  const encodedName = /(?:^|;)\s*filename\*=UTF-8''([^;]+)/i.exec(disposition)?.[1];
  let name = fallback;
  if (encodedName) {
    try {
      name = decodeURIComponent(encodedName);
    } catch {
      name = fallback;
    }
  }
  const basename = name.split(/[\\/]/).pop().replace(/[\p{Cc}\p{Cf}]/gu, '_').trim();
  return !basename || basename === '.' || basename === '..' ? 'download' : basename;
}

function saveDownload(data, file) {
  const blob = data instanceof Blob ? data
    : new Blob([data], { type: file.contentType || 'application/octet-stream' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = file.originalFilename;
  document.body.appendChild(link);
  try {
    link.click();
  } finally {
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 60_000);
  }
}

export default function DashboardPage() {
  const { user, logout, isDemoSession } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();

  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [notifOpen, setNotifOpen] = useState(false);
  const [userMenuOpen, setUserMenuOpen] = useState(false);
  const sidebarRef = useRef(null);
  const menuBtnRef = useRef(null);
  const notifRef = useRef(null);
  const userMenuRef = useRef(null);

  useEffect(() => {
    if (!notifOpen && !userMenuOpen) return;

    const handlePopoverOutside = (event) => {
      if (notifOpen && notifRef.current && !notifRef.current.contains(event.target)) {
        setNotifOpen(false);
      }
      if (userMenuOpen && userMenuRef.current && !userMenuRef.current.contains(event.target)) {
        setUserMenuOpen(false);
      }
    };

    const handlePopoverEscape = (event) => {
      if (event.key === 'Escape') {
        setNotifOpen(false);
        setUserMenuOpen(false);
      }
    };

    document.addEventListener('mousedown', handlePopoverOutside);
    document.addEventListener('keydown', handlePopoverEscape);
    return () => {
      document.removeEventListener('mousedown', handlePopoverOutside);
      document.removeEventListener('keydown', handlePopoverEscape);
    };
  }, [notifOpen, userMenuOpen]);

  useEffect(() => {
    if (!sidebarOpen) return;

    const handleOutsideClick = (event) => {
      const target = event.target;
      if (sidebarRef.current?.contains(target) || menuBtnRef.current?.contains(target)) {
        return;
      }
      setSidebarOpen(false);
    };

    const handleEscape = (event) => {
      if (event.key === 'Escape') {
        setSidebarOpen(false);
      }
    };

    document.addEventListener('mousedown', handleOutsideClick);
    document.addEventListener('touchstart', handleOutsideClick, { passive: true });
    document.addEventListener('keydown', handleEscape);

    return () => {
      document.removeEventListener('mousedown', handleOutsideClick);
      document.removeEventListener('touchstart', handleOutsideClick);
      document.removeEventListener('keydown', handleEscape);
    };
  }, [sidebarOpen]);

  const [myFiles, setMyFiles] = useState([]);
  const [sharedFiles, setSharedFiles] = useState([]);
  const [loading, setLoading] = useState(true);
  const [downloading, setDownloading] = useState(null);
  const [searchQuery, setSearchQuery] = useState('');

  const [uploadOpen, setUploadOpen] = useState(false);
  const [shareTarget, setShareTarget] = useState(null);
  const [inspectTarget, setInspectTarget] = useState(null);

  const fileLoad = useRef({ sequence: 0 });

  const loadFiles = useCallback(async (showLoading = true) => {
    const request = ++fileLoad.current.sequence;

    if (isDemoSession) {
      const demo = loadDemoFiles();
      setMyFiles(demo.myFiles);
      setSharedFiles(demo.sharedFiles);
      setLoading(false);
      return;
    }

    if (showLoading) setLoading(true);
    const [owned, incoming, encrypted] = await Promise.allSettled([
      fileAPI.getMyFiles(),
      fileAPI.getSharedWithMe(),
      researchFiles.list(),
    ]);
    if (request !== fileLoad.current.sequence) return;

    const mergeFiles = (legacy, currentFiles, owner) => [
      ...(legacy.status === 'fulfilled' && Array.isArray(legacy.value.data)
        ? legacy.value.data : currentFiles.filter((file) => !file.clientEncrypted)),
      ...(encrypted.status === 'fulfilled'
        ? encrypted.value.filter((file) => file.owner === owner)
        : currentFiles.filter((file) => file.clientEncrypted)),
    ];
    setMyFiles((files) => mergeFiles(owned, files, true));
    setSharedFiles((files) => mergeFiles(incoming, files, false));

    const failed = [owned, incoming, encrypted].find((result) => result.status === 'rejected');
    if (failed) {
      const error = failed.reason;
      console.error('Failed to load files:', error);
      const status = error.response?.status;
      const detail = error.response?.data?.error || (status ? 'HTTP ' + status : error.code || error.message || 'Network error');
      toast.error('Could not refresh files (' + detail + ').', { id: 'load-files-error' });
    } else if (![owned.value.data, incoming.value.data].every(Array.isArray)) {
      toast.error('The server returned an invalid file list.', { id: 'load-files-error' });
    }
    setLoading(false);
  }, [isDemoSession]);

  useEffect(() => {
    const requests = fileLoad.current;
    loadFiles();
    return () => { requests.sequence++; };
  }, [loadFiles, location.pathname]);

  useEffect(() => {
    if (isDemoSession) return;
    const refresh = () => {
      if (document.visibilityState === 'visible') loadFiles(false);
    };
    window.addEventListener('focus', refresh);
    document.addEventListener('visibilitychange', refresh);
    return () => {
      window.removeEventListener('focus', refresh);
      document.removeEventListener('visibilitychange', refresh);
    };
  }, [isDemoSession, loadFiles]);

  const handleDemoUpload = (newFile) => {
    const updatedMy = [newFile, ...myFiles];
    setMyFiles(updatedMy);
    saveDemoFiles({ myFiles: updatedMy, sharedFiles });
  };

  const handleDemoShareChange = (fileId, updatedUsers) => {
    const updatedMy = myFiles.map((f) =>
      f.fileId === fileId ? { ...f, sharedWith: updatedUsers } : f
    );
    setMyFiles(updatedMy);
    saveDemoFiles({ myFiles: updatedMy, sharedFiles });
  };

  const handleAccessChange = (fileId, recipients) => {
    setMyFiles((files) => files.map((file) =>
      file.fileId === fileId ? { ...file, sharedCount: recipients.length } : file
    ));
  };

  const handleDownload = async (file) => {
    if (!canDownload(file)) {
      toast.error('The owner has disabled downloading for your access.');
      return;
    }
    if (isDemoSession) {
      setDownloading(file.fileId);
      setTimeout(() => {
        const demoContent = `CloudVault File\nFilename: ${file.originalFilename}\nDemo download\n`;
        saveDownload(demoContent, { ...file, contentType: 'text/plain' });
        setDownloading(null);
        toast.success(`Downloaded "${file.originalFilename}"`);
      }, 450);
      return;
    }

    try {
      setDownloading(file.fileId);
      if (file.clientEncrypted) {
        const { plaintext, filename } = await researchFiles.download(file.fileId);
        const safeName = attachmentName('', filename);
        saveDownload(plaintext, { originalFilename: safeName });
        toast.success(`Merkle verified and downloaded "${safeName}"`);
        return;
      }
      const response = await fileAPI.download(file.fileId);
      const disposition = response.headers['content-disposition'];
      if (!(response.data instanceof ArrayBuffer) || !disposition?.startsWith('attachment')) {
        throw new Error('The server did not return a valid download.');
      }
      const filename = attachmentName(disposition, file.originalFilename);
      saveDownload(response.data, { originalFilename: filename, contentType: 'application/octet-stream' });
      const merkleVerified = response.headers['x-integrity-status'] === 'verified';
      toast.success(merkleVerified
        ? `Merkle verified and downloaded "${filename}"`
        : `Downloaded "${filename}"`);
    } catch (error) {
      console.error('Download failed:', error);
      let errorMsg = 'Download failed';
      if (error.response) {
        if (error.response.data instanceof ArrayBuffer) {
          try {
            const parsed = JSON.parse(new TextDecoder('utf-8').decode(error.response.data));
            errorMsg = parsed.error || parsed.message || `Server error (${error.response.status})`;
          } catch {
            errorMsg = `Server error (${error.response.status})`;
          }
        } else if (error.response.data instanceof Blob) {
          try {
            const parsed = JSON.parse(await error.response.data.text());
            errorMsg = parsed.error || `Server error (${error.response.status})`;
          } catch {
            errorMsg = `Server error (${error.response.status})`;
          }
        } else {
          errorMsg = error.response.data?.error || `Server error (${error.response.status})`;
        }
      } else if (error.message) {
        errorMsg = error.message;
      }
      toast.error(errorMsg);
    } finally {
      setDownloading(null);
    }
  };

  const handleDelete = async (file) => {
    if (!canDeleteForEveryone(file)) return;
    const warning = file.clientEncrypted
      ? `Delete "${file.originalFilename}" for everyone? This removes access for the owner and all recipients. This action cannot be undone.`
      : `Delete "${file.originalFilename}"? This action cannot be undone.`;
    if (!confirm(warning)) return;

    if (isDemoSession) {
      const updatedMy = myFiles.filter((f) => f.fileId !== file.fileId);
      setMyFiles(updatedMy);
      saveDemoFiles({ myFiles: updatedMy, sharedFiles });
      toast.success(`"${file.originalFilename}" deleted`);
      return;
    }

    try {
      await fileAPI.deleteFile(file.fileId);
      toast.success(file.clientEncrypted ? `"${file.originalFilename}" deleted for everyone` : `"${file.originalFilename}" deleted`);
      loadFiles();
    } catch (error) {
      toast.error('Failed to delete: ' + (error.response?.data?.error || error.message));
    }
  };

  const handleLogout = async () => {
    try {
      await logout();
      toast.success('Signed out');
      navigate('/login');
    } catch {
      toast.error('Could not sign out. Try again.');
    }
  };

  const currentPath = location.pathname;
  const activePage =
    currentPath === '/my-files'
      ? 'my-files'
      : currentPath === '/shared-with-me'
      ? 'shared-with-me'
      : currentPath === '/shared-by-me'
      ? 'shared-by-me'
      : currentPath === '/security'
      ? 'security'
      : currentPath === '/audit'
      ? 'audit'
      : currentPath === '/settings'
      ? 'settings'
      : 'dashboard';

  const navItems = [
    { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard, path: '/' },
    { id: 'my-files', label: 'My Files', icon: FolderLock, path: '/my-files', count: myFiles.length },
    { id: 'shared-with-me', label: 'Shared with Me', icon: Users, path: '/shared-with-me', count: sharedFiles.length },
    { id: 'shared-by-me', label: 'Shared by Me', icon: Share2, path: '/shared-by-me' },
    { id: 'security', label: 'Security Center', icon: ShieldCheck, path: '/security' },
    { id: 'audit', label: 'Audit Logs', icon: ListChecks, path: '/audit' },
    { id: 'settings', label: 'Settings', icon: Settings, path: '/settings' },
  ];

  const pageLabels = {
    dashboard: 'Dashboard',
    'my-files': 'My Files',
    'shared-with-me': 'Shared with Me',
    'shared-by-me': 'Shared by Me',
    security: 'Security Center',
    audit: 'Audit Logs',
    settings: 'Settings',
  };

  const filteredMyFiles = useMemo(
    () =>
      myFiles.filter((f) =>
        (f.originalFilename || '').toLowerCase().includes(searchQuery.toLowerCase())
      ),
    [myFiles, searchQuery]
  );

  const filteredSharedWithMe = useMemo(
    () =>
      sharedFiles.filter((f) =>
        (f.originalFilename || '').toLowerCase().includes(searchQuery.toLowerCase())
      ),
    [sharedFiles, searchQuery]
  );

  const dashboardFiles = useMemo(() => {
    const ownedIds = new Set(filteredMyFiles.map((file) => file.fileId));
    return [...filteredMyFiles, ...filteredSharedWithMe.filter((file) => !ownedIds.has(file.fileId))];
  }, [filteredMyFiles, filteredSharedWithMe]);

  const sharedByMeFiles = useMemo(
    () =>
      filteredMyFiles.filter((f) =>
        Array.isArray(f.sharedWith) ? f.sharedWith.length > 0 : f.sharedCount > 0
      ),
    [filteredMyFiles]
  );

  const totalStorageBytes = useMemo(
    () => myFiles.reduce((acc, f) => acc + (f.fileSize || 0), 0),
    [myFiles]
  );

  return (
    <div className="app-layout editorial-dash">
      <NetworkBackground />

      {sidebarOpen && (
        <div
          className="mobile-sidebar-backdrop"
          onClick={() => setSidebarOpen(false)}
          aria-hidden="true"
        />
      )}

      {/* Left Sidebar */}
      <aside
        ref={sidebarRef}
        className={`sidebar ${sidebarCollapsed ? 'collapsed' : ''} ${
          sidebarOpen ? 'open' : ''
        }`}
      >
        <div className="sidebar-header">
          <div className="sidebar-logo">
            <svg
              width="20"
              height="20"
              viewBox="0 0 26 26"
              fill="none"
              xmlns="http://www.w3.org/2000/svg"
              aria-hidden="true"
              style={{ flexShrink: 0 }}
            >
              <path
                d="M7.5 19.25H18.4C20.8 19.25 22.75 17.34 22.75 14.98C22.75 12.82 21.11 11.04 19 10.75C18.38 7.62 15.62 5.25 12.3 5.25C8.52 5.25 5.45 8.31 5.45 12.09C5.45 12.24 5.46 12.39 5.47 12.54C4.18 13.11 3.25 14.4 3.25 15.9C3.25 17.75 4.75 19.25 6.6 19.25H7.5Z"
                stroke="#f4f2ed"
                strokeWidth="1.75"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
              <circle cx="13" cy="12.6" r="1.5" fill="#dfd9ce" />
              <path d="M13 14.1V16.5" stroke="#dfd9ce" strokeWidth="1.75" strokeLinecap="round" />
            </svg>
            <span className="sidebar-logo-text">CloudVault</span>
          </div>
        </div>

        <nav className="sidebar-nav">
          <div className="sidebar-group">
            {navItems.slice(0, 4).map((item) => (
              <button
                key={item.id}
                type="button"
                className={`sidebar-link ${activePage === item.id ? 'active' : ''}`}
                onClick={() => {
                  navigate(item.path);
                  if (window.innerWidth <= 768) {
                    setSidebarOpen(false);
                  }
                }}
                title={sidebarCollapsed ? item.label : undefined}
              >
                <item.icon size={16} strokeWidth={1.6} />
                {!sidebarCollapsed && <span className="sidebar-link-label">{item.label}</span>}
                {!sidebarCollapsed && typeof item.count === 'number' && item.count > 0 && (
                  <span className="sidebar-link-count">{item.count}</span>
                )}
              </button>
            ))}
          </div>

          <div className="sidebar-divider" />

          <div className="sidebar-group">
            {navItems.slice(4).map((item) => (
              <button
                key={item.id}
                type="button"
                className={`sidebar-link ${activePage === item.id ? 'active' : ''}`}
                onClick={() => {
                  navigate(item.path);
                  if (window.innerWidth <= 768) {
                    setSidebarOpen(false);
                  }
                }}
                title={sidebarCollapsed ? item.label : undefined}
              >
                <item.icon size={16} strokeWidth={1.6} />
                {!sidebarCollapsed && <span className="sidebar-link-label">{item.label}</span>}
              </button>
            ))}
          </div>
        </nav>
      </aside>

      {/* Main Content */}
      <div
        className={`main-content ${sidebarOpen ? 'sidebar-open' : ''} ${
          sidebarCollapsed ? 'sidebar-collapsed' : ''
        }`}
      >
        {/* Top Header Bar */}
        <header className="top-bar">
          <div className="top-bar-left">
            <button
              ref={menuBtnRef}
              type="button"
              className="btn-icon mobile-menu-btn"
              onClick={() => setSidebarOpen((o) => !o)}
              aria-label="Toggle navigation"
              aria-expanded={sidebarOpen}
            >
              <Menu size={16} strokeWidth={1.7} />
            </button>
            <div className="top-bar-breadcrumb">
              <span className="breadcrumb-root">CloudVault</span>
              <span className="breadcrumb-sep">/</span>
              <strong>{pageLabels[activePage]}</strong>
            </div>
          </div>

          <div className="top-bar-right">
            <div className="top-bar-search">
              <Search size={16} strokeWidth={1.9} />
              <input
                type="text"
                placeholder="Search files..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
              />
            </div>

            <button
              type="button"
              className="btn-primary top-upload-btn"
              onClick={() => setUploadOpen(true)}
              aria-label="Upload File"
            >
              <Plus size={14} strokeWidth={2.2} />
              <span className="top-upload-label">Upload File</span>
            </button>

            {/* Notifications Dropdown */}
            <div className="dropdown-container" ref={notifRef}>
              <button
                type="button"
                className="btn-icon"
                onClick={() => {
                  setNotifOpen((o) => !o);
                  setUserMenuOpen(false);
                }}
                aria-label="Notifications"
              >
                <Bell size={15} strokeWidth={1.6} />
              </button>
              <AnimatePresence>
                {notifOpen && (
                  <motion.div
                    className="dropdown-menu dropdown-notif-menu"
                    initial={{ opacity: 0, y: -4, scale: 0.98 }}
                    animate={{ opacity: 1, y: 0, scale: 1 }}
                    exit={{ opacity: 0, y: -4, scale: 0.98 }}
                    transition={{ duration: 0.14 }}
                  >
                    <div className="dropdown-header dropdown-notif-header">
                      <div>
                        <div className="dropdown-header-title">Notifications</div>
                        <div className="dropdown-header-sub">Recent activity</div>
                      </div>
                      <span className="notif-live-badge">
                        <span className="notif-live-dot" />
                        Live
                      </span>
                    </div>
                    <div className="notif-list">
                      <div className="notif-item">
                        <div className="notif-item-icon">
                          <CheckCircle2 size={16} strokeWidth={1.8} />
                        </div>
                        <div className="notif-item-content">
                          <div className="notif-item-title">Vault encryption ready</div>
                          <p className="notif-item-desc">
                            {sharedFiles.length} shared {sharedFiles.length === 1 ? 'file' : 'files'} available in your workspace.
                          </p>
                        </div>
                      </div>
                    </div>
                  </motion.div>
                )}
              </AnimatePresence>
            </div>

            {/* User Profile Menu */}
            <div className="dropdown-container" ref={userMenuRef}>
              <button
                type="button"
                className="user-menu-trigger"
                onClick={() => {
                  setUserMenuOpen((o) => !o);
                  setNotifOpen(false);
                }}
              >
                <div className="user-avatar" style={{ width: '22px', height: '22px', fontSize: '0.68rem' }}>
                  {(user?.username || 'U').charAt(0).toUpperCase()}
                </div>
                <span className="user-menu-name">{user?.username}</span>
                <ChevronDown size={13} style={{ color: 'var(--text-muted)' }} />
              </button>

              <AnimatePresence>
                {userMenuOpen && (
                  <motion.div
                    className="dropdown-menu dropdown-profile-menu"
                    initial={{ opacity: 0, y: -4, scale: 0.98 }}
                    animate={{ opacity: 1, y: 0, scale: 1 }}
                    exit={{ opacity: 0, y: -4, scale: 0.98 }}
                    transition={{ duration: 0.14 }}
                  >
                    <div className="dropdown-header dropdown-profile-header">
                      <div className="user-avatar dropdown-profile-avatar">
                        {(user?.username || 'U').charAt(0).toUpperCase()}
                      </div>
                      <div className="dropdown-profile-meta">
                        <div className="dropdown-header-title">{user?.username}</div>
                        <div className="dropdown-header-sub">
                          {user?.email && user.email !== user.username ? user.email : 'Account'}
                        </div>
                      </div>
                    </div>
                    <div className="dropdown-divider" />
                    <div className="dropdown-items-group">
                      <button
                        type="button"
                        className="dropdown-item"
                        onClick={() => {
                          setUserMenuOpen(false);
                          navigate('/security');
                        }}
                      >
                        <ShieldCheck size={16} strokeWidth={1.75} />
                        <span>Security Center</span>
                      </button>
                      <button
                        type="button"
                        className="dropdown-item"
                        onClick={() => {
                          setUserMenuOpen(false);
                          navigate('/settings');
                        }}
                      >
                        <Settings size={16} strokeWidth={1.75} />
                        <span>Settings</span>
                      </button>
                    </div>
                    <div className="dropdown-divider" />
                    <button
                      type="button"
                      className="dropdown-item danger"
                      onClick={handleLogout}
                    >
                      <LogOut size={16} strokeWidth={1.75} />
                      <span>Sign out</span>
                    </button>
                  </motion.div>
                )}
              </AnimatePresence>
            </div>
          </div>
        </header>

        {/* Main Workspace Canvas */}
        <AnimatePresence mode="wait">
          <motion.main
            key={activePage}
            className="dashboard-content"
            initial="initial"
            animate="in"
            exit="out"
            variants={pageVariants}
            transition={{ duration: 0.18 }}
          >
            {activePage === 'dashboard' && (
              <>
                <div className="workspace-summary-bar">
                  <h1 className="workspace-heading">Workspace</h1>
                  <div className="workspace-summary-metrics">
                    <span>{myFiles.length + sharedFiles.length} {myFiles.length + sharedFiles.length === 1 ? 'file' : 'files'}</span>
                    <span className="summary-dot">·</span>
                    <span>{sharedFiles.length} shared with you</span>
                    <span className="summary-dot">·</span>
                    <span>{formatFileSize(totalStorageBytes)} of 10 GB used</span>
                  </div>
                </div>

                {loading ? (
                  <div className="loading-container">
                    <div className="loading-spinner" />
                    <p>Loading files...</p>
                  </div>
                ) : (
                  <FileTable
                    files={dashboardFiles}
                    title="All Files"
                    emptyTitle="No files in your vault"
                    emptyMessage="Click the upload icon above to add your first encrypted file."
                    onDownload={handleDownload}
                    onShare={(f) => setShareTarget(f)}
                    onDelete={handleDelete}
                    onInspect={(f) => setInspectTarget(f)}
                    onUploadClick={() => setUploadOpen(true)}
                    downloading={downloading}
                  />
                )}
              </>
            )}

            {activePage === 'my-files' && (
              <>
                <div className="workspace-summary-bar">
                  <h1 className="workspace-heading">My Files</h1>
                  <div className="workspace-summary-metrics">
                    <span>{myFiles.length} {myFiles.length === 1 ? 'file' : 'files'}</span>
                    <span className="summary-dot">·</span>
                    <span>{formatFileSize(totalStorageBytes)} used</span>
                  </div>
                </div>
                <FileTable
                  files={filteredMyFiles}
                  title="All Files"
                  emptyTitle="No files match your filter"
                  emptyMessage="Click the upload icon above to add a file, or clear your search query."
                  onDownload={handleDownload}
                  onShare={(f) => setShareTarget(f)}
                  onDelete={handleDelete}
                  onInspect={(f) => setInspectTarget(f)}
                  onUploadClick={() => setUploadOpen(true)}
                  downloading={downloading}
                />
              </>
            )}

            {activePage === 'shared-with-me' && (
              <>
                <div className="workspace-summary-bar">
                  <h1 className="workspace-heading">Shared with Me</h1>
                  <div className="workspace-summary-metrics">
                    <span>{sharedFiles.length} {sharedFiles.length === 1 ? 'file' : 'files'}</span>
                  </div>
                </div>
                <FileTable
                  files={filteredSharedWithMe}
                  title="Incoming Files"
                  emptyTitle="Nothing shared with you yet"
                  emptyMessage="Files shared with your account will appear here."
                  onDownload={handleDownload}
                  onShare={(f) => setShareTarget(f)}
                  onDelete={handleDelete}
                  onInspect={(f) => setInspectTarget(f)}
                  downloading={downloading}
                  showOwnerColumn
                />
              </>
            )}

            {activePage === 'shared-by-me' && (
              <>
                <div className="workspace-summary-bar">
                  <h1 className="workspace-heading">Shared by Me</h1>
                  <div className="workspace-summary-metrics">
                    <span>{sharedByMeFiles.length} {sharedByMeFiles.length === 1 ? 'file' : 'files'} shared</span>
                  </div>
                </div>
                <FileTable
                  files={sharedByMeFiles}
                  title="Outgoing Shares"
                  emptyTitle="No outgoing shares"
                  emptyMessage="Share any file from My Files to manage recipient access here."
                  onDownload={handleDownload}
                  onShare={(f) => setShareTarget(f)}
                  onDelete={handleDelete}
                  onInspect={(f) => setInspectTarget(f)}
                  downloading={downloading}
                />
              </>
            )}

            {activePage === 'audit' && <AuditHistory isDemoSession={isDemoSession} />}

            {activePage === 'security' && (
              <>
                <div className="workspace-summary-bar">
                  <h1 className="workspace-heading">Security Center</h1>
                  <div className="workspace-summary-metrics">
                    <span>Encrypted file storage</span>
                  </div>
                </div>
                <div className="panel-grid">
                  <div className="settings-section">
                    <h3><Lock size={15} strokeWidth={1.6} /> File Encryption</h3>
                    <div className="settings-row">
                      <span className="settings-row-label">Cipher Suite</span>
                      <span className="settings-row-value">AES-256-GCM</span>
                    </div>
                    <div className="settings-row">
                      <span className="settings-row-label">Integrity</span>
                      <span className="settings-row-value">SHA-256 Merkle verification</span>
                    </div>
                    <div className="settings-row">
                      <span className="settings-row-label">Per-file check</span>
                      <span className="settings-row-value">File details → Verify Merkle</span>
                    </div>
                    <div className="settings-row">
                      <span className="settings-row-label">Tag Length</span>
                      <span className="settings-row-value">128-bit</span>
                    </div>
                  </div>

                  <div className="settings-section">
                    <h3><Key size={15} strokeWidth={1.6} /> File Access</h3>
                    <div className="settings-row">
                      <span className="settings-row-label">Encryption keys</span>
                      <span className="settings-row-value">Browser-held for new files</span>
                    </div>
                    <div className="settings-row">
                      <span className="settings-row-label">Downloads</span>
                      <span className="settings-row-value">Owner or authorized recipient</span>
                    </div>
                    <div className="settings-row">
                      <span className="settings-row-label">Sharing</span>
                      <span className="settings-row-value">Revocable access</span>
                    </div>
                  </div>
                </div>
              </>
            )}

            {activePage === 'settings' && (
              <>
                <div className="workspace-summary-bar">
                  <h1 className="workspace-heading">Settings</h1>
                  <div className="workspace-summary-metrics">
                    <span>{user?.username}</span>
                  </div>
                </div>

                <div className="panel-grid">
                  <div className="settings-section">
                    <h3><User size={15} strokeWidth={1.6} /> Profile</h3>
                    <div className="settings-row">
                      <span className="settings-row-label">Username</span>
                      <span className="settings-row-value">{user?.username}</span>
                    </div>
                    <div className="settings-row">
                      <span className="settings-row-label">User ID</span>
                      <span className="settings-row-value" style={{ fontFamily: 'var(--font-mono)', fontSize: '0.78rem' }}>
                        {user?.userId}
                      </span>
                    </div>
                    <div className="settings-row">
                      <span className="settings-row-label">Role</span>
                      <span className="settings-row-value">Workspace Owner</span>
                    </div>
                  </div>

                  <div className="settings-section">
                    <h3><ShieldCheck size={15} strokeWidth={1.6} /> Preferences</h3>
                    <div className="settings-row">
                      <span className="settings-row-label">Theme</span>
                      <span className="settings-row-value">Obsidian & Cream</span>
                    </div>
                    <div className="settings-row">
                      <span className="settings-row-label">Encryption</span>
                      <span className="settings-row-value">AES-256-GCM</span>
                    </div>
                    <div style={{ paddingTop: '1rem' }}>
                      <button type="button" className="btn-danger" onClick={handleLogout}>
                        <LogOut size={15} /> Sign Out of CloudVault
                      </button>
                    </div>
                  </div>
                  {!isDemoSession && user?.provider !== 'supabase' && <KeyRecoveryPanel />}
                </div>
              </>
            )}
          </motion.main>
        </AnimatePresence>
      </div>

      {/* Modals */}
      <AnimatePresence>
        {uploadOpen && (
          <UploadModal
            onClose={() => setUploadOpen(false)}
            onUploadSuccess={() => {
              if (!isDemoSession) loadFiles();
            }}
            onDemoUpload={handleDemoUpload}
          />
        )}
      </AnimatePresence>

      <AnimatePresence>
        {shareTarget && (
          <ShareModal
            key={shareTarget.fileId}
            file={shareTarget}
            onAccessChange={handleAccessChange}
            onClose={() => {
              setShareTarget(null);
              if (!isDemoSession) loadFiles();
            }}
            onDemoShareChange={handleDemoShareChange}
          />
        )}
      </AnimatePresence>

      <AnimatePresence>
        {inspectTarget && (
          <FileDetailsModal
            key={inspectTarget.fileId}
            file={inspectTarget}
            onClose={() => setInspectTarget(null)}
            onDownload={handleDownload}
            onShare={(f) => {
              setInspectTarget(null);
              setShareTarget(f);
            }}
          />
        )}
      </AnimatePresence>
    </div>
  );
}
