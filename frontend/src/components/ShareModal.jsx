import { useState, useEffect } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { Share2, Lock, X, UserPlus } from 'lucide-react';
import { toast } from 'react-hot-toast';
import { shareAPI } from '../services/api';
import { useAuth } from '../context/AuthContext';
import RevokeModal from './RevokeModal';

async function fetchSharedUsers(fileId) {
  const { data } = await shareAPI.getSharedUsers(fileId);
  if (!Array.isArray(data)) throw new Error('The server returned an invalid access list.');
  return data;
}

export default function ShareModal({ file, onClose, onDemoShareChange, onAccessChange }) {
  const { isDemoSession } = useAuth();
  const [recipientUsername, setRecipientUsername] = useState('');
  const [sharing, setSharing] = useState(false);
  const [revoking, setRevoking] = useState(false);
  const [revokeTarget, setRevokeTarget] = useState(null);
  const [message, setMessage] = useState(null);
  const [sharedUsers, setSharedUsers] = useState(() => isDemoSession ? file.sharedWith || [] : []);
  const [loadingUsers, setLoadingUsers] = useState(!isDemoSession);
  const [accessListUnavailable, setAccessListUnavailable] = useState(false);

  useEffect(() => {
    if (isDemoSession) return;

    let active = true;
    fetchSharedUsers(file.fileId)
      .then((users) => {
        if (active) setSharedUsers(users);
      })
      .catch(() => {
        if (active) setAccessListUnavailable(true);
      })
      .finally(() => {
        if (active) setLoadingUsers(false);
      });
    return () => { active = false; };
  }, [file.fileId, isDemoSession]);

  const updateAccess = async (request, confirmsChange, applyConfirmedChange) => {
    let users;
    try {
      await request();
    } catch (error) {
      const status = error.response?.status;
      if (status && status < 500) throw error;

      // If the response was interrupted, check whether the server committed the requested state.
      try {
        users = await fetchSharedUsers(file.fileId);
      } catch {
        throw error;
      }
      storeAccessList(users);
      if (!confirmsChange(users)) throw error;
      return;
    }

    try {
      users = await fetchSharedUsers(file.fileId);
    } catch {
      // A confirmed mutation remains successful even when the follow-up read fails.
      users = applyConfirmedChange(sharedUsers);
    }
    storeAccessList(users);
  };

  const storeAccessList = (users) => {
    setSharedUsers(users);
    setAccessListUnavailable(false);
    onAccessChange?.(file.fileId, users);
  };

  const handleShare = async (e) => {
    e.preventDefault();
    const target = recipientUsername.trim();
    if (!target || sharing || revoking) return;

    setSharing(true);
    setMessage(null);

    if (isDemoSession) {
      setTimeout(() => {
        const exists = sharedUsers.some((u) => u.username.toLowerCase() === target.toLowerCase());
        if (exists) {
          setMessage({ type: 'error', text: `Already shared with ${target}` });
          setSharing(false);
          return;
        }
        const newUser = {
          userId: `demo-u-${Date.now()}`,
          username: target,
          email: `${target}@example.local`,
        };
        const updated = [...sharedUsers, newUser];
        setSharedUsers(updated);
        if (onDemoShareChange) onDemoShareChange(file.fileId, updated);
        setMessage({ type: 'success', text: `Shared with ${target} (Demo)` });
        toast.success(`Shared with ${target}`);
        setRecipientUsername('');
        setSharing(false);
      }, 250);
      return;
    }

    try {
      const hasRecipient = (users) => users.some((user) => user.username === target);
      await updateAccess(
        () => shareAPI.shareFile(file.fileId, target),
        hasRecipient,
        (users) => hasRecipient(users) ? users : [...users, { username: target }]
      );
      const msg = `Shared with ${target}`;
      setMessage({ type: 'success', text: msg });
      toast.success(msg);
      setRecipientUsername('');
    } catch (error) {
      const errMsg = error.response?.data?.error ||
        error.message || 'Could not confirm sharing. Check the access list before retrying.';
      setMessage({ type: 'error', text: errMsg });
      toast.error(errMsg);
    } finally {
      setSharing(false);
    }
  };

  const confirmRevoke = async () => {
    if (!revokeTarget || sharing || revoking) return;
    const username = revokeTarget;
    setRevoking(true);
    setMessage(null);

    if (isDemoSession) {
      setTimeout(() => {
        const updated = sharedUsers.filter((u) => u.username !== revokeTarget);
        setSharedUsers(updated);
        if (onDemoShareChange) onDemoShareChange(file.fileId, updated);
        toast.success(`Revoked access for ${revokeTarget}`);
        setRevokeTarget(null);
        setRevoking(false);
      }, 250);
      return;
    }

    try {
      await updateAccess(
        () => shareAPI.revokeAccess(file.fileId, username),
        (users) => !users.some((user) => user.username === username),
        (users) => users.filter((user) => user.username !== username)
      );
      toast.success(`Access revoked for ${username}`);
      setRevokeTarget(null);
    } catch (error) {
      const errMsg = error.response?.data?.error ||
        error.message || 'Could not confirm revocation. Check the access list before retrying.';
      setMessage({ type: 'error', text: errMsg });
      toast.error(errMsg);
    } finally {
      setRevoking(false);
    }
  };

  return (
    <>
      <motion.div
        className="modal-overlay"
        onClick={onClose}
        initial={{ opacity: 0 }}
        animate={{ opacity: 1 }}
        exit={{ opacity: 0 }}
      >
        <motion.div
          className="modal-content"
          onClick={(e) => e.stopPropagation()}
          initial={{ opacity: 0, scale: 0.96, y: 12 }}
          animate={{ opacity: 1, scale: 1, y: 0 }}
          exit={{ opacity: 0, scale: 0.96, y: 12 }}
          transition={{ duration: 0.2 }}
        >
          <div className="modal-header">
            <h3>
              <Share2 size={18} />
              Share & Manage Access
            </h3>
            <button className="modal-close" onClick={onClose} aria-label="Close">
              <X size={15} />
            </button>
          </div>

          <div className="modal-file-info">
            <Lock size={15} style={{ color: 'var(--primary)', flexShrink: 0 }} />
            <span style={{ fontWeight: 500, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
              {file.originalFilename}
            </span>
          </div>

          <form onSubmit={handleShare}>
            <div className="share-input-group">
              <input
                type="text"
                placeholder="Recipient username (e.g. alex.chen)"
                value={recipientUsername}
                onChange={(e) => setRecipientUsername(e.target.value)}
                disabled={sharing || revoking}
                className="share-input"
              />
              <button
                type="submit"
                className="btn-primary"
                disabled={sharing || revoking || loadingUsers || !recipientUsername.trim()}
              >
                {sharing ? <div className="btn-spinner" /> : <><UserPlus size={15} /> Share</>}
              </button>
            </div>
          </form>

          {message && (
            <div
              style={{
                padding: '0.55rem 0.85rem',
                borderRadius: '8px',
                fontSize: '0.8rem',
                marginBottom: '0.875rem',
                background: message.type === 'success' ? 'var(--success-bg)' : 'var(--danger-bg)',
                border: `1px solid ${message.type === 'success' ? 'var(--success-border)' : 'var(--danger-border)'}`,
                color: message.type === 'success' ? 'var(--success)' : 'var(--danger)',
              }}
            >
              {message.text}
            </div>
          )}

          <div>
            <h4
              style={{
                fontSize: '0.72rem',
                fontWeight: 600,
                color: 'var(--text-muted)',
                textTransform: 'uppercase',
                letterSpacing: '0.06em',
              }}
            >
              People with access ({sharedUsers.length})
            </h4>

            {loadingUsers ? (
              <p style={{ fontSize: '0.82rem', color: 'var(--text-secondary)', marginTop: '0.6rem' }}>
                Loading access list...
              </p>
            ) : accessListUnavailable ? (
              <p style={{ fontSize: '0.82rem', color: 'var(--text-secondary)', marginTop: '0.6rem' }}>
                Could not load the access list. Reopen this dialog to retry.
              </p>
            ) : sharedUsers.length === 0 ? (
              <p style={{ fontSize: '0.82rem', color: 'var(--text-muted)', marginTop: '0.6rem' }}>
                Only you currently have access to this encrypted file.
              </p>
            ) : (
              <ul className="shared-users-list">
                {sharedUsers.map((u) => (
                  <li key={u.userId || u.username} className="shared-user-item">
                    <div className="shared-user-info">
                      <div className="shared-user-avatar">
                        {u.username.charAt(0).toUpperCase()}
                      </div>
                      <div>
                        <span className="shared-user-name">{u.username}</span>
                        <span className="shared-user-email">{u.email || 'Authorized recipient'}</span>
                      </div>
                    </div>
                    <button
                      type="button"
                      className="btn-danger"
                      style={{ padding: '0.32rem 0.65rem', fontSize: '0.75rem' }}
                      disabled={sharing || revoking}
                      onClick={() => setRevokeTarget(u.username)}
                    >
                      Revoke
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </motion.div>
      </motion.div>

      <AnimatePresence>
        {revokeTarget && (
          <RevokeModal
            username={revokeTarget}
            filename={file.originalFilename}
            loading={revoking}
            onConfirm={confirmRevoke}
            onCancel={() => { if (!revoking) setRevokeTarget(null); }}
          />
        )}
      </AnimatePresence>
    </>
  );
}
