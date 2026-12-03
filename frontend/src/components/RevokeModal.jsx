import { motion } from 'framer-motion';
import { AlertTriangle, X } from 'lucide-react';

export default function RevokeModal({ username, filename, onConfirm, onCancel, loading }) {
  return (
    <motion.div
      className="modal-overlay"
      onClick={onCancel}
      initial={{ opacity: 0 }}
      animate={{ opacity: 1 }}
      exit={{ opacity: 0 }}
    >
      <motion.div
        className="modal-content"
        style={{ maxWidth: '410px' }}
        onClick={(e) => e.stopPropagation()}
        initial={{ opacity: 0, scale: 0.96, y: 10 }}
        animate={{ opacity: 1, scale: 1, y: 0 }}
        exit={{ opacity: 0, scale: 0.96, y: 10 }}
        transition={{ duration: 0.18 }}
      >
        <div className="modal-header">
          <h3>
            <AlertTriangle size={18} style={{ color: 'var(--danger)' }} />
            Revoke Access
          </h3>
          <button className="modal-close" onClick={onCancel} aria-label="Close" disabled={loading}>
            <X size={15} />
          </button>
        </div>

        <p style={{ fontSize: '0.86rem', color: 'var(--text-secondary)', marginBottom: '1.25rem' }}>
          Are you sure you want to revoke <strong style={{ color: 'var(--text)' }}>{username}</strong>&apos;s
          access to <strong style={{ color: 'var(--text)' }}>{filename}</strong>? This blocks future downloads from CloudVault. They may keep copies they already downloaded.
        </p>

        <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem' }}>
          <button type="button" className="btn-secondary" onClick={onCancel} disabled={loading}>
            Cancel
          </button>
          <button type="button" className="btn-danger" onClick={onConfirm} disabled={loading}>
            {loading ? <div className="btn-spinner" /> : 'Revoke Access'}
          </button>
        </div>
      </motion.div>
    </motion.div>
  );
}
