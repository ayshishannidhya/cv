import { motion } from 'framer-motion';
import { FileText, Lock, X, Download, Share2, Shield } from 'lucide-react';
import { formatFileSize } from '../crypto/cryptoUtils';

export default function FileDetailsModal({ file, onClose, onDownload, onShare }) {
  if (!file) return null;

  const formattedDate = file.uploadedAt
    ? new Date(file.uploadedAt).toLocaleString('en-US', {
        dateStyle: 'medium',
        timeStyle: 'short',
      })
    : 'Unknown';

  return (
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
            <FileText size={18} />
            File Details
          </h3>
          <button className="modal-close" onClick={onClose} aria-label="Close">
            <X size={15} />
          </button>
        </div>

        <div className="modal-file-info">
          <Lock size={15} style={{ color: 'var(--primary)', flexShrink: 0 }} />
          <span style={{ fontWeight: 500, wordBreak: 'break-all' }}>{file.originalFilename}</span>
        </div>

        <div style={{ display: 'flex', flexDirection: 'column', gap: '0.25rem', marginBottom: '1.25rem' }}>
          <div className="settings-row">
            <span className="settings-row-label">Size</span>
            <span className="settings-row-value">{formatFileSize(file.fileSize || 0)}</span>
          </div>
          <div className="settings-row">
            <span className="settings-row-label">MIME Type</span>
            <span className="settings-row-value" style={{ fontFamily: 'var(--font-mono)', fontSize: '0.78rem' }}>
              {file.contentType || 'application/octet-stream'}
            </span>
          </div>
          <div className="settings-row">
            <span className="settings-row-label">Modified</span>
            <span className="settings-row-value">{formattedDate}</span>
          </div>
          <div className="settings-row">
            <span className="settings-row-label">Owner</span>
            <span className="settings-row-value">{file.owner ? 'You' : file.ownerUsername}</span>
          </div>
          <div className="settings-row">
            <span className="settings-row-label">Protection</span>
            <span className="status-badge success">
              <Shield size={11} />
              {file.isDemo ? 'Demo · AES-256-GCM' : 'AES-256-GCM + RSA-2048'}
            </span>
          </div>
        </div>

        <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem' }}>
          {file.owner && onShare && (
            <button
              type="button"
              className="btn-secondary"
              onClick={() => {
                onClose();
                onShare(file);
              }}
            >
              <Share2 size={14} />
              Share
            </button>
          )}
          <button
            type="button"
            className="btn-primary"
            onClick={() => {
              onDownload(file);
              onClose();
            }}
          >
            <Download size={14} />
            Download
          </button>
        </div>
      </motion.div>
    </motion.div>
  );
}
