import { useState } from 'react';
import { motion } from 'framer-motion';
import { FileText, Lock, X, Download, Share2, Shield } from 'lucide-react';
import { formatFileSize } from '../utils/formatFileSize';
import { fileAPI, researchFiles } from '../services/api';
import { canDownload, canShare } from '../utils/filePermissions';

const resultLabels = {
  'sample-verified': 'First encrypted chunk verified',
  verified: 'All encrypted chunks verified by server',
  'legacy-unverified': 'Older file without a signed Merkle root',
};

export default function FileDetailsModal({ file, onClose, onDownload, onShare }) {
  const [checking, setChecking] = useState(false);
  const [check, setCheck] = useState(null);
  const [error, setError] = useState('');

  if (!file) return null;

  const verifyMerkle = async () => {
    setChecking(true);
    setCheck(null);
    setError('');
    try {
      if (file.clientEncrypted) {
        const verified = await researchFiles.verifyFirstChunk(file.fileId);
        setCheck({ ...verified, status: 'sample-verified' });
      } else {
        const { data } = await fileAPI.verifyIntegrity(file.fileId);
        if (data?.status === 'verified' && /^[a-f0-9]{64}$/.test(data.root)
            && Number.isSafeInteger(data.chunkCount) && data.chunkCount > 0) {
          setCheck(data);
        } else if (data?.status === 'legacy-unverified') {
          setCheck({ status: data.status });
        } else {
          throw new Error('The server returned an invalid Merkle verification result.');
        }
      }
    } catch (failure) {
      setError(failure.response?.data?.error || failure.message || 'Merkle verification could not be completed.');
    } finally {
      setChecking(false);
    }
  };

  const signedRootVerified = check?.status === 'sample-verified' || check?.status === 'verified';
  let integrityLabel = file.isDemo ? 'Unavailable in demo' : canDownload(file) ? 'Unchecked' : 'Download permission required';
  if (checking) integrityLabel = 'Checking…';
  if (error) integrityLabel = 'Check failed';
  if (check) integrityLabel = resultLabels[check.status];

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
              {file.isDemo ? 'Demo file' : file.clientEncrypted ? 'Browser encrypted' : 'Server encrypted'}
            </span>
          </div>
          <div className="settings-row">
            <span className="settings-row-label">Merkle integrity</span>
            <span
              className={`status-badge ${signedRootVerified ? 'success' : 'neutral'}`}
              style={{ textAlign: 'right', marginLeft: '0.5rem' }}
              role="status"
            >
              {integrityLabel}
            </span>
          </div>
          {signedRootVerified && check.version && (
            <div className="settings-row">
              <span className="settings-row-label">Verified file version</span>
              <span className="settings-row-value">{check.version}</span>
            </div>
          )}
          {signedRootVerified && (
            <div className="settings-row" style={{ gap: '1rem' }}>
              <span className="settings-row-label">SHA-256 Merkle root</span>
              <code className="settings-row-value" style={{ maxWidth: '65%', textAlign: 'right', overflowWrap: 'anywhere' }}>
                {check.root}
              </code>
            </div>
          )}
          {check?.status === 'sample-verified' && (
            <small style={{ color: 'var(--text-secondary)' }}>Downloading checks the entire file.</small>
          )}
          {error && <small role="alert" style={{ color: 'var(--danger)' }}>{error}</small>}
        </div>

        <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'flex-end', gap: '0.5rem' }}>
          {!file.isDemo && canDownload(file) && (
            <button type="button" className="btn-secondary" onClick={verifyMerkle} disabled={checking}>
              <Shield size={14} />
              Verify Merkle
            </button>
          )}
          {canShare(file) && onShare && (
            <button
              type="button"
              className="btn-secondary"
              onClick={() => {
                onClose();
                onShare(file);
              }}
            >
              <Share2 size={14} />
              {file.owner ? 'Share' : 'Reshare'}
            </button>
          )}
          <button
            type="button"
            className="btn-primary"
            disabled={!canDownload(file)}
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
