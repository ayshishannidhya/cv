import { motion } from 'framer-motion';
import { formatFileSize } from '../crypto/cryptoUtils';
import { Download, Share2, Trash2, Lock, User } from 'lucide-react';

export default function FileCard({ file, onDownload, onShare, onDelete, downloading }) {
  const getFileIcon = (contentType) => {
    if (!contentType) return '📄';
    if (contentType.startsWith('image/')) return '🖼️';
    if (contentType.startsWith('video/')) return '🎬';
    if (contentType.startsWith('audio/')) return '🎵';
    if (contentType.includes('pdf')) return '📕';
    if (contentType.includes('word') || contentType.includes('document')) return '📝';
    if (contentType.includes('sheet') || contentType.includes('excel')) return '📊';
    if (contentType.includes('presentation') || contentType.includes('powerpoint')) return '📎';
    if (contentType.includes('zip') || contentType.includes('compressed')) return '🗜️';
    if (contentType.includes('text')) return '📃';
    return '📄';
  };

  const formatDate = (dateStr) => {
    if (!dateStr) return '';
    const date = new Date(dateStr);
    return date.toLocaleDateString('en-US', {
      month: 'short',
      day: 'numeric',
      year: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    });
  };

  const isDownloading = downloading === file.fileId;

  return (
    <motion.div
      className="file-card"
      initial={{ opacity: 0, x: -10 }}
      animate={{ opacity: 1, x: 0 }}
      transition={{ duration: 0.2 }}
      whileHover={{ backgroundColor: 'rgba(99, 102, 241, 0.02)' }}
    >
      <div className="file-card-icon">{getFileIcon(file.contentType)}</div>
      <div className="file-card-info">
        <h4 className="file-card-name" title={file.originalFilename}>
          {file.originalFilename}
        </h4>
        <div className="file-card-meta">
          <span className="file-size">{formatFileSize(file.fileSize)}</span>
          <span className="file-dot">·</span>
          <span className="file-date">{formatDate(file.uploadedAt)}</span>
        </div>
        {!file.owner && (
          <div className="file-shared-by">
            <User size={12} />
            Shared by {file.ownerUsername}
          </div>
        )}
      </div>
      <div className="file-card-badge">
        <Lock size={10} />
        Encrypted
      </div>
      <div className="file-card-actions">
        <motion.button
          className="btn-icon btn-download"
          onClick={() => onDownload(file)}
          disabled={isDownloading}
          title="Download & Decrypt"
          whileHover={{ scale: 1.05 }}
          whileTap={{ scale: 0.95 }}
        >
          {isDownloading ? (
            <div className="btn-spinner" style={{ borderColor: 'rgba(99,102,241,0.3)', borderTopColor: 'var(--primary)' }}></div>
          ) : (
            <Download size={16} />
          )}
        </motion.button>
        {file.owner && (
          <>
            <motion.button
              className="btn-icon btn-share"
              onClick={() => onShare(file)}
              title="Share File"
              whileHover={{ scale: 1.05 }}
              whileTap={{ scale: 0.95 }}
            >
              <Share2 size={16} />
            </motion.button>
            <motion.button
              className="btn-icon btn-delete"
              onClick={() => onDelete(file)}
              title="Delete File"
              whileHover={{ scale: 1.05 }}
              whileTap={{ scale: 0.95 }}
            >
              <Trash2 size={16} />
            </motion.button>
          </>
        )}
      </div>
    </motion.div>
  );
}
