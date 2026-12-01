import { useState, useRef } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { Upload, CheckCircle2, AlertCircle } from 'lucide-react';
import toast from 'react-hot-toast';
import { fileAPI } from '../services/api';
import { useAuth } from '../context/AuthContext';

export default function FileUpload({ onUploadSuccess, onDemoUpload }) {
  const { isDemoSession, user } = useAuth();
  const [isDragging, setIsDragging] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [progress, setProgress] = useState(0);
  const [statusText, setStatusText] = useState('');
  const [message, setMessage] = useState(null);
  const fileInputRef = useRef(null);

  const handleDragOver = (e) => {
    e.preventDefault();
    setIsDragging(true);
  };

  const handleDragLeave = (e) => {
    e.preventDefault();
    setIsDragging(false);
  };

  const handleDrop = (e) => {
    e.preventDefault();
    setIsDragging(false);
    const files = e.dataTransfer.files;
    if (files.length > 0) {
      uploadFile(files[0]);
    }
  };

  const handleFileSelect = (e) => {
    const files = e.target.files;
    if (files.length > 0) {
      uploadFile(files[0]);
    }
    e.target.value = '';
  };

  const uploadFile = async (file) => {
    if (file.size > 50 * 1024 * 1024) {
      const errMsg = 'File size exceeds 50MB limit';
      setMessage({ type: 'error', text: errMsg });
      toast.error(errMsg);
      return;
    }

    setUploading(true);
    setProgress(12);
    setStatusText('Encrypting with AES-256-GCM...');
    setMessage(null);

    if (isDemoSession) {
      const interval = setInterval(() => {
        setProgress((prev) => {
          if (prev >= 90) return 90;
          if (prev >= 50) setStatusText('Storing in local demo vault...');
          return prev + 18;
        });
      }, 140);

      setTimeout(() => {
        clearInterval(interval);
        setProgress(100);
        const newDemoFile = {
          fileId: `demo-file-${Date.now()}`,
          originalFilename: file.name,
          contentType: file.type || 'application/octet-stream',
          fileSize: file.size,
          uploadedAt: new Date().toISOString(),
          owner: true,
          ownerUsername: user?.username || 'Demo User',
          sharedWith: [],
          isDemo: true,
        };
        if (onDemoUpload) onDemoUpload(newDemoFile);
        const successMsg = `"${file.name}" added to local demo vault`;
        setMessage({ type: 'success', text: successMsg });
        toast.success(successMsg);
        setTimeout(() => {
          setUploading(false);
          setProgress(0);
          setStatusText('');
          if (onUploadSuccess) onUploadSuccess(newDemoFile);
        }, 700);
      }, 850);
      return;
    }

    try {
      const progressInterval = setInterval(() => {
        setProgress((prev) => Math.min(prev + 12, 90));
      }, 200);

      const response = await fileAPI.upload(file);

      clearInterval(progressInterval);
      setProgress(100);
      setStatusText('Upload complete');

      const successMsg = `"${response.data.filename}" encrypted & uploaded`;
      setMessage({ type: 'success', text: successMsg });
      toast.success(successMsg);

      if (onUploadSuccess) {
        onUploadSuccess(response.data);
      }

      setTimeout(() => {
        setProgress(0);
        setUploading(false);
        setStatusText('');
      }, 1500);
    } catch (error) {
      setProgress(0);
      setUploading(false);
      setStatusText('');
      const errMsg = error.response?.data?.error || 'Upload failed. Please try again.';
      setMessage({ type: 'error', text: errMsg });
      toast.error(errMsg);
    }
  };

  return (
    <div>
      <motion.div
        className={`upload-dropzone ${isDragging ? 'dragging' : ''} ${uploading ? 'uploading' : ''}`}
        onDragOver={handleDragOver}
        onDragLeave={handleDragLeave}
        onDrop={handleDrop}
        onClick={() => !uploading && fileInputRef.current?.click()}
        whileHover={!uploading ? { borderColor: '#5B8CFF' } : {}}
      >
        <input
          ref={fileInputRef}
          type="file"
          onChange={handleFileSelect}
          style={{ display: 'none' }}
        />

        {uploading ? (
          <div className="upload-prompt-stack">
            <div className="upload-icon-box">
              <div className="btn-spinner" />
            </div>
            <p className="upload-title">{statusText || 'Encrypting & uploading...'}</p>
            <div className="upload-progress-bar-track">
              <motion.div
                className="upload-progress-bar-fill"
                initial={{ width: 0 }}
                animate={{ width: `${progress}%` }}
                transition={{ duration: 0.2 }}
              />
            </div>
            <p className="upload-subtitle">{progress}%</p>
          </div>
        ) : (
          <div className="upload-prompt-stack">
            <div className="upload-icon-box">
              <Upload size={26} strokeWidth={1.7} />
            </div>
            <p className="upload-title">Drop a file here, or click to browse</p>
            <p className="upload-subtitle">Max 50 MB</p>
          </div>
        )}
      </motion.div>

      <AnimatePresence>
        {message && (
          <motion.div
            initial={{ opacity: 0, y: -6 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -6 }}
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: '0.5rem',
              marginTop: '0.75rem',
              padding: '0.6rem 0.875rem',
              borderRadius: '8px',
              fontSize: '0.82rem',
              background: message.type === 'success' ? 'var(--success-bg)' : 'var(--danger-bg)',
              border: `1px solid ${message.type === 'success' ? 'var(--success-border)' : 'var(--danger-border)'}`,
              color: message.type === 'success' ? 'var(--success)' : 'var(--danger)',
            }}
          >
            {message.type === 'success' ? <CheckCircle2 size={16} /> : <AlertCircle size={16} />}
            <span>{message.text}</span>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}
