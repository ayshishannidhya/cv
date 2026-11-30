import { createPortal } from 'react-dom';
import { motion } from 'framer-motion';
import { Upload, X } from 'lucide-react';
import FileUpload from './FileUpload';

export default function UploadModal({ onClose, onUploadSuccess, onDemoUpload }) {
  return createPortal(
    <motion.div
      className="modal-overlay"
      onClick={onClose}
      initial={{ opacity: 0 }}
      animate={{ opacity: 1 }}
      exit={{ opacity: 0 }}
      transition={{ duration: 0.16 }}
    >
      <motion.div
        className="modal-content upload-modal-glass"
        onClick={(e) => e.stopPropagation()}
        initial={{ opacity: 0, scale: 0.97, y: 8 }}
        animate={{ opacity: 1, scale: 1, y: 0 }}
        exit={{ opacity: 0, scale: 0.97, y: 8 }}
        transition={{ duration: 0.18, ease: [0.22, 1, 0.36, 1] }}
      >
        <div className="modal-header">
          <h3>
            <Upload size={17} strokeWidth={1.5} />
            Upload File
          </h3>
          <button className="modal-close" onClick={onClose} aria-label="Close modal">
            <X size={15} strokeWidth={1.5} />
          </button>
        </div>

        <FileUpload
          onUploadSuccess={(data) => {
            if (onUploadSuccess) onUploadSuccess(data);
          }}
          onDemoUpload={onDemoUpload}
        />
      </motion.div>
    </motion.div>,
    document.body
  );
}
