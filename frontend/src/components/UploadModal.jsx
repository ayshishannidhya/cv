import { createPortal } from 'react-dom';
import { motion } from 'framer-motion';
import { X } from 'lucide-react';
import FileUpload from './FileUpload';

function CloudUploadHeaderIcon() {
  return (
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
        d="M7.5 18.75H18.4C20.8 18.75 22.75 16.84 22.75 14.48C22.75 12.32 21.11 10.54 19 10.25C18.38 7.12 15.62 4.75 12.3 4.75C8.52 4.75 5.45 7.81 5.45 11.59C5.45 11.74 5.46 11.89 5.47 12.04C4.18 12.61 3.25 13.9 3.25 15.4C3.25 17.25 4.75 18.75 6.6 18.75H7.5Z"
        stroke="#f4f2ed"
        strokeWidth="1.8"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <path
        d="M13 20.5V12.25"
        stroke="#dfd9ce"
        strokeWidth="1.9"
        strokeLinecap="round"
      />
      <path
        d="M10.1 15L13 12.1L15.9 15"
        stroke="#dfd9ce"
        strokeWidth="1.9"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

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
            <CloudUploadHeaderIcon />
            Upload File
          </h3>
          <button className="modal-close" onClick={onClose} aria-label="Close modal">
            <X size={15} strokeWidth={1.6} />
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
