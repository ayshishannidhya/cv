import { motion } from 'framer-motion';
import { FileText } from 'lucide-react';
import FileCard from './FileCard';

export default function FileList({ files, title, emptyMessage, onDownload, onShare, onDelete, downloading }) {
  return (
    <motion.div
      className="file-list-section"
      initial={{ opacity: 0 }}
      animate={{ opacity: 1 }}
      transition={{ duration: 0.3 }}
    >
      <h3 className="file-list-title">{title}</h3>
      {files.length === 0 ? (
        <div className="file-list-empty">
          <FileText size={48} strokeWidth={1} />
          <p>{emptyMessage}</p>
        </div>
      ) : (
        <div className="file-grid">
          {files.map((file) => (
            <FileCard
              key={file.fileId}
              file={file}
              onDownload={onDownload}
              onShare={onShare}
              onDelete={onDelete}
              downloading={downloading}
            />
          ))}
        </div>
      )}
    </motion.div>
  );
}
