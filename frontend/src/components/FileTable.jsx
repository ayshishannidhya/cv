import { useState, useMemo, useEffect, useRef } from 'react';
import { createPortal } from 'react-dom';
import { motion, AnimatePresence } from 'framer-motion';
import {
  FileText, Image, FileArchive, FileCode, File, Download,
  Share2, Trash2, MoreHorizontal, ArrowUpDown, Info
} from 'lucide-react';
import { formatFileSize } from '../utils/formatFileSize';
import { canDeleteForEveryone, canDownload, canShare } from '../utils/filePermissions';

function getFileTypeMeta(contentType = '', filename = '') {
  const lower = (contentType + ' ' + filename).toLowerCase();
  if (lower.includes('image') || /\.(png|jpg|jpeg|webp|svg)$/.test(lower)) {
    return { label: 'Image', category: 'images', icon: Image };
  }
  if (lower.includes('zip') || lower.includes('compressed') || /\.(zip|tar|gz|rar)$/.test(lower)) {
    return { label: 'Archive', category: 'archives', icon: FileArchive };
  }
  if (lower.includes('pdf') || lower.includes('word') || lower.includes('document') || /\.(pdf|doc|docx)$/.test(lower)) {
    return { label: 'Document', category: 'documents', icon: FileText };
  }
  if (lower.includes('text') || /\.(txt|md|json|js|ts|java)$/.test(lower)) {
    return { label: 'Text', category: 'documents', icon: FileCode };
  }
  return { label: 'File', category: 'other', icon: File };
}

function formatModifiedDate(dateStr) {
  if (!dateStr) return '—';
  return new Date(dateStr).toLocaleDateString('en-US', {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
  });
}

function EmptyVaultUploadIcon() {
  return (
    <svg
      width="68"
      height="68"
      viewBox="0 0 64 64"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-hidden="true"
    >
      <path
        d="M19.5 44.5H45.5C50.7467 44.5 55 40.2467 55 35C55 30.16 51.3812 26.165 46.7 25.575C45.32 18.42 39.035 13 31.5 13C22.9396 13 16 19.9396 16 28.5C16 28.86 16.012 29.217 16.036 29.57C12.56 30.74 10 34.03 10 37.9C10 42.65 13.85 44.5 19.5 44.5Z"
        stroke="#f4f2ed"
        strokeOpacity="0.88"
        strokeWidth="1.75"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <path
        d="M32 49V29"
        stroke="#dfd9ce"
        strokeWidth="2"
        strokeLinecap="round"
      />
      <path
        d="M24.5 36L32 28.5L39.5 36"
        stroke="#dfd9ce"
        strokeWidth="2"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export default function FileTable({
  files,
  title = 'Files',
  emptyTitle = 'No files found',
  emptyMessage = 'Upload a file to get started.',
  onDownload,
  onShare,
  onDelete,
  onInspect,
  onUploadClick,
  downloading,
  showOwnerColumn = false,
}) {
  const [filterCategory, setFilterCategory] = useState('all');
  const [sortBy, setSortBy] = useState('date');
  const [sortDir, setSortDir] = useState('desc');
  const [selectedIds, setSelectedIds] = useState([]);
  const [openMenu, setOpenMenu] = useState(null); // { file, top, left, openUp }
  const menuRef = useRef(null);

  useEffect(() => {
    if (!openMenu) return;

    const handleOutside = (e) => {
      if (menuRef.current && !menuRef.current.contains(e.target)) {
        setOpenMenu(null);
      }
    };
    const handleKey = (e) => {
      if (e.key === 'Escape') setOpenMenu(null);
    };
    const handleScroll = () => setOpenMenu(null);

    document.addEventListener('mousedown', handleOutside);
    document.addEventListener('keydown', handleKey);
    window.addEventListener('scroll', handleScroll, true);

    return () => {
      document.removeEventListener('mousedown', handleOutside);
      document.removeEventListener('keydown', handleKey);
      window.removeEventListener('scroll', handleScroll, true);
    };
  }, [openMenu]);

  const toggleSort = (field) => {
    if (sortBy === field) {
      setSortDir((prev) => (prev === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortBy(field);
      setSortDir('asc');
    }
  };

  const processedFiles = useMemo(() => {
    let list = [...files];
    if (filterCategory !== 'all') {
      list = list.filter((f) => getFileTypeMeta(f.contentType, f.originalFilename).category === filterCategory);
    }

    list.sort((a, b) => {
      let cmp = 0;
      if (sortBy === 'name') {
        cmp = (a.originalFilename || '').localeCompare(b.originalFilename || '');
      } else if (sortBy === 'size') {
        cmp = (a.fileSize || 0) - (b.fileSize || 0);
      } else {
        cmp = new Date(a.uploadedAt || 0).getTime() - new Date(b.uploadedAt || 0).getTime();
      }
      return sortDir === 'asc' ? cmp : -cmp;
    });

    return list;
  }, [files, filterCategory, sortBy, sortDir]);

  const toggleSelectAll = () => {
    if (selectedIds.length === processedFiles.length) {
      setSelectedIds([]);
    } else {
      setSelectedIds(processedFiles.map((f) => f.fileId));
    }
  };

  const toggleSelect = (id) => {
    setSelectedIds((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id]
    );
  };

  const handleMenuToggle = (e, file) => {
    e.stopPropagation();
    if (openMenu && openMenu.file.fileId === file.fileId) {
      setOpenMenu(null);
      return;
    }
    const rect = e.currentTarget.getBoundingClientRect();
    const menuWidth = 180;
    const actionCount = 2 + Number(Boolean(onShare && canShare(file))) +
      Number(Boolean(onDelete && canDeleteForEveryone(file)));
    const estimatedHeight = 16 + actionCount * 38;
    const openUp = rect.bottom + estimatedHeight + 16 > window.innerHeight;
    const top = Math.max(8, openUp ? rect.top - estimatedHeight - 6 : rect.bottom + 6);
    const left = Math.max(12, Math.min(rect.right - menuWidth, window.innerWidth - menuWidth - 12));
    setOpenMenu({ file, top, left, openUp });
  };

  const totalShownBytes = useMemo(
    () => processedFiles.reduce((acc, f) => acc + (f.fileSize || 0), 0),
    [processedFiles]
  );

  return (
    <div className="workspace-panel table-card">
      <div className="table-toolbar">
        <div className="table-toolbar-left">
          <h2 className="table-title">{title}</h2>
          <span className="table-count">{processedFiles.length}</span>
          {selectedIds.length > 0 && (
            <span className="table-selected-count">{selectedIds.length} selected</span>
          )}
        </div>

        <div className="table-toolbar-right">
          <div className="filter-pills">
            {[
              { id: 'all', label: 'All' },
              { id: 'documents', label: 'Docs' },
              { id: 'images', label: 'Images' },
              { id: 'archives', label: 'Archives' },
            ].map((pill) => (
              <button
                key={pill.id}
                type="button"
                className={`filter-pill ${filterCategory === pill.id ? 'active' : ''}`}
                onClick={() => setFilterCategory(pill.id)}
              >
                {pill.label}
              </button>
            ))}
          </div>

          <select
            className="select-dark"
            value={`${sortBy}-${sortDir}`}
            onChange={(e) => {
              const [field, dir] = e.target.value.split('-');
              setSortBy(field);
              setSortDir(dir);
            }}
            aria-label="Sort files"
          >
            <option value="date-desc">Newest first</option>
            <option value="date-asc">Oldest first</option>
            <option value="name-asc">Name A–Z</option>
            <option value="size-desc">Largest first</option>
          </select>
        </div>
      </div>

      <div className="workspace-panel-body">
        {processedFiles.length === 0 ? (
          <div className="empty-state">
            {onUploadClick ? (
              <button
                type="button"
                className="empty-upload-trigger"
                onClick={onUploadClick}
                aria-label="Upload File"
              >
                <span className="empty-upload-emblem">
                  <EmptyVaultUploadIcon />
                </span>
              </button>
            ) : (
              <div className="empty-upload-emblem">
                <EmptyVaultUploadIcon />
              </div>
            )}
            <h4>{emptyTitle}</h4>
            <p>{emptyMessage}</p>
          </div>
        ) : (
          <div className="file-table-wrapper">
            <table className="file-table">
              <thead>
                <tr>
                  <th style={{ width: '44px' }}>
                    <input
                      type="checkbox"
                      checked={selectedIds.length > 0 && selectedIds.length === processedFiles.length}
                      onChange={toggleSelectAll}
                      className="table-checkbox"
                      aria-label="Select all files"
                    />
                  </th>
                  <th className="sortable" onClick={() => toggleSort('name')}>
                    <span style={{ display: 'inline-flex', alignItems: 'center', gap: '4px' }}>
                      File <ArrowUpDown size={11} strokeWidth={1.5} />
                    </span>
                  </th>
                  <th className="sortable" onClick={() => toggleSort('size')}>
                    <span style={{ display: 'inline-flex', alignItems: 'center', gap: '4px' }}>
                      Size <ArrowUpDown size={11} strokeWidth={1.5} />
                    </span>
                  </th>
                  <th className="col-type">Type</th>
                  {showOwnerColumn && <th className="col-owner">Shared By</th>}
                  <th className="sortable col-modified" onClick={() => toggleSort('date')}>
                    <span style={{ display: 'inline-flex', alignItems: 'center', gap: '4px' }}>
                      Modified <ArrowUpDown size={11} strokeWidth={1.5} />
                    </span>
                  </th>
                  <th style={{ textAlign: 'right', paddingRight: '1.25rem' }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {processedFiles.map((file) => {
                  const meta = getFileTypeMeta(file.contentType, file.originalFilename);
                  const IconComp = meta.icon;
                  const isSelected = selectedIds.includes(file.fileId);
                  const isDownloading = downloading === file.fileId;
                  const isMenuOpen = openMenu?.file?.fileId === file.fileId;

                  return (
                    <tr key={file.fileId} className={isSelected ? 'selected' : ''}>
                      <td>
                        <input
                          type="checkbox"
                          checked={isSelected}
                          onChange={() => toggleSelect(file.fileId)}
                          className="table-checkbox"
                          aria-label={`Select ${file.originalFilename}`}
                        />
                      </td>
                      <td>
                        <div className="file-name-cell">
                          <div className="file-type-icon">
                            <IconComp size={18} strokeWidth={1.7} />
                          </div>
                          <span className="file-name-primary" title={file.originalFilename}>
                            {file.originalFilename}
                          </span>
                        </div>
                      </td>
                      <td className="tabular-cell">{formatFileSize(file.fileSize || 0)}</td>
                      <td className="file-type-text col-type">{meta.label}</td>
                      {showOwnerColumn && (
                        <td className="col-owner" style={{ color: 'var(--text)' }}>{file.ownerUsername || '—'}</td>
                      )}
                      <td className="tabular-cell col-modified">{formatModifiedDate(file.uploadedAt)}</td>
                      <td style={{ paddingRight: '1.25rem' }}>
                        <div className="table-actions">
                          <button
                            type="button"
                            className="btn-icon"
                            onClick={() => onDownload(file)}
                            disabled={isDownloading || !canDownload(file)}
                            title={canDownload(file) ? 'Download' : 'Download disabled by owner'}
                          >
                            {isDownloading ? (
                              <div className="btn-spinner" />
                            ) : (
                              <Download size={15} strokeWidth={1.7} />
                            )}
                          </button>
                          {canShare(file) && onShare && (
                            <button
                              type="button"
                              className="btn-icon"
                              onClick={() => onShare(file)}
                              title={file.owner ? 'Share & Manage Access' : 'Reshare file'}
                            >
                              <Share2 size={15} strokeWidth={1.7} />
                            </button>
                          )}
                          <button
                            type="button"
                            className={`btn-icon ${isMenuOpen ? 'active' : ''}`}
                            onClick={(e) => handleMenuToggle(e, file)}
                            title="More options"
                          >
                            <MoreHorizontal size={15} strokeWidth={1.7} />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Workspace Status Footer */}
      <div className="workspace-footer">
        <span className="workspace-footer-left">
          {processedFiles.length} {processedFiles.length === 1 ? 'item' : 'items'} · {formatFileSize(totalShownBytes)}
        </span>
        <span className="workspace-footer-right">
          <span>Encrypted</span>
        </span>
      </div>

      {/* Layer 3 Portaled Action Popover */}
      {createPortal(
        <AnimatePresence>
          {openMenu && (
            <motion.div
              ref={menuRef}
              className="dropdown-menu portal-action-menu"
              style={{
                position: 'fixed',
                top: `${openMenu.top}px`,
                left: `${openMenu.left}px`,
                width: '180px',
                transformOrigin: openMenu.openUp ? 'bottom right' : 'top right',
              }}
              initial={{ opacity: 0, scale: 0.96, y: openMenu.openUp ? 4 : -4 }}
              animate={{ opacity: 1, scale: 1, y: 0 }}
              exit={{ opacity: 0, scale: 0.96, y: openMenu.openUp ? 4 : -4 }}
              transition={{ duration: 0.14, ease: [0.22, 1, 0.36, 1] }}
            >
              <button
                type="button"
                className="dropdown-item"
                onClick={() => {
                  const target = openMenu.file;
                  setOpenMenu(null);
                  if (onInspect) onInspect(target);
                }}
              >
                <Info size={14} strokeWidth={1.5} /> File details
              </button>
              <button
                type="button"
                className="dropdown-item"
                disabled={!canDownload(openMenu.file)}
                onClick={() => {
                  const target = openMenu.file;
                  setOpenMenu(null);
                  onDownload(target);
                }}
              >
                <Download size={14} strokeWidth={1.5} /> Download
              </button>
              {canShare(openMenu.file) && onShare && (
                <button
                  type="button"
                  className="dropdown-item"
                  onClick={() => {
                    const target = openMenu.file;
                    setOpenMenu(null);
                    onShare(target);
                  }}
                >
                  <Share2 size={14} strokeWidth={1.5} /> {openMenu.file.owner ? 'Manage access' : 'Reshare file'}
                </button>
              )}
              {canDeleteForEveryone(openMenu.file) && onDelete && (
                <button
                  type="button"
                  className="dropdown-item danger"
                  onClick={() => {
                    const target = openMenu.file;
                    setOpenMenu(null);
                    onDelete(target);
                  }}
                >
                  <Trash2 size={14} strokeWidth={1.5} /> {openMenu.file.clientEncrypted ? 'Delete for everyone' : 'Delete file'}
                </button>
              )}
            </motion.div>
          )}
        </AnimatePresence>,
        document.body
      )}
    </div>
  );
}
