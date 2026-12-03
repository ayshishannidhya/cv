import { useEffect, useState } from 'react';
import { ListChecks } from 'lucide-react';
import { auditAPI } from '../services/api';

const PAGE_SIZE = 50;
const dateFormat = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' });

function formatEventLabel(value) {
  const label = value?.replaceAll('_', ' ').toLowerCase() || 'Unknown';
  return label[0].toUpperCase() + label.slice(1);
}

function formatDate(value) {
  if (!value) return '—';
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? '—' : dateFormat.format(date);
}

export default function AuditHistory({ isDemoSession }) {
  const [request, setRequest] = useState({ page: 0 });
  const [result, setResult] = useState(null);

  useEffect(() => {
    if (isDemoSession) return;
    const controller = new AbortController();

    auditAPI.getEvents(request.page, PAGE_SIZE, controller.signal)
      .then(({ data }) => {
        if (!Array.isArray(data?.events)) throw new Error('Invalid audit history');
        if (!controller.signal.aborted) setResult({ request, data });
      })
      .catch((error) => {
        if (!controller.signal.aborted) {
          setResult({ request, error: error.response?.data?.error || 'Could not load audit history.' });
        }
      });

    return () => controller.abort();
  }, [isDemoSession, request]);

  const current = result?.request === request ? result : null;
  const events = current?.data?.events || [];
  const loading = !isDemoSession && !current;
  const emptyMessage = isDemoSession
    ? 'Audit history is available when you sign in to a live account.'
    : 'Your account and file activity will appear here.';

  return (
    <>
      <div className="workspace-summary-bar">
        <h1 className="workspace-heading">Audit Logs</h1>
      </div>

      <section className="settings-section" aria-label="Account activity" aria-busy={loading}>
        {loading && <p role="status">Loading audit history…</p>}
        {current?.error && (
          <div role="alert">
            <p>{current.error}</p>
            <button type="button" className="btn-secondary" onClick={() => setRequest({ page: request.page })}>
              Retry
            </button>
          </div>
        )}
        {!loading && !current?.error && events.length === 0 && (
          <div className="empty-state">
            <ListChecks size={24} aria-hidden="true" />
            <h4>No audit events</h4>
            <p>{emptyMessage}</p>
          </div>
        )}
        {events.length > 0 && (
          <div className="file-table-wrapper">
            <table className="file-table" aria-label="File audit events">
              <thead>
                <tr>
                  <th scope="col">Date</th>
                  <th scope="col">Event</th>
                  <th scope="col">Result</th>
                  <th scope="col">File</th>
                  <th scope="col">Performed by</th>
                  <th scope="col">Owner</th>
                  <th scope="col">Recipient</th>
                </tr>
              </thead>
              <tbody>
                {events.map((event) => (
                  <tr key={event.id}>
                    <td>{formatDate(event.occurredAt)}</td>
                    <td>{event.eventType === 'FILE_DOWNLOADED' && event.outcome === 'AUTHORIZED'
                      ? 'Download authorized' : formatEventLabel(event.eventType)}</td>
                    <td>
                      <span className={event.outcome === 'SUCCESS' ? 'status-badge success' : 'status-badge neutral'}>
                        {formatEventLabel(event.outcome)}
                      </span>
                    </td>
                    <td>{event.filename || (event.fileId ? 'File #' + event.fileId : '—')}</td>
                    <td>{event.actorUsername || '—'}</td>
                    <td>{event.ownerUsername || '—'}</td>
                    <td>{event.recipientUsername || '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {(request.page > 0 || current?.data?.hasMore) && (
          <nav aria-label="Audit history pages" style={{ display: 'flex', gap: '0.75rem', alignItems: 'center', marginTop: '1rem' }}>
            <button
              type="button"
              className="btn-secondary"
              disabled={request.page === 0 || loading}
              onClick={() => setRequest({ page: request.page - 1 })}
            >
              Previous
            </button>
            <span>Page {request.page + 1}</span>
            <button
              type="button"
              className="btn-secondary"
              disabled={!current?.data?.hasMore || loading}
              onClick={() => setRequest({ page: request.page + 1 })}
            >
              Next
            </button>
          </nav>
        )}
      </section>
    </>
  );
}
