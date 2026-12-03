import { useState } from 'react';
import { KeyRound } from 'lucide-react';
import { researchFiles } from '../services/api';

export default function KeyRecoveryPanel() {
  const [recoveryCode, setRecoveryCode] = useState('');
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState(null);

  const exportBackup = async () => {
    setBusy(true);
    setMessage(null);
    try {
      const { backup, code } = await researchFiles.exportKeyBackup();
      const url = URL.createObjectURL(new Blob([JSON.stringify(backup)], { type: 'application/json' }));
      const link = document.createElement('a');
      link.href = url;
      link.download = 'cloudvault-key-backup.json';
      document.body.appendChild(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 30_000);
      setRecoveryCode(code);
    } catch (error) {
      setMessage({ text: error.message, error: true });
    } finally {
      setBusy(false);
    }
  };

  const restore = async event => {
    event.preventDefault();
    const form = event.currentTarget;
    const input = new FormData(form);
    const passwordField = form.elements.namedItem('password');
    const codeField = form.elements.namedItem('code');
    const backup = input.get('backup');
    setBusy(true);
    setMessage(null);
    try {
      if (!backup?.size || backup.size > 8192) throw new Error('Choose a CloudVault JSON backup file.');
      let contents;
      try {
        contents = JSON.parse(await backup.text());
      } catch {
        throw new Error('Choose a valid CloudVault JSON backup file.');
      }
      await researchFiles.restoreKeyBackup(contents, input.get('code'), input.get('password'));
      form.reset();
      setMessage({ text: 'Browser keys restored. You can now open your encrypted files.' });
    } catch (error) {
      setMessage({ text: error.response?.data?.error || error.message, error: true });
    } finally {
      passwordField.value = '';
      codeField.value = '';
      setBusy(false);
    }
  };

  return (
    <section className="settings-section">
      <h3><KeyRound size={15} strokeWidth={1.6} /> Key Recovery</h3>
      <p>Save a backup so you can open your files on another browser. Keep the recovery code separate.</p>
      <div style={{ margin: '0.75rem 0' }}>
        <button className="btn-secondary" type="button" disabled={busy} onClick={exportBackup}>
          Download encrypted key backup
        </button>
      </div>
      {recoveryCode && (
        <div style={{ marginBottom: '1rem', overflowWrap: 'anywhere' }}>
          <p>Save the recovery code for this backup.</p>
          <code aria-label="Recovery code">{recoveryCode}</code>
          <div>
            <button className="btn-secondary" type="button" onClick={() => setRecoveryCode('')}>Hide code</button>
          </div>
        </div>
      )}
      <form onSubmit={restore}>
        <label className="settings-row">
          <span className="settings-row-label">Backup file</span>
          <input required type="file" name="backup" accept=".json,application/json" disabled={busy} />
        </label>
        <label className="settings-row">
          <span className="settings-row-label">Recovery code</span>
          <input required className="share-input" name="code" type="password" autoComplete="off" disabled={busy} />
        </label>
        <label className="settings-row">
          <span className="settings-row-label">Account password</span>
          <input required className="share-input" name="password" type="password" autoComplete="current-password" disabled={busy} />
        </label>
        <button type="submit" className="btn-secondary" disabled={busy}>Restore browser keys</button>
      </form>
      {message && <p role={message.error ? 'alert' : 'status'}>{message.text}</p>}
    </section>
  );
}
