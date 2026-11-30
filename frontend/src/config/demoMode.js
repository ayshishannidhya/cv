/**
 * Isolated Frontend Demo Mode Module
 *
 * Controlled strictly by VITE_DEMO_MODE=true in local environment config.
 * Intended ONLY for local development and UI demonstration when the backend
 * is unavailable. Easy to remove without touching backend integrations.
 */

export const isDemoModeEnabled = () =>
  import.meta.env.VITE_DEMO_MODE === 'true';

export const DEMO_SESSION_KEY = 'cloudvault_demo_session';
export const DEMO_FILES_KEY = 'cloudvault_demo_files';

export const INITIAL_DEMO_MY_FILES = [
  {
    fileId: 'demo-file-1',
    originalFilename: 'Q4-Security-Architecture.pdf',
    contentType: 'application/pdf',
    fileSize: 2845120,
    uploadedAt: new Date(Date.now() - 1000 * 60 * 60 * 3).toISOString(),
    owner: true,
    ownerUsername: 'Demo User',
    sharedWith: [
      { userId: 'demo-u2', username: 'alex.chen', email: 'alex.chen@example.local' },
      { userId: 'demo-u3', username: 'maya.patel', email: 'maya.patel@example.local' },
    ],
    isDemo: true,
  },
  {
    fileId: 'demo-file-2',
    originalFilename: 'infrastructure-keys-backup.zip',
    contentType: 'application/zip',
    fileSize: 14520800,
    uploadedAt: new Date(Date.now() - 1000 * 60 * 60 * 26).toISOString(),
    owner: true,
    ownerUsername: 'Demo User',
    sharedWith: [],
    isDemo: true,
  },
  {
    fileId: 'demo-file-3',
    originalFilename: 'product-roadmap-2026.docx',
    contentType: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    fileSize: 894210,
    uploadedAt: new Date(Date.now() - 1000 * 60 * 60 * 72).toISOString(),
    owner: true,
    ownerUsername: 'Demo User',
    sharedWith: [
      { userId: 'demo-u2', username: 'alex.chen', email: 'alex.chen@example.local' },
    ],
    isDemo: true,
  },
  {
    fileId: 'demo-file-4',
    originalFilename: 'vault-topology-diagram.png',
    contentType: 'image/png',
    fileSize: 4120500,
    uploadedAt: new Date(Date.now() - 1000 * 60 * 60 * 120).toISOString(),
    owner: true,
    ownerUsername: 'Demo User',
    sharedWith: [],
    isDemo: true,
  },
  {
    fileId: 'demo-file-5',
    originalFilename: 'audit-compliance-log.txt',
    contentType: 'text/plain',
    fileSize: 128400,
    uploadedAt: new Date(Date.now() - 1000 * 60 * 60 * 192).toISOString(),
    owner: true,
    ownerUsername: 'Demo User',
    sharedWith: [],
    isDemo: true,
  },
];

export const INITIAL_DEMO_SHARED_FILES = [
  {
    fileId: 'demo-shared-1',
    originalFilename: 'Zero-Trust-Spec-v2.pdf',
    contentType: 'application/pdf',
    fileSize: 3420100,
    uploadedAt: new Date(Date.now() - 1000 * 60 * 60 * 14).toISOString(),
    owner: false,
    ownerUsername: 'alex.chen',
    isDemo: true,
  },
  {
    fileId: 'demo-shared-2',
    originalFilename: 'incident-response-runbook.md',
    contentType: 'text/plain',
    fileSize: 54200,
    uploadedAt: new Date(Date.now() - 1000 * 60 * 60 * 48).toISOString(),
    owner: false,
    ownerUsername: 'maya.patel',
    isDemo: true,
  },
];

export function createDemoUserSession(usernameInput) {
  const cleanName = (usernameInput || '').trim() || 'demo.presenter';
  return {
    user: {
      username: cleanName,
      userId: 'demo-local-01',
      isDemo: true,
    },
    token: 'demo-local-session-token',
  };
}

export function loadDemoFiles() {
  try {
    const raw = sessionStorage.getItem(DEMO_FILES_KEY);
    if (raw) return JSON.parse(raw);
  } catch {
    // ignore storage errors
  }
  return {
    myFiles: INITIAL_DEMO_MY_FILES,
    sharedFiles: INITIAL_DEMO_SHARED_FILES,
  };
}

export function saveDemoFiles(data) {
  try {
    sessionStorage.setItem(DEMO_FILES_KEY, JSON.stringify(data));
  } catch {
    // ignore storage errors
  }
}
