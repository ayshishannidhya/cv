import axios from 'axios';
import { clearLocalSession, restoreLocalSession } from './localSession';
import { createResearchFiles } from './researchFiles';

const API = axios.create({
  baseURL: '/api',
  timeout: 120000,
  withCredentials: true,
});

let csrfChallenge;

function csrfToken() {
  if (!csrfChallenge) {
    const pending = API.get('/auth/csrf').then(({ data }) => data);
    csrfChallenge = pending;
    pending.catch(() => {
      if (csrfChallenge === pending) csrfChallenge = undefined;
    });
  }
  return csrfChallenge;
}

API.interceptors.request.use(async (config) => {
  if (['post', 'put', 'patch', 'delete'].includes(config.method)) {
    const { headerName, token } = await csrfToken();
    config.headers.set(headerName, token);
  }
  return config;
});

API.interceptors.response.use(
  (response) => response,
  (error) => {
    const config = error.config;
    if (error.response?.data?.code === 'csrf_invalid' && config && !config.cloudVaultCsrfRetry) {
      csrfChallenge = undefined;
      return API.request({ ...config, cloudVaultCsrfRetry: true });
    }
    if (error.response?.status === 401 && restoreLocalSession() && !config?.url?.startsWith('/auth/')) {
      clearLocalSession();
      window.location.href = '/login';
    }
    return Promise.reject(error);
  }
);

async function changeBrowserSession(path, payload) {
  try {
    return await API.post(path, payload);
  } finally {
    csrfChallenge = undefined;
  }
}

// ==========================================
// Auth API
// ==========================================

export const authAPI = {
  register: (data) => changeBrowserSession('/auth/session/register', data),
  login: (data) => changeBrowserSession('/auth/session/login', data),
  logout: () => changeBrowserSession('/auth/session/logout'),
  session: () => API.get('/auth/session'),
  verifyPassword: (password) => API.post('/auth/session/verify-password', { password }),
};

export const researchFiles = createResearchFiles(API, authAPI.verifyPassword);

// ==========================================
// File API
// ==========================================

export const fileAPI = {
  upload: (file) => researchFiles.upload(file),

  getMyFiles: () => API.get('/files/my-files'),

  getSharedWithMe: () => API.get('/files/shared-with-me'),

  verifyIntegrity: (fileId) => API.get(`/files/${fileId}/integrity`),

  download: (fileId) =>
    API.get(`/files/download/${fileId}/content`, {
      responseType: 'arraybuffer',
    }),

  deleteFile: (fileId) => typeof fileId === 'string'
    ? researchFiles.deleteFile(fileId)
    : API.delete(`/files/${fileId}`),
};

// ==========================================
// Share API
// ==========================================

export const shareAPI = {
  shareFile: (fileId, recipientUsername, permissions) =>
    typeof fileId === 'string' ? researchFiles.shareFile(fileId, recipientUsername, permissions)
      : API.post('/share', { fileId, recipientUsername }),

  updatePermissions: (fileId, recipientUsername, permissions) =>
    researchFiles.updatePermissions(fileId, recipientUsername, permissions),

  revokeAccess: (fileId, recipientUsername) =>
    typeof fileId === 'string' ? researchFiles.revokeAccess(fileId, recipientUsername)
      : API.delete('/share', { data: { fileId, recipientUsername } }),

  getSharedUsers: (fileId) => typeof fileId === 'string'
    ? researchFiles.getSharedUsers(fileId)
    : API.get(`/share/${fileId}/users`),
};

export const auditAPI = {
  getEvents: (page, size, signal) => API.get('/audit', { params: { page, size }, signal }),
};

export default API;
