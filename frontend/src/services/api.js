import axios from 'axios';
import { clearLocalSession, getLocalToken } from './localSession';
import { createResearchFiles } from './researchFiles';

const API = axios.create({
  baseURL: '/api',
  timeout: 120000,
});

// Attach JWT token to every request
API.interceptors.request.use((config) => {
  const token = getLocalToken();
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

// Handle 401 responses (expired/invalid token)
API.interceptors.response.use(
  (response) => response,
  (error) => {
    const token = getLocalToken();
    const requestAuthorization = error.config?.headers?.get?.('Authorization');
    if (error.response?.status === 401 && token && requestAuthorization === 'Bearer ' + token) {
      clearLocalSession();
      window.location.href = '/login';
    }
    return Promise.reject(error);
  }
);

// ==========================================
// Auth API
// ==========================================

export const authAPI = {
  register: (data) => API.post('/auth/register', data),
  login: (data) => API.post('/auth/login', data),
};

export const researchFiles = createResearchFiles(API);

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
  shareFile: (fileId, recipientUsername) =>
    typeof fileId === 'string' ? researchFiles.shareFile(fileId, recipientUsername)
      : API.post('/share', { fileId, recipientUsername }),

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
