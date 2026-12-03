import {
  deletionDigest,
  decryptChunk,
  decryptVersion,
  encryptVersion,
  getIdentity,
  grantEnvelope,
  lockIdentity,
  openEnvelope,
  signDeletion,
  unlockIdentity,
  verifyChunkProof,
  verifyDescriptor,
  verifyKeyPin,
} from '../crypto/clientCrypto';
import { verifyEnrollment } from '../crypto/keyTransparency';
import { exportRecoveryBackup, restoreRecoveryBackup } from '../crypto/identity';
import { restoreLocalSession } from './localSession';
import { defaultRecipientPermissions } from '../utils/filePermissions';

const witnessOrigin = import.meta.env.VITE_CLOUDVAULT_WITNESS_URL;
const fileUidPattern = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/;

function getWitnessOrigin() {
  if (!witnessOrigin) {
    throw new Error('Client-encrypted files require the CloudVault witness to be configured.');
  }
  const url = new URL(witnessOrigin);
  const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
  if ((url.protocol !== 'https:' && !(url.protocol === 'http:' && loopback))
      || url.origin === window.location.origin
      || url.username || url.password || url.pathname !== '/' || url.search || url.hash) {
    throw new Error('The CloudVault witness must have its own configured HTTPS origin.');
  }
  return url.origin;
}

async function witnessGet(path) {
  const origin = getWitnessOrigin();
  let response;
  try {
    response = await fetch(origin + path, {
      cache: 'no-store',
      credentials: 'omit',
      redirect: 'error',
      signal: AbortSignal.timeout(10_000),
    });
  } catch {
    throw new Error('Cannot reach the CloudVault witness. Try again when it is available.');
  }
  if (response.status === 404) return null;
  if (!response.ok) throw new Error('The CloudVault witness could not confirm the request.');
  return response.json();
}

function encodedUser(username) {
  return encodeURIComponent(username);
}

function publicKeys(identity) {
  return { encryptionKey: identity.encryptionKey, signingKey: identity.signingKey };
}

function sameKeys(left, right) {
  return left?.encryptionKey === right.encryptionKey && left?.signingKey === right.signingKey;
}

function activeIdentity() {
  const session = restoreLocalSession();
  const identity = session && getIdentity(session.user.username);
  if (!identity) {
    throw new Error('Sign in again on the browser profile that holds your encryption keys.');
  }
  return identity;
}

function signedInUsername() {
  const username = restoreLocalSession()?.user?.username;
  if (!username) throw new Error('Sign in to your CloudVault account first.');
  return username;
}

function requireCurrentIdentity(identity) {
  if (activeIdentity() !== identity) {
    throw new Error('Your session changed. Try the operation again after signing in.');
  }
}

function putVersion(api, path, { ciphertext, descriptor }) {
  const data = new FormData();
  data.append('ciphertext', ciphertext, 'ciphertext.bin');
  data.append('descriptor', JSON.stringify(descriptor));
  return api.post(path, data);
}

function asWorkspaceFile({ manifest, createdAt, updatedAt, sharedWithMe, shareCount, permissions }) {
  return {
    fileId: manifest.fileUid,
    originalFilename: manifest.originalName,
    contentType: manifest.contentType,
    fileSize: manifest.plaintextSize,
    uploadedAt: createdAt,
    updatedAt,
    owner: !sharedWithMe,
    ownerUsername: manifest.owner,
    sharedCount: shareCount,
    permissions,
    integrityStatus: 'CLIENT_ENCRYPTED',
    clientEncrypted: true,
  };
}

function requireHead(head, descriptor, digest) {
  if (!head || head.deleted || head.version !== descriptor.manifest.version
      || head.previous !== descriptor.manifest.previous || head.digest !== digest) {
    throw new Error('The file version does not match the latest checkpoint. Download blocked.');
  }
}

export function createResearchFiles(api, verifyPassword) {
  async function checkedKeys(username) {
    const expected = await witnessGet('/keys/' + encodedUser(username));
    if (!expected) {
      throw new Error(`${username} must sign in to CloudVault before receiving client-encrypted files.`);
    }
    const { data: published } = await api.get('/e2ee/keys', { params: { username } });
    if (!sameKeys(published, expected)) {
      throw new Error('The published identity does not match the independent key directory.');
    }
    await verifyEnrollment(username, expected, witnessGet, getWitnessOrigin());
    return verifyKeyPin(username, published, expected);
  }

  async function prepareIdentity(username, password) {
    if (!witnessOrigin) return;
    lockIdentity();
    try {
      const enrolledKeys = await witnessGet('/keys/' + encodedUser(username));
      const identity = await unlockIdentity(username, password, { create: !enrolledKeys });
      if (!identity) {
        throw new Error('This account’s key vault is on its original browser profile.');
      }
      requireCurrentIdentity(identity);
      const keys = publicKeys(identity);
      if (enrolledKeys) {
        if (!sameKeys(keys, enrolledKeys)) throw new Error('The browser key vault does not match the enrolled identity.');
      } else {
        await api.post('/e2ee/keys/me', keys);
      }
      await verifyKeyPin(username, keys, await checkedKeys(username));
    } catch (error) {
      lockIdentity();
      throw error;
    }
  }

  async function currentFile(fileId) {
    if (typeof fileId !== 'string' || !fileUidPattern.test(fileId)) throw new Error('Invalid file identifier.');
    const path = '/e2ee/files/' + fileId;
    const [response, head] = await Promise.all([
      api.get(path),
      witnessGet('/heads/' + fileId),
    ]);
    const descriptor = response.data;
    if (descriptor?.manifest?.fileUid !== fileId) throw new Error('Invalid file descriptor.');
    const ownerKeys = await checkedKeys(descriptor.manifest.owner);
    const digest = await verifyDescriptor(descriptor, ownerKeys, head);
    requireHead(head, descriptor, digest);
    return { path, descriptor, ownerKeys, digest, head };
  }

  async function fetchPlaintext(fileId, identity) {
    const current = await currentFile(fileId);
    const { path, descriptor, ownerKeys, digest, head } = current;
    const { data: ciphertext } = await api.get(path + '/content', {
      responseType: 'blob',
      params: { version: descriptor.manifest.version },
    });
    if (!(ciphertext instanceof Blob)) throw new Error('The server did not return ciphertext.');
    const { plaintext, fileKey } = await decryptVersion(ciphertext, descriptor, identity, ownerKeys, head, checkedKeys);
    fileKey.fill(0);
    requireHead(await witnessGet('/heads/' + fileId), descriptor, digest);
    requireCurrentIdentity(identity);
    return { ...current, plaintext };
  }

  async function fetchChunk(fileId, index) {
    if (!Number.isSafeInteger(index) || index < 0) throw new Error('Invalid file chunk index.');
    const current = await currentFile(fileId);
    const { path, descriptor } = current;
    const { data } = await api.get(path + '/chunks/' + index, {
      params: { version: descriptor.manifest.version },
    });
    if (data?.index !== index) throw new Error('The server returned the wrong file chunk.');
    return { ...current, chunk: data };
  }

  async function users(path) {
    const { data } = await api.get(path + '/share-details');
    if (!Array.isArray(data) || data.some((recipient) => typeof recipient?.username !== 'string')) {
      throw new Error('The server returned an invalid access list.');
    }
    return data;
  }

  async function rotateAccess(fileId, username, permissions) {
    const identity = activeIdentity();
    const { path, plaintext, descriptor, digest } = await fetchPlaintext(fileId, identity);
    const { manifest } = descriptor;
    if (manifest.owner !== identity.username) throw new Error('Only the owner can change existing access.');
    const recipients = await users(path);
    if (!recipients.some((user) => user.username === username)) {
      throw new Error('This recipient no longer has access.');
    }
    const survivors = recipients.filter((user) => user.delegatedBy !== username
      && (user.username !== username || permissions));
    const recipientKeys = await Promise.all([
      checkedKeys(identity.username),
      ...survivors.map(async (user) => ({
        ...await checkedKeys(user.username),
        grantOptions: {
          permissions: user.username === username ? permissions : user.permissions ?? defaultRecipientPermissions,
          delegatedBy: user.delegatedBy ?? null,
        },
      })),
    ]);
    const next = await encryptVersion(plaintext, identity, {
      fileUid: fileId,
      version: manifest.version + 1,
      previous: digest,
      originalName: manifest.originalName,
      contentType: manifest.contentType,
    }, recipientKeys);
    next.fileKey.fill(0);
    if (permissions) next.descriptor.permissionChangeUsername = username;
    else next.descriptor.revokedUsername = username;
    requireCurrentIdentity(identity);
    await putVersion(api, path + '/rotate', next);
    requireHead(await witnessGet('/heads/' + fileId), next.descriptor, next.digest);
  }

  return {
    prepareIdentity,
    exportKeyBackup() {
      return exportRecoveryBackup(signedInUsername());
    },
    async restoreKeyBackup(backup, code, password) {
      const username = signedInUsername();
      if (backup?.username !== username) throw new Error('Choose a backup for the signed-in account.');
      await verifyPassword(password);
      const witnessed = await checkedKeys(username);
      await restoreRecoveryBackup(username, password, backup, code, witnessed, () => {
        if (signedInUsername() !== username) throw new Error('Your session changed during recovery.');
      });
    },
    async list() {
      const { data } = await api.get('/e2ee/files');
      if (!Array.isArray(data)) throw new Error('The server returned an invalid encrypted file list.');
      return data.map(asWorkspaceFile);
    },
    async upload(file) {
      const identity = activeIdentity();
      const ownKeys = await checkedKeys(identity.username);
      const encrypted = await encryptVersion(file, identity, {}, [ownKeys]);
      encrypted.fileKey.fill(0);
      requireCurrentIdentity(identity);
      await putVersion(api, '/e2ee/files', encrypted);
      const { manifest } = encrypted.descriptor;
      requireHead(await witnessGet('/heads/' + manifest.fileUid), encrypted.descriptor, encrypted.digest);
      return { data: { filename: manifest.originalName, fileId: manifest.fileUid } };
    },
    async download(fileId) {
      const { plaintext, descriptor } = await fetchPlaintext(fileId, activeIdentity());
      return { plaintext, filename: descriptor.manifest.originalName };
    },
    async verifyFirstChunk(fileId) {
      const { descriptor, digest, chunk } = await fetchChunk(fileId, 0);
      const { manifest } = descriptor;
      await verifyChunkProof(manifest, 0, chunk.chunk, chunk.proof);
      requireHead(await witnessGet('/heads/' + fileId), descriptor, digest);
      return { root: manifest.root, version: manifest.version };
    },
    async downloadChunk(fileId, index) {
      const identity = activeIdentity();
      const { descriptor, ownerKeys, digest, head, chunk } = await fetchChunk(fileId, index);
      const { fileKey } = await openEnvelope(descriptor, identity, ownerKeys, head, checkedKeys);
      let plaintext;
      try {
        plaintext = await decryptChunk(chunk.chunk, descriptor.manifest, index, fileKey, chunk.proof);
      } finally {
        fileKey.fill(0);
      }
      requireHead(await witnessGet('/heads/' + fileId), descriptor, digest);
      requireCurrentIdentity(identity);
      return plaintext;
    },
    async deleteFile(fileId) {
      const identity = activeIdentity();
      const { path, descriptor, digest } = await currentFile(fileId);
      const deletion = await signDeletion(descriptor.manifest, digest, identity,
        descriptor.permissions?.deleteForEveryone === true);
      const expected = await deletionDigest(fileId, deletion);
      requireCurrentIdentity(identity);
      await api.delete(path, { data: deletion });
      const head = await witnessGet('/heads/' + fileId);
      if (!head?.deleted || head.version !== descriptor.manifest.version + 1
          || head.previous !== digest || head.digest !== expected) {
        throw new Error('The CloudVault witness could not confirm the deletion.');
      }
    },
    async shareFile(fileId, username, permissions = defaultRecipientPermissions) {
      const identity = activeIdentity();
      const [current, recipient] = await Promise.all([currentFile(fileId), checkedKeys(username)]);
      const { path, descriptor, ownerKeys, digest, head } = current;
      const owner = descriptor.manifest.owner === identity.username;
      if (!owner && descriptor.permissions?.reshare !== true) throw new Error('Your access does not allow resharing.');
      const { fileKey } = await openEnvelope(descriptor, identity, ownerKeys, head, checkedKeys);
      let grant;
      try {
        grant = await grantEnvelope(descriptor.manifest, digest, fileKey, identity, recipient, {
          delegatedBy: owner ? null : identity.username,
          permissions: owner ? permissions : {
            download: permissions.download && descriptor.permissions.download,
            reshare: false,
            deleteForEveryone: false,
          },
        });
      } finally {
        fileKey.fill(0);
      }
      requireCurrentIdentity(identity);
      await api.post(path + '/shares', grant);
    },
    async revokeAccess(fileId, username) {
      await rotateAccess(fileId, username);
    },
    async updatePermissions(fileId, username, permissions) {
      await rotateAccess(fileId, username, permissions);
    },
    async getSharedUsers(fileId) {
      const { path, descriptor } = await currentFile(fileId);
      return { data: await users(path), permissions: descriptor.permissions };
    },
  };
}
