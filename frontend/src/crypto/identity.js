import { argon2idAsync } from '@noble/hashes/argon2.js';
import { concatBytes, decodeBase64, encodeBase64, encodeHex, encodeTuple, sha256 } from './encoding.js';

const VAULT_STORE = 'identities';
const PIN_STORE = 'pins';
const X25519 = { name: 'X25519' };
const ED25519 = { name: 'Ed25519' };
// RFC 9106 section 7.4, the recommendation for memory-constrained environments.
const KDF = { m: 65536, t: 3, p: 4, dkLen: 32 };

let databasePromise;
let activeIdentity;
let unlockGeneration = 0;

function openDatabase() {
  if (!databasePromise) {
    databasePromise = new Promise((resolve, reject) => {
      if (!globalThis.indexedDB) throw new Error('Client encryption needs browser storage.');
      const request = indexedDB.open('CloudVaultE2ee', 1);
      request.onupgradeneeded = () => {
        request.result.createObjectStore(VAULT_STORE);
        request.result.createObjectStore(PIN_STORE);
      };
      request.onerror = () => reject(request.error);
      request.onblocked = () => reject(new Error('Close other CloudVault tabs to open your key vault.'));
      request.onsuccess = () => {
        const database = request.result;
        database.onversionchange = () => {
          database.close();
          databasePromise = undefined;
        };
        resolve(database);
      };
    }).catch(error => {
      databasePromise = undefined;
      throw error;
    });
  }
  return databasePromise;
}

async function read(store, username) {
  const database = await openDatabase();
  return new Promise((resolve, reject) => {
    const request = database.transaction(store).objectStore(store).get(username);
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

async function addIfAbsent(store, username, value) {
  const database = await openDatabase();
  const added = await new Promise((resolve, reject) => {
    const transaction = database.transaction(store, 'readwrite');
    transaction.objectStore(store).add(value, username);
    transaction.oncomplete = () => resolve(true);
    transaction.onabort = () => {
      if (transaction.error?.name === 'ConstraintError') resolve(false);
      else reject(transaction.error ?? new Error('The browser could not save CloudVault keys.'));
    };
  });
  return added ? value : read(store, username);
}

function requireUsername(username) {
  if (typeof username !== 'string' || !username.trim() || username.length > 50) {
    throw new Error('Invalid CloudVault identity.');
  }
}

async function vaultKey(password, salt) {
  const secret = new TextEncoder().encode(password);
  let keyBytes;
  try {
    keyBytes = await argon2idAsync(secret, salt, KDF);
    return await crypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['encrypt', 'decrypt']);
  } finally {
    secret.fill(0);
    keyBytes?.fill(0);
  }
}

function vaultCipher(username, nonce) {
  return { name: 'AES-GCM', iv: nonce, additionalData: encodeTuple(['CloudVault identity v1', username]) };
}

async function newVault(username, password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const [encryption, signing, key] = await Promise.all([
    crypto.subtle.generateKey(X25519, true, ['deriveBits']),
    crypto.subtle.generateKey(ED25519, true, ['sign', 'verify']),
    vaultKey(password, salt),
  ]);
  const [encryptionKey, signingKey, pkcs8Encryption, pkcs8Signing] = await Promise.all([
    crypto.subtle.exportKey('raw', encryption.publicKey),
    crypto.subtle.exportKey('raw', signing.publicKey),
    crypto.subtle.exportKey('pkcs8', encryption.privateKey),
    crypto.subtle.exportKey('pkcs8', signing.privateKey),
  ]);
  const lengths = new Uint8Array(4);
  const lengthView = new DataView(lengths.buffer);
  lengthView.setUint16(0, pkcs8Encryption.byteLength);
  lengthView.setUint16(2, pkcs8Signing.byteLength);
  const payload = concatBytes(lengths, encryptionKey, signingKey, pkcs8Encryption, pkcs8Signing);
  try {
    const wrapped = await crypto.subtle.encrypt(vaultCipher(username, nonce), key, payload);
    return { vault: { salt, nonce, wrapped }, key };
  } finally {
    payload.fill(0);
    new Uint8Array(pkcs8Encryption).fill(0);
    new Uint8Array(pkcs8Signing).fill(0);
  }
}

async function openVault(username, password, vault, derivedKey) {
  let payload;
  try {
    const key = derivedKey ?? await vaultKey(password, vault.salt);
    payload = new Uint8Array(await crypto.subtle.decrypt(vaultCipher(username, vault.nonce), key, vault.wrapped));
    const lengthView = new DataView(payload.buffer);
    const encryptionEnd = 68 + lengthView.getUint16(0);
    if (payload.length !== encryptionEnd + lengthView.getUint16(2)) throw new Error('Invalid key lengths.');

    const publicEncryption = payload.subarray(4, 36);
    const publicSigning = payload.subarray(36, 68);
    const [publicKey, privateKey, signingPrivateKey] = await Promise.all([
      crypto.subtle.importKey('raw', publicEncryption, X25519, true, []),
      crypto.subtle.importKey('pkcs8', payload.subarray(68, encryptionEnd), X25519, false, ['deriveBits']),
      crypto.subtle.importKey('pkcs8', payload.subarray(encryptionEnd), ED25519, false, ['sign']),
    ]);
    return Object.freeze({
      username,
      encryptionKey: encodeBase64(publicEncryption),
      signingKey: encodeBase64(publicSigning),
      encryptionKeyPair: Object.freeze({ publicKey, privateKey }),
      signingPrivateKey,
    });
  } catch {
    throw new Error('Could not unlock the browser key vault. Use the password that created it.');
  } finally {
    payload?.fill(0);
  }
}

export async function unlockIdentity(username, password, { create = true } = {}) {
  requireUsername(username);
  if (typeof password !== 'string' || !password) throw new Error('A password is required to unlock CloudVault keys.');
  const generation = ++unlockGeneration;
  activeIdentity = undefined;
  let vault = await read(VAULT_STORE, username);
  let derivedKey;
  if (!vault && create) {
    const candidate = await newVault(username, password);
    vault = await addIfAbsent(VAULT_STORE, username, candidate.vault);
    if (vault === candidate.vault) derivedKey = candidate.key;
  }
  if (!vault) return null;
  const identity = await openVault(username, password, vault, derivedKey);
  if (generation === unlockGeneration) activeIdentity = identity;
  return identity;
}

export function getIdentity(username) {
  return activeIdentity?.username === username ? activeIdentity : null;
}

export function lockIdentity() {
  unlockGeneration++;
  activeIdentity = undefined;
}

export async function verifyKeyPin(username, published, witnessed) {
  requireUsername(username);
  if (!published || !witnessed || published.encryptionKey !== witnessed.encryptionKey ||
      published.signingKey !== witnessed.signingKey) {
    throw new Error('The published identity does not match the independent key directory.');
  }
  const publicEncryption = decodeBase64(witnessed.encryptionKey, 32);
  const publicSigning = decodeBase64(witnessed.signingKey, 32);
  const fingerprint = encodeHex(await sha256(concatBytes(
    encodeTuple(['CloudVault identity fingerprint v1', username]), publicEncryption, publicSigning,
  )));
  const saved = await read(PIN_STORE, username) ?? await addIfAbsent(PIN_STORE, username, fingerprint);
  if (saved !== fingerprint) throw new Error('The CloudVault identity fingerprint changed.');
  return Object.freeze({ username, encryptionKey: published.encryptionKey, signingKey: published.signingKey, fingerprint });
}
