import { Aes256Gcm, CipherSuite, DhkemX25519HkdfSha256, HkdfSha256 } from '@hpke/core';
import { concatBytes, decodeBase64, decodeHash, encodeBase64, encodeHex, encodeTuple, isHash, sha256 } from './encoding.js';

export { getIdentity, lockIdentity, unlockIdentity, verifyKeyPin } from './identity.js';

const hpke = new CipherSuite({ kem: new DhkemX25519HkdfSha256(), kdf: new HkdfSha256(), aead: new Aes256Gcm() });
const leafPrefix = Uint8Array.of(0);
const parentPrefix = Uint8Array.of(1);
const ed25519 = { name: 'Ed25519' };
const fileChunkSize = 1024 * 1024;
const maxPlaintextSize = 50 * fileChunkSize;
const maxVersion = 0x7fffffff;
const gcmTagBytes = 16;
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

function validText(value, maxLength) {
  if (typeof value !== 'string' || !value.trim() || value.length > maxLength) return false;
  for (const character of value) {
    const codePoint = character.codePointAt(0);
    if (codePoint < 32 || (codePoint >= 127 && codePoint <= 159) ||
        (codePoint >= 0xd800 && codePoint <= 0xdfff)) return false;
  }
  return true;
}

function chunkCount(manifest) {
  return Math.max(1, Math.ceil(manifest.plaintextSize / manifest.chunkSize));
}

function chunkLength(manifest, index) {
  return Math.min(manifest.chunkSize, Math.max(0, manifest.plaintextSize - index * manifest.chunkSize));
}

function validateManifest(manifest) {
  if (!manifest || typeof manifest.fileUid !== 'string' || !uuid.test(manifest.fileUid) ||
      !Number.isInteger(manifest.version) || manifest.version < 1 || manifest.version > maxVersion ||
      (manifest.version === 1 ? manifest.previous !== '' : !isHash(manifest.previous)) ||
      !validText(manifest.owner, 50) || !validText(manifest.originalName, 255) || !validText(manifest.contentType, 255) ||
      !Number.isSafeInteger(manifest.plaintextSize) || manifest.plaintextSize < 0 || manifest.plaintextSize > maxPlaintextSize ||
      manifest.chunkSize !== fileChunkSize || !isHash(manifest.root)) {
    throw new Error('Invalid CloudVault encrypted file manifest.');
  }
  decodeBase64(manifest.nonce, 8);
}

function manifestBytes(manifest) {
  const { fileUid, version, previous, owner, originalName, contentType, plaintextSize, chunkSize, nonce, root } = manifest;
  return encodeTuple(['CloudVault E2EE v1', fileUid, version, previous, owner, originalName, contentType,
    plaintextSize, chunkSize, nonce, root]);
}

function envelopeInfo(manifest, digest, username) {
  return encodeTuple(['CloudVault E2EE envelope v1', manifest.fileUid, manifest.version, digest, username]);
}

function grantBytes(manifest, digest, { username, enc, ciphertext, issuer, delegatedBy, permissions }) {
  if (permissions != null) {
    return encodeTuple(['CloudVault E2EE grant v2', manifest.fileUid, manifest.version, digest, username,
      enc, ciphertext, issuer, delegatedBy ?? null, permissions.download, permissions.reshare,
      permissions.deleteForEveryone]);
  }
  return encodeTuple(['CloudVault E2EE grant v1', manifest.fileUid, manifest.version, digest, username, enc, ciphertext]);
}

function validPermissions(permissions) {
  return [permissions?.download, permissions?.reshare, permissions?.deleteForEveryone]
    .every(value => typeof value === 'boolean');
}

async function sign(identity, bytes) {
  return encodeBase64(await crypto.subtle.sign(ed25519, identity.signingPrivateKey, bytes));
}

async function ownerVerifier(ownerKeys, owner) {
  if (!ownerKeys || (ownerKeys.username !== undefined && ownerKeys.username !== owner)) {
    throw new Error('The file owner identity is unavailable.');
  }
  return crypto.subtle.importKey('raw', decodeBase64(ownerKeys.signingKey, 32), ed25519, false, ['verify']);
}

function gcmChunk(manifest, index) {
  const nonce = new Uint8Array(12);
  nonce.set(decodeBase64(manifest.nonce, 8));
  new DataView(nonce.buffer).setUint32(8, index);
  const additionalData = encodeTuple(['CloudVault E2EE chunk v1', manifest.fileUid, manifest.version, index]);
  return { name: 'AES-GCM', iv: nonce, additionalData, tagLength: 128 };
}

function leafHash(bytes) {
  return sha256(concatBytes(leafPrefix, bytes));
}

function nodeHash(left, right) {
  return sha256(concatBytes(parentPrefix, left, right));
}

// Keep one pending subtree per level. Odd unpaired subtrees are promoted.
class MerkleAccumulator {
  pending = [];

  async add(bytes) {
    let digest = await leafHash(bytes);
    let level = 0;
    while (this.pending[level]) {
      digest = await nodeHash(this.pending[level], digest);
      this.pending[level] = undefined;
      level++;
    }
    this.pending[level] = digest;
  }

  async root() {
    let digest;
    for (const node of this.pending) {
      if (node) digest = digest ? await nodeHash(node, digest) : node;
    }
    return encodeHex(digest);
  }
}

export async function grantEnvelope(manifest, digest, fileKey, signer, recipientKeys, options) {
  validateManifest(manifest);
  const owner = signer?.username === manifest.owner;
  if (!validText(signer?.username, 50) || !isHash(digest) || !validText(recipientKeys?.username, 50) ||
      !(fileKey instanceof Uint8Array) || fileKey.length !== 32) {
    throw new Error('Invalid CloudVault sharing request.');
  }
  if (!owner && (options?.delegatedBy !== signer.username ||
      options?.permissions?.reshare !== false || options?.permissions?.deleteForEveryone !== false)) {
    throw new Error('A delegated share cannot grant resharing or deletion.');
  }
  if (options && !validPermissions(options.permissions)) throw new Error('Invalid sharing permissions.');
  const username = recipientKeys.username;
  const recipientPublicKey = await hpke.kem.deserializePublicKey(decodeBase64(recipientKeys.encryptionKey, 32));
  const { enc, ct } = await hpke.seal({ recipientPublicKey, info: envelopeInfo(manifest, digest, username) }, fileKey);
  const envelope = { username, enc: encodeBase64(enc), ciphertext: encodeBase64(ct) };
  if (options) Object.assign(envelope, {
    issuer: signer.username,
    delegatedBy: options.delegatedBy ?? null,
    permissions: options.permissions,
  });
  return { ...envelope, signature: await sign(signer, grantBytes(manifest, digest, envelope)) };
}

export async function encryptVersion(file, ownerIdentity, versionInfo = {}, recipientPublicKeys = [ownerIdentity]) {
  if (file.size > maxPlaintextSize) throw new Error('Client-encrypted files are limited to 50 MiB.');
  const manifest = {
    fileUid: versionInfo.fileUid ?? crypto.randomUUID(),
    version: versionInfo.version ?? 1,
    previous: versionInfo.previous ?? '',
    owner: ownerIdentity?.username,
    originalName: versionInfo.originalName ?? file.name ?? 'file',
    contentType: versionInfo.contentType ?? (file.type || 'application/octet-stream'),
    plaintextSize: file.size,
    chunkSize: fileChunkSize,
    nonce: encodeBase64(crypto.getRandomValues(new Uint8Array(8))),
    root: '0'.repeat(64),
  };
  validateManifest(manifest);
  const recipientNames = new Set(recipientPublicKeys.map(keys => keys?.username));
  if (!recipientNames.has(manifest.owner) || recipientNames.has(undefined) ||
      recipientNames.size !== recipientPublicKeys.length) {
    throw new Error('The owner and each recipient must have exactly one encryption identity.');
  }
  const fileKey = crypto.getRandomValues(new Uint8Array(32));
  try {
    const aes = await crypto.subtle.importKey('raw', fileKey, 'AES-GCM', false, ['encrypt']);
    const chunks = [];
    const merkle = new MerkleAccumulator();
    for (let index = 0; index < chunkCount(manifest); index++) {
      const offset = index * manifest.chunkSize;
      const plaintext = new Uint8Array(await file.slice(offset, offset + chunkLength(manifest, index)).arrayBuffer());
      try {
        const encrypted = await crypto.subtle.encrypt(gcmChunk(manifest, index), aes, plaintext);
        await merkle.add(encrypted);
        chunks.push(encrypted);
      } finally {
        plaintext.fill(0);
      }
    }
    manifest.root = await merkle.root();
    const canonical = manifestBytes(manifest);
    const signature = await sign(ownerIdentity, canonical);
    const digest = encodeHex(await sha256(concatBytes(canonical, decodeBase64(signature, 64))));
    const envelopes = await Promise.all(recipientPublicKeys.map(keys =>
      grantEnvelope(manifest, digest, fileKey, ownerIdentity, keys, keys.grantOptions)));
    return {
      ciphertext: new Blob(chunks, { type: 'application/octet-stream' }),
      descriptor: { manifest, signature, envelopes },
      digest,
      fileKey,
    };
  } catch (error) {
    fileKey.fill(0);
    throw error;
  }
}

export async function verifyDescriptor(descriptor, ownerKeys, expectedHead) {
  const { manifest, signature } = descriptor ?? {};
  validateManifest(manifest);
  const canonical = manifestBytes(manifest);
  const rawSignature = decodeBase64(signature, 64);
  const publicKey = await ownerVerifier(ownerKeys, manifest.owner);
  if (!await crypto.subtle.verify(ed25519, publicKey, rawSignature, canonical)) {
    throw new Error('The file manifest signature is invalid.');
  }
  const digest = encodeHex(await sha256(concatBytes(canonical, rawSignature)));
  if (descriptor.digest !== undefined && descriptor.digest !== digest) throw new Error('The file manifest digest changed.');
  if (!expectedHead || expectedHead.deleted !== false || expectedHead.version !== manifest.version ||
      expectedHead.digest !== digest || expectedHead.previous !== manifest.previous) {
    throw new Error('The file version does not match the independent freshness record.');
  }
  return digest;
}

async function verifyGrantSignature(manifest, digest, envelope, signerKeys, username) {
  const publicKey = await ownerVerifier(signerKeys, username);
  if (!await crypto.subtle.verify(ed25519, publicKey, decodeBase64(envelope.signature, 64),
    grantBytes(manifest, digest, envelope))) {
    throw new Error('The encrypted key grant signature is invalid.');
  }
}

async function verifyEnvelope(manifest, digest, envelope, ownerKeys, parent, resolveKeys) {
  if (envelope.permissions == null) {
    if (envelope.issuer != null || envelope.delegatedBy != null) throw new Error('Invalid legacy key grant.');
    await verifyGrantSignature(manifest, digest, envelope, ownerKeys, manifest.owner);
    return;
  }
  if (!validPermissions(envelope.permissions) || !validText(envelope.issuer, 50)) {
    throw new Error('The recipient permissions are invalid.');
  }

  let signerKeys = ownerKeys;
  if (envelope.delegatedBy != null) {
    if (!parent || parent.username !== envelope.delegatedBy || parent.issuer !== manifest.owner ||
        parent.delegatedBy != null || !validPermissions(parent.permissions) ||
        !parent.permissions.reshare || envelope.permissions.reshare || envelope.permissions.deleteForEveryone ||
        (envelope.permissions.download && !parent.permissions.download) ||
        (envelope.issuer !== manifest.owner && envelope.issuer !== parent.username)) {
      throw new Error('The delegated key grant exceeds its owner authorization.');
    }
    await verifyGrantSignature(manifest, digest, parent, ownerKeys, manifest.owner);
    if (envelope.issuer !== manifest.owner) signerKeys = await resolveKeys?.(envelope.issuer);
  } else if (envelope.issuer !== manifest.owner) {
    throw new Error('The key grant has no matching owner authorization.');
  }
  await verifyGrantSignature(manifest, digest, envelope, signerKeys, envelope.issuer);
}

export async function openEnvelope(descriptor, identity, ownerKeys, expectedHead, resolveKeys) {
  const digest = await verifyDescriptor(descriptor, ownerKeys, expectedHead);
  const { manifest } = descriptor;
  const envelope = descriptor.envelope ?? descriptor.envelopes?.find(item => item.username === identity?.username);
  if (!envelope || !identity || envelope.username !== identity.username) {
    throw new Error('No encrypted key is available for this browser identity.');
  }
  await verifyEnvelope(manifest, digest, envelope, ownerKeys, descriptor.grantParent, resolveKeys);
  try {
    const fileKey = new Uint8Array(await hpke.open({
      recipientKey: identity.encryptionKeyPair,
      enc: decodeBase64(envelope.enc, 32),
      info: envelopeInfo(manifest, digest, identity.username),
    }, decodeBase64(envelope.ciphertext, 48)));
    if (fileKey.length !== 32) {
      fileKey.fill(0);
      throw new Error('Invalid file key size.');
    }
    return { fileKey, digest };
  } catch {
    throw new Error('The encrypted key could not be opened by this browser identity.');
  }
}

export async function decryptVersion(ciphertext, descriptor, identity, ownerKeys, expectedHead, resolveKeys) {
  const { fileKey, digest } = await openEnvelope(descriptor, identity, ownerKeys, expectedHead, resolveKeys);
  const { manifest } = descriptor;
  const count = chunkCount(manifest);
  const plaintextChunks = [];
  try {
    if (ciphertext.size !== manifest.plaintextSize + count * gcmTagBytes) {
      throw new Error('The encrypted file has the wrong length.');
    }
    const aes = await crypto.subtle.importKey('raw', fileKey, 'AES-GCM', false, ['decrypt']);
    const merkle = new MerkleAccumulator();
    for (let index = 0; index < count; index++) {
      const offset = index * (manifest.chunkSize + gcmTagBytes);
      const chunk = await ciphertext.slice(offset, offset + chunkLength(manifest, index) + gcmTagBytes).arrayBuffer();
      await merkle.add(chunk);
      try {
        plaintextChunks.push(await crypto.subtle.decrypt(gcmChunk(manifest, index), aes, chunk));
      } catch {
        throw new Error('File integrity verification failed while opening an encrypted chunk.');
      }
    }
    if (await merkle.root() !== manifest.root) throw new Error('The encrypted file Merkle root does not match.');
    return { plaintext: new Blob(plaintextChunks, { type: manifest.contentType }), fileKey, digest };
  } catch (error) {
    fileKey.fill(0);
    throw error;
  } finally {
    for (const chunk of plaintextChunks) new Uint8Array(chunk).fill(0);
  }
}

function chunkBytes(manifest, index, ciphertext) {
  validateManifest(manifest);
  if (!Number.isInteger(index) || index < 0 || index >= chunkCount(manifest)) throw new Error('Invalid chunk index.');
  const length = chunkLength(manifest, index) + gcmTagBytes;
  const bytes = typeof ciphertext === 'string' ? decodeBase64(ciphertext, length) : new Uint8Array(ciphertext);
  if (bytes.length !== length) throw new Error('The encrypted chunk has the wrong length.');
  return bytes;
}

export async function verifyChunkProof(manifest, index, ciphertext, proof) {
  const bytes = chunkBytes(manifest, index, ciphertext);
  if (!Array.isArray(proof)) throw new Error('The chunk inclusion proof is missing.');
  let position = index;
  let width = chunkCount(manifest);
  let digest = await leafHash(bytes);
  let cursor = 0;
  while (width > 1) {
    const isRight = position % 2 === 1;
    if (isRight || position + 1 < width) {
      const step = proof[cursor++];
      if (!step || step.side !== (isRight ? 'left' : 'right')) throw new Error('Invalid chunk inclusion proof path.');
      const sibling = decodeHash(step.hash);
      digest = isRight ? await nodeHash(sibling, digest) : await nodeHash(digest, sibling);
    }
    position = Math.floor(position / 2);
    width = Math.ceil(width / 2);
  }
  if (cursor !== proof.length || encodeHex(digest) !== manifest.root) {
    throw new Error('The chunk inclusion proof does not match the authenticated root.');
  }
  return true;
}

export async function decryptChunk(ciphertext, manifest, index, fileKey, proof) {
  const bytes = chunkBytes(manifest, index, ciphertext);
  await verifyChunkProof(manifest, index, bytes, proof);
  const key = await crypto.subtle.importKey('raw', fileKey, 'AES-GCM', false, ['decrypt']);
  return new Uint8Array(await crypto.subtle.decrypt(gcmChunk(manifest, index), key, bytes));
}

export async function signDeletion(manifest, digest, identity, delegated = false) {
  validateManifest(manifest);
  if (!validText(identity?.username, 50) || (identity.username !== manifest.owner && !delegated) ||
      !isHash(digest)) throw new Error('Your access does not allow deletion.');
  const { fileUid, version } = manifest;
  return {
    version,
    digest,
    signature: await sign(identity, deletionBytes(fileUid, version, digest)),
  };
}

function deletionBytes(fileUid, version, digest) {
  return encodeTuple(['CloudVault E2EE delete v1', fileUid, version, digest]);
}

export async function deletionDigest(fileUid, { version, digest, signature }) {
  const canonical = deletionBytes(fileUid, version, digest);
  return encodeHex(await sha256(concatBytes(canonical, decodeBase64(signature, 64))));
}
