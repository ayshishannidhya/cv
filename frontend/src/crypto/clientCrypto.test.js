import 'fake-indexeddb/auto';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { before, test } from 'node:test';
import { Aes256Gcm, CipherSuite, DhkemX25519HkdfSha256, HkdfSha256 } from '@hpke/core';
import {
  decryptChunk, decryptVersion, deletionDigest, encryptVersion, getIdentity, grantEnvelope, lockIdentity, openEnvelope,
  signDeletion, unlockIdentity, verifyChunkProof, verifyDescriptor, verifyKeyPin,
} from './clientCrypto.js';
import { exportRecoveryBackup, restoreRecoveryBackup } from './identity.js';

const password = 'a browser vault example password';
let owner;
let recipient;
let retained;

before(async () => {
  owner = await unlockIdentity('research-owner', password);
  recipient = await unlockIdentity('research-recipient', password);
  retained = await unlockIdentity('research-retained', password);
});

function witness({ digest, descriptor }) {
  const { version, previous } = descriptor.manifest;
  return { version, digest, previous, deleted: false };
}

function hash(prefix, ...parts) {
  const digest = createHash('sha256').update(Buffer.from([prefix]));
  for (const part of parts) digest.update(part);
  return digest.digest();
}

function proofFor(chunks, index) {
  let level = chunks.map(chunk => hash(0, chunk));
  let position = index;
  const proof = [];
  while (level.length > 1) {
    const isRight = position % 2 !== 0;
    const sibling = level[isRight ? position - 1 : position + 1];
    if (sibling) proof.push({ side: isRight ? 'left' : 'right', hash: sibling.toString('hex') });
    const next = [];
    for (let offset = 0; offset < level.length; offset += 2) {
      next.push(level[offset + 1] ? hash(1, level[offset], level[offset + 1]) : level[offset]);
    }
    level = next;
    position = Math.floor(position / 2);
  }
  return { root: level[0].toString('hex'), proof };
}

test('uses the RFC 9180 published known-answer vector for the AES-256-GCM suite', async () => {
  // CFRG vector referenced by RFC 9180, mode 0, KEM 32, KDF 1, AEAD 2.
  const bytes = hex => Buffer.from(hex, 'hex');
  const suite = new CipherSuite({ kem: new DhkemX25519HkdfSha256(), kdf: new HkdfSha256(), aead: new Aes256Gcm() });
  const publicKey = await suite.kem.deserializePublicKey(bytes('430f4b9859665145a6b1ba274024487bd66f03a2dd577d7753c68d7d7d00c00c'));
  const privateKey = await suite.kem.deserializePrivateKey(bytes('497b4502664cfea5d5af0b39934dac72242a74f8480451e1aee7d6a53320333d'));
  const info = bytes('4f6465206f6e2061204772656369616e2055726e');
  const ekm = await suite.kem.deriveKeyPair(bytes('2cd7c601cefb3d42a62b04b7a9041494c06c7843818e0ce28a8f704ae7ab20f9'));
  const plaintext = bytes('4265617574792069732074727574682c20747275746820626561757479');
  const aad = bytes('436f756e742d30');
  const sealed = await suite.seal({ recipientPublicKey: publicKey, ekm, info }, plaintext, aad);
  assert.equal(Buffer.from(sealed.enc).toString('hex'), '6c93e09869df3402d7bf231bf540fadd35cd56be14f97178f0954db94b7fc256');
  assert.equal(Buffer.from(sealed.ct).toString('hex'), 'e5d84cd531cfb583096e7cfa9641bd3079cf3a91cda813c52deb5f512be9931980a41de125a925cdad859d5b7a');
  const opened = await suite.open({ recipientKey: { publicKey, privateKey }, info, enc: sealed.enc }, sealed.ct, aad);
  assert.deepEqual(Buffer.from(opened), plaintext);
});

test('vault persists only wrapped keys and refuses an overwrite or password mismatch', async () => {
  lockIdentity();
  assert.equal(getIdentity(owner.username), null);
  assert.equal(await unlockIdentity('previously-enrolled-elsewhere', password, { create: false }), null);
  await assert.rejects(unlockIdentity(owner.username, 'different password', { create: false }), /could not unlock/i);
  const reopened = await unlockIdentity(owner.username, password, { create: false });
  assert.equal(getIdentity(owner.username), reopened);
  assert.equal(reopened.encryptionKey, owner.encryptionKey);
  assert.equal(reopened.signingKey, owner.signingKey);
  await assert.rejects(crypto.subtle.exportKey('pkcs8', reopened.encryptionKeyPair.privateKey));
  await assert.rejects(crypto.subtle.exportKey('pkcs8', reopened.signingPrivateKey));

  const results = await Promise.all([
    unlockIdentity('concurrent-enrollment', password),
    unlockIdentity('concurrent-enrollment', password),
  ]);
  assert.equal(results[0].encryptionKey, results[1].encryptionKey);
  assert.equal(results[0].signingKey, results[1].signingKey);
});

test('independent key mismatch and later fingerprint replacement fail closed', async () => {
  const pinned = await verifyKeyPin(owner.username, owner, owner);
  assert.match(pinned.fingerprint, /^[a-f0-9]{64}$/);
  await assert.rejects(verifyKeyPin(owner.username, recipient, owner), /independent key directory/);
  await assert.rejects(verifyKeyPin(owner.username, recipient, recipient), /fingerprint changed/);
});

test('an offline backup restores the same keys, rejects bad codes and rewraps with the current password', async () => {
  const original = await unlockIdentity('backup-test', password);
  const { backup, code } = await exportRecoveryBackup(original.username);
  const newPassword = 'a replacement account password';
  assert.equal(code.length, 43);
  assert(!JSON.stringify(backup).includes(code));
  lockIdentity();
  await assert.rejects(restoreRecoveryBackup(original.username, newPassword, backup, 'bad code', original),
    /check the recovery code/i);
  await assert.rejects(restoreRecoveryBackup(original.username, newPassword, backup, code, owner),
    /enrolled keys/i);
  const restored = await restoreRecoveryBackup(original.username, newPassword, backup, code, original);
  assert.equal(restored.encryptionKey, original.encryptionKey);
  assert.equal(restored.signingKey, original.signingKey);
  await assert.rejects(crypto.subtle.exportKey('pkcs8', restored.signingPrivateKey));
  lockIdentity();
  const reopened = await unlockIdentity(original.username, newPassword, { create: false });
  assert.equal(reopened.signingKey, original.signingKey);
});

test('a signed reshare requires its owner-signed parent and cannot expand its permissions', async () => {
  const uploaded = await encryptVersion(new File(['delegated'], 'file.txt'), owner);
  const { descriptor, digest, fileKey } = uploaded;
  const parent = await grantEnvelope(descriptor.manifest, digest, fileKey, owner, recipient, {
    permissions: { download: true, reshare: true, deleteForEveryone: true },
  });
  const grant = await grantEnvelope(descriptor.manifest, digest, fileKey, recipient, retained, {
    delegatedBy: recipient.username,
    permissions: { download: true, reshare: false, deleteForEveryone: false },
  });
  const resolveKeys = async name => {
    assert.equal(name, recipient.username);
    return recipient;
  };
  const current = { ...descriptor, envelope: grant, grantParent: parent };
  const opened = await openEnvelope(current, retained, owner, witness(uploaded), resolveKeys);
  assert.deepEqual(opened.fileKey, fileKey);
  await assert.rejects(openEnvelope({ ...current, grantParent: null }, retained, owner, witness(uploaded), resolveKeys),
    /owner authorization/i);
  await assert.rejects(openEnvelope({ ...current, envelope: { ...grant, permissions: {
    ...grant.permissions, deleteForEveryone: true,
  } } }, retained, owner, witness(uploaded), resolveKeys), /owner authorization/i);
  opened.fileKey.fill(0);
  fileKey.fill(0);
});

test('empty files have one authenticatable chunk and a reproducible Merkle root', async () => {
  const empty = await encryptVersion(new File([], 'empty.txt'), owner);
  const bytes = Buffer.from(await empty.ciphertext.arrayBuffer());
  assert.equal(bytes.length, 16);
  assert.equal(empty.descriptor.manifest.root, hash(0, bytes).toString('hex'));
  assert.equal(await verifyChunkProof(empty.descriptor.manifest, 0, bytes, []), true);
  const result = await decryptVersion(empty.ciphertext, empty.descriptor, owner, owner, witness(empty));
  assert.equal(result.plaintext.size, 0);
  result.fileKey.fill(0);
  empty.fileKey.fill(0);
});

test('binary upload and an odd-layer single-chunk proof both authenticate and decrypt', async () => {
  const plaintext = Buffer.alloc(4 * 1024 * 1024 + 153);
  for (let index = 0; index < plaintext.length; index++) plaintext[index] = (index ^ (index >>> 17)) & 255;
  const uploaded = await encryptVersion(new File([plaintext], 'report📂.bin'), owner, {}, [owner, recipient]);
  const { descriptor, ciphertext } = uploaded;
  const sealed = Buffer.from(await ciphertext.arrayBuffer());
  const stride = descriptor.manifest.chunkSize + 16;
  const chunks = Array.from({ length: 5 }, (_, index) => sealed.subarray(stride * index, stride * (index + 1)));
  const { root, proof } = proofFor(chunks, 4);
  assert.equal(root, descriptor.manifest.root);
  assert.equal(proof.length, 1);
  const downloaded = await decryptVersion(ciphertext, descriptor, recipient, owner, witness(uploaded));
  assert.deepEqual(Buffer.from(await downloaded.plaintext.arrayBuffer()), plaintext);
  assert.deepEqual(Buffer.from(await decryptChunk(chunks[4], descriptor.manifest, 4, downloaded.fileKey, proof)), plaintext.subarray(-153));
  await assert.rejects(verifyChunkProof(descriptor.manifest, 4, chunks[4], []));
  await assert.rejects(verifyChunkProof(descriptor.manifest, 4, chunks[4], [{ ...proof[0], side: 'right' }]));
  await assert.rejects(verifyChunkProof(descriptor.manifest, 4, chunks[4], [...proof, proof[0]]));
  const changed = Buffer.from(chunks[4]);
  changed[0] ^= 1;
  await assert.rejects(verifyChunkProof(descriptor.manifest, 4, changed, proof));
  await assert.rejects(decryptVersion(new Blob([chunks[1], chunks[0], ...chunks.slice(2)]), descriptor, recipient, owner, witness(uploaded)), /integrity/i);
  await assert.rejects(decryptVersion(ciphertext.slice(0, -1), descriptor, recipient, owner, witness(uploaded)), /length/i);
  await assert.rejects(decryptVersion(new Blob(chunks.slice(1)), descriptor, recipient, owner, witness(uploaded)), /length/i);
  downloaded.fileKey.fill(0);
  uploaded.fileKey.fill(0);
});

test('signed manifest and grants bind metadata, recipient, file and current version', async () => {
  const uploaded = await encryptVersion(new File(['secret'], 'file.txt'), owner);
  const { descriptor, digest, fileKey } = uploaded;
  const head = witness(uploaded);
  const grant = await grantEnvelope(descriptor.manifest, digest, fileKey, owner, recipient);
  const shared = { ...descriptor, envelope: grant };
  const opened = await openEnvelope(shared, recipient, owner, head);
  assert.deepEqual(opened.fileKey, fileKey);
  await assert.rejects(openEnvelope(shared, retained, owner, head), /no encrypted key/i);
  await assert.rejects(openEnvelope({ ...shared, envelope: { ...grant, username: retained.username } }, retained, owner, head), /signature/i);
  await assert.rejects(verifyDescriptor({ ...descriptor, manifest: { ...descriptor.manifest, originalName: 'edit' } }, owner, head), /signature/i);
  await assert.rejects(verifyDescriptor(descriptor, owner, { ...head, deleted: true }), /freshness/i);
  await assert.rejects(verifyDescriptor(descriptor, owner, { ...head, digest: '0'.repeat(64) }), /freshness/i);
  await assert.rejects(verifyDescriptor(descriptor, owner, undefined), /freshness/i);
  opened.fileKey.fill(0);
  fileKey.fill(0);
});

test('versioned revoke requires a new key, excludes revoked grants and rejects replay', async () => {
  const file = new File(['access can change'], 'file.txt');
  const old = await encryptVersion(file, owner, {}, [owner, recipient, retained]);
  const { fileUid } = old.descriptor.manifest;
  const next = await encryptVersion(file, owner, { fileUid, version: 2, previous: old.digest }, [owner, retained]);
  const head = witness(next);
  assert.notDeepEqual(old.fileKey, next.fileKey);
  assert.notEqual(old.descriptor.manifest.nonce, next.descriptor.manifest.nonce);
  await assert.rejects(verifyDescriptor(old.descriptor, owner, head), /freshness/i);
  await assert.rejects(openEnvelope(next.descriptor, recipient, owner, head), /no encrypted key/i);
  const previousRecipient = old.descriptor.envelopes.find(item => item.username === recipient.username);
  await assert.rejects(openEnvelope({ ...next.descriptor, envelope: previousRecipient }, recipient, owner, head), /signature/i);
  const nextBytes = await next.ciphertext.arrayBuffer();
  await assert.rejects(decryptChunk(nextBytes, next.descriptor.manifest, 0, old.fileKey, []));
  const result = await decryptVersion(next.ciphertext, next.descriptor, retained, owner, head);
  assert.equal(await result.plaintext.text(), await file.text());
  const deletion = await signDeletion(next.descriptor.manifest, next.digest, owner);
  assert.equal(deletion.version, 2);
  assert.equal(deletion.digest, next.digest);
  assert.match(deletion.signature, /^[A-Za-z0-9_-]{86}$/);
  const tombstoneHash = createHash('sha256')
    .update(JSON.stringify(['CloudVault E2EE delete v1', fileUid, 2, next.digest]))
    .update(Buffer.from(deletion.signature, 'base64url')).digest('hex');
  assert.equal(await deletionDigest(fileUid, deletion), tombstoneHash);
  await assert.rejects(signDeletion(next.descriptor.manifest, next.digest, retained), /does not allow deletion/i);
  result.fileKey.fill(0);
  old.fileKey.fill(0);
  next.fileKey.fill(0);
});
