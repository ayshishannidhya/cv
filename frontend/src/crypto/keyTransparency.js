import { concatBytes, decodeBase64, decodeHash, encodeHex, encodeTuple, isHash, sha256 } from './encoding.js';

const STORE = 'checkpoints';
const MAX_SIZE = 2_147_483_647;
const EMPTY_ROOT = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
const LEAF_PREFIX = Uint8Array.of(0);
const NODE_PREFIX = Uint8Array.of(1);
const DOMAIN = 'CloudVault key transparency enrollment v1';
let databasePromise;

function checkpointValid(head) {
  return head && Number.isInteger(head.size) && head.size >= 0 && head.size <= MAX_SIZE
    && isHash(head.root) && (head.size !== 0 || head.root === EMPTY_ROOT);
}

function proofValid(proof) {
  return Array.isArray(proof) && proof.length <= 32 && proof.every(isHash);
}

const equalCheckpoint = (left, right) => left?.size === right?.size && left?.root === right?.root;
const parent = (left, right) => sha256(concatBytes(NODE_PREFIX, left, right));
const odd = (value) => value % 2 === 1;
const half = (value) => Math.floor(value / 2);

async function enrollmentHash(username, keys) {
  const { encryptionKey, signingKey } = keys;
  decodeBase64(encryptionKey, 32);
  decodeBase64(signingKey, 32);
  return sha256(concatBytes(LEAF_PREFIX, encodeTuple([DOMAIN, username, encryptionKey, signingKey])));
}

// RFC 9162 §2.1.3.2. The index and the tree width determine the side of each sibling.
export async function verifyInclusionProof(username, keys, head, inclusion) {
  const { index, proof } = inclusion ?? {};
  if (!checkpointValid(head) || !Number.isInteger(index) || index < 0 || index >= head.size || !proofValid(proof)) {
    return false;
  }
  let position = index;
  let last = head.size - 1;
  let digest = await enrollmentHash(username, keys);
  for (const entry of proof) {
    if (last === 0) return false;
    const sibling = decodeHash(entry);
    if (odd(position) || position === last) {
      digest = await parent(sibling, digest);
      while (position !== 0 && !odd(position)) {
        position = half(position);
        last = half(last);
      }
    } else {
      digest = await parent(digest, sibling);
    }
    position = half(position);
    last = half(last);
  }
  return last === 0 && encodeHex(digest) === head.root;
}

// RFC 9162 §2.1.4.2. Reconstruct both roots to authenticate the append-only prefix.
export async function verifyConsistencyProof(previous, next, proof) {
  if (!checkpointValid(previous) || !checkpointValid(next) || next.size < previous.size || !proofValid(proof)) {
    return false;
  }
  if (previous.size === next.size) return proof.length === 0 && equalCheckpoint(previous, next);
  if (previous.size === 0) return proof.length === 0;
  if (proof.length === 0) return false;

  let firstLast = previous.size - 1;
  let secondLast = next.size - 1;
  const previousIsComplete = (previous.size & firstLast) === 0;
  const path = previousIsComplete ? [previous.root, ...proof] : proof;
  while (odd(firstLast)) {
    firstLast = half(firstLast);
    secondLast = half(secondLast);
  }
  let previousRoot = decodeHash(path[0]);
  let nextRoot = previousRoot;
  for (const entry of path.slice(1)) {
    if (secondLast === 0) return false;
    const sibling = decodeHash(entry);
    if (odd(firstLast) || firstLast === secondLast) {
      previousRoot = await parent(sibling, previousRoot);
      nextRoot = await parent(sibling, nextRoot);
      while (firstLast !== 0 && !odd(firstLast)) {
        firstLast = half(firstLast);
        secondLast = half(secondLast);
      }
    } else {
      nextRoot = await parent(nextRoot, sibling);
    }
    firstLast = half(firstLast);
    secondLast = half(secondLast);
  }
  return secondLast === 0 && encodeHex(previousRoot) === previous.root && encodeHex(nextRoot) === next.root;
}

function checkpointDatabase() {
  if (!databasePromise) {
    databasePromise = new Promise((resolve, reject) => {
      const request = indexedDB.open('CloudVaultTransparency', 1);
      request.onupgradeneeded = () => request.result.createObjectStore(STORE);
      request.onerror = () => reject(request.error);
      request.onblocked = () => reject(new Error('The CloudVault key transparency checkpoint is locked.'));
      request.onsuccess = () => {
        const db = request.result;
        db.onversionchange = () => {
          db.close();
          databasePromise = undefined;
        };
        resolve(db);
      };
    }).catch((error) => {
      databasePromise = undefined;
      throw error;
    });
  }
  return databasePromise;
}

function loadCheckpoint(database, origin) {
  return new Promise((resolve, reject) => {
    const request = database.transaction(STORE).objectStore(STORE).get(origin);
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

function recordCheckpoint(database, origin, previous, next) {
  return new Promise((resolve, reject) => {
    const transaction = database.transaction(STORE, 'readwrite');
    const store = transaction.objectStore(STORE);
    const request = store.get(origin);
    let matched = false;
    request.onsuccess = () => {
      matched = equalCheckpoint(previous, request.result);
      if (matched && !equalCheckpoint(previous, next)) store.put(next, origin);
    };
    transaction.oncomplete = () => resolve(matched);
    transaction.onabort = () => reject(transaction.error ?? new Error('Could not save the key transparency checkpoint.'));
  });
}

export async function verifyEnrollment(username, witnessedKeys, get, origin) {
  const database = await checkpointDatabase();
  for (let attempt = 0; attempt < 3; attempt++) {
    const cached = await loadCheckpoint(database, origin);
    const head = await get('/transparency/checkpoint');
    if (!checkpointValid(head) || (cached && (!checkpointValid(cached) || head.size < cached.size))) {
      throw new Error('The witness returned an invalid or outdated key transparency checkpoint.');
    }

    const inclusion = get(`/transparency/inclusion/${encodeURIComponent(username)}/${head.size}`);
    const consistency = cached && cached.size < head.size
      ? get(`/transparency/consistency/${cached.size}/${head.size}`)
      : Promise.resolve({ proof: [] });
    const [enrollment, extension] = await Promise.all([inclusion, consistency]);
    if (cached && !await verifyConsistencyProof(cached, head, extension?.proof)) {
      throw new Error('The witness key transparency checkpoint does not extend the saved history.');
    }
    if (!await verifyInclusionProof(username, witnessedKeys, head, enrollment)) {
      throw new Error('The witnessed public keys are missing from the key transparency checkpoint.');
    }

    if (await recordCheckpoint(database, origin, cached, head)) return;
  }
  throw new Error('The key transparency checkpoint changed during verification. Try again.');
}
