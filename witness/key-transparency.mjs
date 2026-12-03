import { createHash } from 'node:crypto';

const MAX_SIZE = 2_147_483_647;
const DOMAIN = 'CloudVault key transparency enrollment v1';
const hash = (...parts) => parts.reduce((digest, part) => digest.update(part), createHash('sha256')).digest();
const emptyRoot = hash();
const leafPrefix = Buffer.of(0);
const nodePrefix = Buffer.of(1);

function largestPowerBelow(size) {
  return 2 ** (31 - Math.clz32(size - 1));
}

function leaf(username, { encryptionKey, signingKey }) {
  return hash(leafPrefix, JSON.stringify([DOMAIN, username, encryptionKey, signingKey]));
}

/** Ordered Merkle enrollment log, using the tree and proof rules in RFC 9162 §2.1. */
export function keyTransparency(db) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS key_log_entries (
      position INTEGER PRIMARY KEY CHECK(position >= 0),
      username TEXT NOT NULL UNIQUE REFERENCES key_pins(username)
    ) STRICT;
    CREATE TABLE IF NOT EXISTS key_log_nodes (
      position INTEGER NOT NULL,
      size INTEGER NOT NULL CHECK(size > 0),
      hash BLOB NOT NULL,
      PRIMARY KEY(position, size)
    ) STRICT;
  `);
  const getSize = db.prepare('SELECT COALESCE(MAX(position) + 1, 0) AS size FROM key_log_entries');
  const getEntry = db.prepare('SELECT position FROM key_log_entries WHERE username = ?');
  const putEntry = db.prepare('INSERT INTO key_log_entries VALUES (?, ?)');
  const putNode = db.prepare('INSERT INTO key_log_nodes VALUES (?, ?, ?)');
  const getNode = db.prepare('SELECT hash FROM key_log_nodes WHERE position = ? AND size = ?');

  function complete(start, size) {
    const row = getNode.get(start, size);
    if (!row || row.hash.length !== 32) throw new Error('Incomplete key transparency log');
    return Buffer.from(row.hash);
  }

  function range(start, size) {
    if (size === 0) return emptyRoot;
    if ((size & (size - 1)) === 0) return complete(start, size);
    const split = largestPowerBelow(size);
    return hash(nodePrefix, complete(start, split), range(start + split, size - split));
  }

  function append(username, keys) {
    let { size: start } = getSize.get();
    if (start >= MAX_SIZE) throw new Error('The key transparency log is full');
    putEntry.run(start, username);
    let digest = leaf(username, keys);
    let size = 1;
    putNode.run(start, size, digest);
    while (start % (size * 2) !== 0) {
      start -= size;
      digest = hash(nodePrefix, complete(start, size), digest);
      size *= 2;
      putNode.run(start, size, digest);
    }
  }

  function migrate() {
    const { total } = db.prepare('SELECT COUNT(*) AS total FROM key_pins').get();
    const { size } = getSize.get();
    if (size === 0 && total > 0) {
      const legacy = db.prepare('SELECT username, encryptionKey, signingKey FROM key_pins ORDER BY rowid');
      for (const row of legacy.iterate()) append(row.username, row);
    } else if (size !== total) {
      throw new Error('The key directory and its transparency log have different lengths');
    }
  }

  function inclusionPath(start, size, index, proof) {
    if (size === 1) return;
    const split = largestPowerBelow(size);
    if (index < split) {
      inclusionPath(start, split, index, proof);
      proof.push(range(start + split, size - split).toString('hex'));
    } else {
      inclusionPath(start + split, size - split, index - split, proof);
      proof.push(range(start, split).toString('hex'));
    }
  }

  function subproof(start, from, size, known, proof) {
    if (from === size) {
      if (!known) proof.push(range(start, size).toString('hex'));
      return;
    }
    const split = largestPowerBelow(size);
    if (from <= split) {
      subproof(start, from, split, known, proof);
      proof.push(range(start + split, size - split).toString('hex'));
    } else {
      subproof(start + split, from - split, size - split, false, proof);
      proof.push(range(start, split).toString('hex'));
    }
  }

  return {
    append,
    migrate,
    size: () => getSize.get().size,
    checkpoint() {
      const { size } = getSize.get();
      return { size, root: range(0, size).toString('hex') };
    },
    inclusion(username, size) {
      const entry = getEntry.get(username);
      if (!entry || entry.position >= size) return null;
      const proof = [];
      inclusionPath(0, size, entry.position, proof);
      return { index: entry.position, proof };
    },
    consistency(from, size) {
      const proof = [];
      if (from > 0 && from < size) subproof(0, from, size, true, proof);
      return { proof };
    },
  };
}
