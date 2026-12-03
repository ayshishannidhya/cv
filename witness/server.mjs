import { timingSafeEqual } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer as httpServer } from 'node:http';
import { createServer as httpsServer } from 'node:https';
import { isAbsolute } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { pathToFileURL } from 'node:url';
import { keyTransparency } from './key-transparency.mjs';

const MAX_BODY = 4096;
const MAX_VERSION = 2_147_483_647;
const UUID = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/;
const SHA256 = /^[0-9a-f]{64}$/;
const LOOPBACK = new Set(['127.0.0.1', '::1', 'localhost']);

class RequestError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function decodeIdentifier(value) {
  try {
    return decodeURIComponent(value);
  } catch {
    throw new RequestError(400, 'Invalid witness identifier');
  }
}

function validUsername(id) {
  return id.length >= 3 && id.length <= 50 && id.trim().length > 0 && !/[\u0000-\u001f\u007f]/.test(id);
}

function parseRoute(url) {
  if (url === '/transparency/checkpoint') return { collection: 'checkpoint' };
  const inclusion = /^\/transparency\/inclusion\/([^/?#]+)\/([0-9]+)$/.exec(url);
  if (inclusion) {
    const id = decodeIdentifier(inclusion[1]);
    if (!validUsername(id)) throw new RequestError(400, 'Invalid witness identifier');
    return { collection: 'inclusion', id, size: Number(inclusion[2]) };
  }
  const consistency = /^\/transparency\/consistency\/([0-9]+)\/([0-9]+)$/.exec(url);
  if (consistency) return { collection: 'consistency', from: Number(consistency[1]), size: Number(consistency[2]) };

  const match = /^\/(heads|keys)\/([^/?#]+)$/.exec(url);
  if (!match) throw new RequestError(404, 'Witness route not found');
  const id = decodeIdentifier(match[2]);
  const collection = match[1];
  const validId = collection === 'heads' ? UUID.test(id) : validUsername(id);
  if (!validId) throw new RequestError(400, 'Invalid witness identifier');
  return { collection, id };
}

function isPublicKey(value) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(value)) return false;
  const bytes = Buffer.from(value, 'base64url');
  return bytes.toString('base64url') === value && bytes.some((byte) => byte !== 0);
}

function isHead(value) {
  return Number.isSafeInteger(value.version) && value.version > 0 && value.version <= MAX_VERSION
    && typeof value.digest === 'string' && SHA256.test(value.digest)
    && typeof value.previous === 'string' && (value.version === 1 ? value.previous === '' : SHA256.test(value.previous))
    && typeof value.deleted === 'boolean' && (value.version > 1 || !value.deleted);
}

function sameHead(left, right) {
  return left.version === right.version && left.digest === right.digest
    && left.previous === right.previous && left.deleted === right.deleted;
}

function headValue(row) {
  if (!row) return null;
  return { version: row.version, digest: row.digest, previous: row.previous, deleted: row.deleted === 1 };
}

function ledger(path) {
  const db = new DatabaseSync(path);
  db.exec(`
    PRAGMA busy_timeout = 5000;
    PRAGMA journal_mode = WAL;
    PRAGMA synchronous = FULL;
    CREATE TABLE IF NOT EXISTS key_pins (username TEXT PRIMARY KEY, encryptionKey TEXT NOT NULL, signingKey TEXT NOT NULL) STRICT;
    CREATE TABLE IF NOT EXISTS file_heads (
      uid TEXT NOT NULL,
      version INTEGER NOT NULL CHECK(version > 0),
      digest TEXT NOT NULL,
      previous TEXT NOT NULL,
      deleted INTEGER NOT NULL CHECK(deleted IN (0, 1)),
      PRIMARY KEY(uid, version)
    ) STRICT;
  `);
  const getKeys = db.prepare('SELECT encryptionKey, signingKey FROM key_pins WHERE username = ?');
  const addKeys = db.prepare('INSERT INTO key_pins VALUES (?, ?, ?)');
  const getHead = db.prepare('SELECT version, digest, previous, deleted FROM file_heads WHERE uid = ? ORDER BY version DESC LIMIT 1');
  const findDigest = db.prepare('SELECT 1 FROM file_heads WHERE uid = ? AND digest = ?');
  const addHead = db.prepare('INSERT INTO file_heads VALUES (?, ?, ?, ?, ?)');
  const transparency = keyTransparency(db);

  function transact(action) {
    db.exec('BEGIN IMMEDIATE');
    try {
      const result = action();
      db.exec('COMMIT');
      return result;
    } catch (error) {
      db.exec('ROLLBACK');
      throw error;
    }
  }

  try {
    transact(transparency.migrate);
  } catch (error) {
    db.close();
    throw error;
  }

  return {
    close: () => db.close(),
    getHead: (id) => headValue(getHead.get(id)),
    getKeys: (id) => getKeys.get(id),
    transparency,
    putHead: (id, value) => transact(() => {
      if (!isHead(value)) throw new RequestError(400, 'Invalid witness file head');
      const current = headValue(getHead.get(id));
      if (current && sameHead(current, value)) return current;
      const followsHead = current
        ? !current.deleted && value.version === current.version + 1 && value.previous === current.digest
        : value.version === 1;
      if (!followsHead || findDigest.get(id, value.digest)) throw new RequestError(409, 'Witness file head changed');
      addHead.run(id, value.version, value.digest, value.previous, Number(value.deleted));
      return { version: value.version, digest: value.digest, previous: value.previous, deleted: value.deleted };
    }),
    putKeys: (id, value) => transact(() => {
      const { encryptionKey, signingKey } = value;
      if (!isPublicKey(encryptionKey) || !isPublicKey(signingKey)) {
        throw new RequestError(400, 'Invalid witness public keys');
      }
      const current = getKeys.get(id);
      if (current) {
        if (current.encryptionKey !== encryptionKey || current.signingKey !== signingKey) {
          throw new RequestError(409, 'Witness public keys already pinned');
        }
        return current;
      }
      addKeys.run(id, encryptionKey, signingKey);
      transparency.append(id, { encryptionKey, signingKey });
      return { encryptionKey, signingKey };
    }),
  };
}

async function readJson(request) {
  if (!/^application\/json(?:\s*;|$)/i.test(request.headers['content-type'] ?? '')) {
    throw new RequestError(415, 'Witness mutations require JSON');
  }
  const chunks = [];
  let size = 0;
  for await (const chunk of request.iterator({ destroyOnReturn: false })) {
    size += chunk.length;
    if (size > MAX_BODY) {
      request.resume();
      throw new RequestError(413, 'Witness request is too large');
    }
    chunks.push(chunk);
  }
  let value;
  try {
    value = JSON.parse(Buffer.concat(chunks, size).toString('utf8'));
  } catch {
    throw new RequestError(400, 'Invalid witness JSON');
  }
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new RequestError(400, 'Invalid witness JSON');
  }
  return value;
}

function status(response, code, payload) {
  response.statusCode = code;
  if (payload === undefined) return response.end();
  response.setHeader('Content-Type', 'application/json');
  response.end(JSON.stringify(payload));
}

function witnessRead(store, { collection, id, from, size }) {
  if (collection === 'heads') return store.getHead(id);
  if (collection === 'keys') return store.getKeys(id);
  if (collection === 'checkpoint') return store.transparency.checkpoint();
  if (!Number.isSafeInteger(size) || size < 0 || size > store.transparency.size()) {
    throw new RequestError(400, 'Unknown transparency tree size');
  }
  if (collection === 'inclusion') return store.transparency.inclusion(id, size);
  if (!Number.isSafeInteger(from) || from < 0 || from > size) {
    throw new RequestError(400, 'Invalid transparency checkpoint order');
  }
  return store.transparency.consistency(from, size);
}

export function createWitness({ dbPath, token, origins = [], tls }) {
  if (!isAbsolute(dbPath)) throw new Error('CLOUDVAULT_WITNESS_DB must be an absolute SQLite file path');
  if (!/^[\x21-\x7e]{32,256}$/.test(token)) throw new Error('A strong CLOUDVAULT_WITNESS_TOKEN is required');
  for (const origin of origins) {
    const url = new URL(origin);
    if (!['https:', 'http:'].includes(url.protocol) || url.origin !== origin) {
      throw new Error(`Invalid CloudVault origin ${origin}`);
    }
  }
  const bearer = Buffer.from(`Bearer ${token}`);
  const store = ledger(dbPath);

  const handler = async (request, response) => {
    response.setHeader('Cache-Control', 'no-store');
    response.setHeader('X-Content-Type-Options', 'nosniff');
    response.setHeader('Vary', 'Origin');
    if (origins.includes(request.headers.origin)) {
      response.setHeader('Access-Control-Allow-Origin', request.headers.origin);
    }
    try {
      const route = parseRoute(request.url);
      const { collection, id } = route;
      const acceptsWrites = collection === 'heads' || collection === 'keys';
      if (request.method === 'OPTIONS') {
        response.setHeader('Access-Control-Allow-Methods', 'GET');
        return status(response, 204);
      }
      if (request.method === 'GET') {
        const entry = witnessRead(store, route);
        if (!entry) throw new RequestError(404, 'Witness entry not found');
        return status(response, 200, entry);
      }
      if (request.method === 'PUT' && acceptsWrites) {
        const presented = Buffer.from(request.headers.authorization ?? '');
        if (presented.length !== bearer.length || !timingSafeEqual(presented, bearer)) {
          request.resume();
          throw new RequestError(401, 'Witness write authorization failed');
        }
        const value = await readJson(request);
        return status(response, 200, collection === 'heads' ? store.putHead(id, value) : store.putKeys(id, value));
      }
      response.setHeader('Allow', acceptsWrites ? 'GET, PUT, OPTIONS' : 'GET, OPTIONS');
      throw new RequestError(405, 'Witness method not allowed');
    } catch (error) {
      if (error instanceof RequestError) return status(response, error.status, { error: error.message });
      console.error('CloudVault witness request failed:', error.message);
      return status(response, 503, { error: 'Witness storage unavailable' });
    }
  };
  const limits = { requestTimeout: 8_000, headersTimeout: 5_000, keepAliveTimeout: 5_000 };
  const server = tls ? httpsServer({ ...limits, ...tls, minVersion: 'TLSv1.2' }, handler) : httpServer(limits, handler);
  server.maxHeadersCount = 50;
  server.on('close', store.close);
  return server;
}

function main() {
  const env = process.env;
  const host = env.CLOUDVAULT_WITNESS_HOST ?? '127.0.0.1';
  const port = Number(env.CLOUDVAULT_WITNESS_PORT ?? 8787);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('Invalid CLOUDVAULT_WITNESS_PORT');
  const certPath = env.CLOUDVAULT_WITNESS_TLS_CERT;
  const keyPath = env.CLOUDVAULT_WITNESS_TLS_KEY;
  if (Boolean(certPath) !== Boolean(keyPath)) throw new Error('Both witness TLS certificate and key are required');
  const tls = certPath ? { cert: readFileSync(certPath), key: readFileSync(keyPath) } : undefined;
  if (!LOOPBACK.has(host) && !tls) throw new Error('Non-loopback witness listeners require TLS');
  process.umask(0o077);
  const origins = (env.CLOUDVAULT_WITNESS_ORIGINS ?? 'http://localhost:5173,http://127.0.0.1:5173')
    .split(',').map((value) => value.trim()).filter(Boolean);
  const server = createWitness({ dbPath: env.CLOUDVAULT_WITNESS_DB ?? '', token: env.CLOUDVAULT_WITNESS_TOKEN ?? '', origins, tls });
  server.listen(port, host, () => console.log(`CloudVault witness listening on ${host}:${port}`));
  for (const signal of ['SIGINT', 'SIGTERM']) process.once(signal, () => server.close());
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) main();
