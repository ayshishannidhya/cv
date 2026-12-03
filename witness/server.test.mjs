import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, readdir, rmdir, unlink } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { verifyConsistencyProof, verifyInclusionProof } from '../frontend/src/crypto/keyTransparency.js';
import { createWitness } from './server.mjs';

const token = 'witness-test-credential-only-for-this-suite';
const webOrigin = 'http://localhost:5173';
const fileId = '0ac4db7a-5ab7-4a3f-9998-09959a4aa102';
const encryptionKey = Buffer.alloc(32, 10).toString('base64url');
const signingKey = Buffer.alloc(32, 20).toString('base64url');

function head(version, digit, previous = '', deleted = false) {
  return { version, digest: digit.repeat(64), previous, deleted };
}

async function service(dbPath) {
  const server = createWitness({ dbPath, token, origins: [webOrigin] });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const origin = `http://127.0.0.1:${server.address().port}`;
  return {
    request: (path, options) => fetch(origin + path, options),
    async close() {
      if (server.listening) {
        server.close();
        await once(server, 'close');
      }
    },
  };
}

async function fixture(t, seed) {
  const dir = await mkdtemp(join(tmpdir(), 'cloudvault-witness-'));
  const dbPath = join(dir, 'witness.sqlite');
  const servers = [];
  t.after(async () => {
    for (const server of servers) await server.close();
    for (const file of await readdir(dir)) await unlink(join(dir, file));
    await rmdir(dir);
  });
  seed?.(dbPath);
  return async () => {
    const server = await service(dbPath);
    servers.push(server);
    return server;
  };
}

function expectedRoot(names) {
  if (!names.length) return createHash('sha256').digest('hex');
  if (names.length === 1) {
    const leaf = JSON.stringify(['CloudVault key transparency enrollment v1', names[0], encryptionKey, signingKey]);
    return createHash('sha256').update(Buffer.of(0)).update(leaf).digest('hex');
  }
  const split = 2 ** Math.floor(Math.log2(names.length - 1));
  return createHash('sha256').update(Buffer.of(1))
    .update(Buffer.from(expectedRoot(names.slice(0, split)), 'hex'))
    .update(Buffer.from(expectedRoot(names.slice(split)), 'hex')).digest('hex');
}

const transparency = '/transparency';

async function checkpoint(witness) {
  const response = await witness.request(transparency + '/checkpoint');
  assert.equal(response.status, 200);
  assert.equal(response.headers.get('cache-control'), 'no-store');
  return response.json();
}

function put(value, secret = token) {
  return {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${secret}` },
    body: JSON.stringify(value),
  };
}

test('first enrollment pins exact-case browser keys and rejects replacement', async (t) => {
  const start = await fixture(t);
  const first = await start();
  const path = `/keys/${encodeURIComponent('Élodie / Example')}`;
  const keys = { encryptionKey, signingKey };

  assert.equal((await first.request(path)).status, 404);
  assert.equal((await first.request(path, put(keys, 'incorrect-token'))).status, 401);
  assert.equal((await first.request(path, put({ encryptionKey: 'A'.repeat(43), signingKey }))).status, 400);
  assert.deepEqual(await (await first.request(path, put(keys))).json(), keys);
  assert.deepEqual(await (await first.request(path, put(keys))).json(), keys);
  assert.equal((await first.request(path, put({ encryptionKey: signingKey, signingKey }))).status, 409);

  await first.close();
  const restarted = await start();
  const result = await restarted.request(path, { headers: { Origin: webOrigin } });
  assert.equal(result.headers.get('access-control-allow-origin'), webOrigin);
  assert.equal(result.headers.get('cache-control'), 'no-store');
  assert.deepEqual(await result.json(), keys);
  const otherOrigin = await restarted.request(path, { headers: { Origin: 'https://example.com' } });
  assert.equal(otherOrigin.headers.get('access-control-allow-origin'), null);
  assert.equal((await restarted.request(`/keys/${encodeURIComponent('élodie / Example')}`)).status, 404);
});

test('only one successor wins, replays fail, and a deletion remains final across restarts', async (t) => {
  const start = await fixture(t);
  const first = await start();
  const second = await start();
  const path = `/heads/${fileId}`;
  const genesis = head(1, 'a');
  assert.equal((await first.request(path, put(head(1, 'c', '', true)))).status, 400);
  assert.equal((await first.request(path, put(genesis, 'incorrect-token'))).status, 401);
  assert.deepEqual(await (await first.request(path, put(genesis))).json(), genesis);

  const candidates = [head(2, 'b', genesis.digest), head(2, 'c', genesis.digest)];
  const writes = await Promise.all([
    first.request(path, put(candidates[0])), second.request(path, put(candidates[1])),
  ]);
  assert.deepEqual(writes.map((result) => result.status).sort(), [200, 409]);
  const accepted = candidates[writes.findIndex((result) => result.status === 200)];
  assert.equal((await first.request(path, put(genesis))).status, 409);
  assert.equal((await first.request(path, put(head(3, 'a', accepted.digest)))).status, 409);
  assert.deepEqual(await (await first.request(path, put(accepted))).json(), accepted);
  assert.equal((await first.request(path, put(head(3, 'f', genesis.digest)))).status, 409);

  const deletion = head(3, 'd', accepted.digest, true);
  assert.deepEqual(await (await first.request(path, put(deletion))).json(), deletion);
  await first.close();
  await second.close();
  const restarted = await start();
  assert.deepEqual(await (await restarted.request(path)).json(), deletion);
  assert.deepEqual(await (await restarted.request(path, put(deletion))).json(), deletion);
  assert.equal((await restarted.request(path, put(head(4, 'e', deletion.digest)))).status, 409);
});

test('malformed and oversized inputs cannot create witness state', async (t) => {
  const start = await fixture(t);
  const witness = await start();
  const path = `/heads/${fileId}`;
  assert.equal((await witness.request(path, put(head(1, 'A')))).status, 400);
  assert.equal((await witness.request(path, put({ extra: 'a'.repeat(4100) }))).status, 413);
  assert.equal((await witness.request(path)).status, 404);
});

test('browser verifies historical key inclusion and consistency across non-power-of-two tree sizes', async (t) => {
  const start = await fixture(t);
  const witness = await start();
  const publicKeys = { encryptionKey, signingKey };
  const names = ['Élodie / Example', ...Array.from({ length: 11 }, (_, index) => `account-${index}`)];
  const checkpoints = [await checkpoint(witness)];
  assert.deepEqual(checkpoints[0], { size: 0, root: expectedRoot([]) });
  for (const [index, name] of names.entries()) {
    const response = await witness.request(`/keys/${encodeURIComponent(name)}`, put(publicKeys));
    assert.equal(response.status, 200);
    const current = await checkpoint(witness);
    assert.deepEqual(current, { size: index + 1, root: expectedRoot(names.slice(0, index + 1)) });
    checkpoints.push(current);
  }

  for (const [size, current] of checkpoints.entries()) {
    for (let index = 0; index < size; index++) {
      const username = names[index];
      const inclusion = await (await witness.request(`${transparency}/inclusion/${encodeURIComponent(username)}/${size}`)).json();
      assert.equal(inclusion.index, index);
      assert.equal(await verifyInclusionProof(username, publicKeys, current, inclusion), true, `${index}/${size}`);
    }
    for (let earlier = 0; earlier <= size; earlier++) {
      const { proof } = await (await witness.request(`${transparency}/consistency/${earlier}/${size}`)).json();
      assert.equal(await verifyConsistencyProof(checkpoints[earlier], current, proof), true, `${earlier}/${size}`);
    }
  }

  const current = checkpoints.at(-1);
  const changedKey = { encryptionKey: signingKey, signingKey };
  const name = encodeURIComponent(names[0]);
  const included = await (await witness.request(`${transparency}/inclusion/${name}/${current.size}`)).json();
  assert.equal(await verifyInclusionProof(names[0], changedKey, current, included), false);
  assert.equal(await verifyInclusionProof(names[1], publicKeys, current, included), false);
  assert.equal(await verifyInclusionProof(names[0], publicKeys, current, { ...included, index: 1 }), false);
  assert.equal(await verifyInclusionProof(names[0], publicKeys, current, { ...included, proof: [...included.proof, 'f'.repeat(64)] }), false);
  const previous = checkpoints[5];
  const extension = await (await witness.request(`${transparency}/consistency/${previous.size}/${current.size}`)).json();
  assert.equal(await verifyConsistencyProof(previous, current, ['a'.repeat(64), ...extension.proof.slice(1)]), false);
  assert.equal(await verifyConsistencyProof(previous, { ...previous, root: 'b'.repeat(64) }, []), false);
  assert.equal(await verifyConsistencyProof(current, previous, extension.proof), false);
  assert.equal((await witness.request(`${transparency}/inclusion/${name}/0`)).status, 404);
  assert.equal((await witness.request(`${transparency}/consistency/2/1`)).status, 400);
  assert.equal((await witness.request(`${transparency}/checkpoint`, put({}))).status, 405);
});

test('legacy key pins are migrated in enrollment order and survive witness restart', async (t) => {
  const names = ['Zulu', 'Alpha'];
  const start = await fixture(t, (path) => {
    const db = new DatabaseSync(path);
    db.exec('CREATE TABLE key_pins (username TEXT PRIMARY KEY, encryptionKey TEXT NOT NULL, signingKey TEXT NOT NULL) STRICT');
    const add = db.prepare('INSERT INTO key_pins VALUES (?, ?, ?)');
    for (const name of names) add.run(name, encryptionKey, signingKey);
    db.close();
  });
  const first = await start();
  const initial = { size: 2, root: expectedRoot(names) };
  assert.deepEqual(await checkpoint(first), initial);
  await first.close();
  const restarted = await start();
  assert.deepEqual(await checkpoint(restarted), initial);
  assert.equal((await restarted.request('/keys/Alpha', put({ encryptionKey, signingKey }))).status, 200);
  assert.deepEqual(await checkpoint(restarted), initial);
  assert.equal((await restarted.request('/keys/Adam', put({ encryptionKey, signingKey }))).status, 200);
  assert.deepEqual(await checkpoint(restarted), { size: 3, root: expectedRoot([...names, 'Adam']) });
});
