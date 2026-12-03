import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import { chromium } from 'playwright-core';

function localOrigin(variable) {
  const url = new URL(process.env[variable] || 'about:blank');
  assert.equal(url.protocol, 'http:', variable + ' must name a disposable local test server');
  assert(['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname), variable + ' must be loopback');
  return url.origin;
}

const name = 'research-π.bin';
const marker = Buffer.from('Private CloudVault browser round trip');
const contents = Buffer.concat([marker, Buffer.alloc(2 * 1024 * 1024 + 73, 0x9c)]);

const fileRow = (page) => page.getByRole('row').filter({ hasText: name });
const openWorkspace = (page, origin) => page.waitForURL(origin + '/', { timeout: 25_000 });

async function register(browser, app, witness, username, password) {
  const context = await browser.newContext({ acceptDownloads: true });
  const page = await context.newPage();
  await page.goto(app + '/register');
  await page.locator('#reg-username').fill(username);
  await page.locator('#reg-password').fill(password);
  await page.getByPlaceholder('Re-enter your password').fill(password);
  await page.locator('button[type=submit]').click();
  await openWorkspace(page, app);
  assert.equal((await fetch(witness + '/keys/' + username)).status, 200);
  return page;
}

async function download(page) {
  const [downloaded] = await Promise.all([
    page.waitForEvent('download', { timeout: 20_000 }),
    fileRow(page).getByTitle('Download').click(),
  ]);
  assert.equal(downloaded.suggestedFilename(), name);
  assert.deepEqual(await readFile(await downloaded.path()), contents);
}

async function share(page, username) {
  await page.getByPlaceholder('Recipient username (e.g. alex.chen)').fill(username);
  await page.getByRole('button', { name: 'Share', exact: true }).click();
  await page.getByText('Shared with ' + username, { exact: true }).first().waitFor();
  await page.locator('.shared-user-item').filter({ hasText: username }).waitFor();
}

async function apiGet(page, url) {
  const token = await page.evaluate(() => sessionStorage.getItem('jwt_token'));
  return page.request.get(new URL(url, page.url()).href, { headers: { Authorization: 'Bearer ' + token } });
}

async function tryDownload(page, fileId) {
  return page.evaluate(async (id) => {
    const { researchFiles } = await import('/src/services/api.js');
    try {
      await researchFiles.download(id);
      return 'accepted';
    } catch (error) {
      return error.message;
    }
  }, fileId);
}

test('client-encrypted sharing, proofs, revocation, and tamper rejection over real HTTP', { timeout: 180_000 }, async () => {
  const app = localOrigin('CLOUDVAULT_TEST_APP_URL');
  const witness = localOrigin('CLOUDVAULT_TEST_WITNESS_URL');
  const browser = await chromium.launch({ executablePath: process.env.CLOUDVAULT_CHROME_PATH });
  try {
    const suffix = randomUUID().slice(0, 8);
    const password = 'Browser-test-' + suffix + '-a7#Z9';
    const revokedName = 'research-revoked-' + suffix;
    const retainedName = 'research-retained-' + suffix;
    const owner = await register(browser, app, witness, 'research-owner-' + suffix, password);
    const revoked = await register(browser, app, witness, revokedName, password);
    const retained = await register(browser, app, witness, retainedName, password);

    await owner.getByRole('button', { name: 'Upload File', exact: true }).first().click();
    const [upload] = await Promise.all([
      owner.waitForResponse((r) => r.request().method() === 'POST' && r.url() === app + '/api/e2ee/files'),
      owner.locator('input[type=file]').setInputFiles({ name, mimeType: 'application/octet-stream', buffer: contents }),
    ]);
    assert.equal(upload.status(), 200, await upload.text());
    const { manifest } = await upload.json();
    assert.equal(manifest.version, 1);
    const filePath = '/api/e2ee/files/' + manifest.fileUid;
    const stored = await apiGet(owner, filePath + '/content?version=1');
    assert.equal(stored.status(), 200);
    const bytes = await stored.body();
    assert.equal(bytes.length, contents.length + 16 * 3);
    assert(!bytes.includes(marker), 'The stored payload is ciphertext');

    await owner.getByRole('button', { name: 'Close modal' }).click();
    await fileRow(owner).getByTitle('More options').click();
    await owner.getByRole('button', { name: 'File details' }).click();
    await owner.getByRole('button', { name: 'Verify Merkle' }).click();
    await owner.getByText('First encrypted chunk verified', { exact: true }).waitFor();
    await owner.getByText(manifest.root, { exact: true }).waitFor();
    await owner.getByText('Downloading checks the entire file.', { exact: true }).waitFor();

    const firstChunkUrl = app + filePath + '/chunks/0?version=1';
    await owner.route(firstChunkUrl, async (route) => {
      const response = await route.fetch();
      const sample = await response.json();
      const original = sample.proof[0].hash;
      sample.proof[0].hash = (original[0] === '0' ? '1' : '0') + original.slice(1);
      await route.fulfill({ response, json: sample });
    });
    await owner.getByRole('button', { name: 'Verify Merkle' }).click();
    await owner.getByRole('alert').filter({ hasText: 'does not match the authenticated root' }).waitFor();
    assert.equal(await owner.getByText(manifest.root, { exact: true }).count(), 0, 'Failed proofs clear the verified root');
    await owner.unroute(firstChunkUrl);
    await owner.getByRole('button', { name: 'Close', exact: true }).click();

    await fileRow(owner).getByTitle('Share & Manage Access').click();
    await share(owner, revokedName);
    await share(owner, retainedName);
    await Promise.all([revoked, retained].map((page) =>
      page.evaluate(() => window.dispatchEvent(new Event('focus')))));
    await download(revoked);
    await download(retained);

    const before = await (await apiGet(retained, filePath)).json();
    const finalChunk = await retained.evaluate(async (fileId) => {
      const { researchFiles } = await import('/src/services/api.js');
      return Array.from(new Uint8Array(await researchFiles.downloadChunk(fileId, 2)));
    }, manifest.fileUid);
    assert.deepEqual(Buffer.from(finalChunk), contents.subarray(2 * 1024 * 1024));

    await retained.route(app + '/api/e2ee/keys?username=*', async (route) => {
      const response = await route.fetch();
      const key = await response.json();
      await route.fulfill({ response, json: { ...key, encryptionKey: 'A'.repeat(43) } });
    });
    assert.match(await tryDownload(retained, manifest.fileUid), /independent key directory/);
    await retained.unroute(app + '/api/e2ee/keys?username=*');

    await retained.route(witness + '/transparency/checkpoint', async (route) => {
      const response = await route.fetch();
      await route.fulfill({ response, json: { size: 0, root: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855' } });
    });
    assert.match(await tryDownload(retained, manifest.fileUid), /outdated key transparency checkpoint/);
    await retained.unroute(witness + '/transparency/checkpoint');

    await owner.locator('.shared-user-item').filter({ hasText: revokedName })
      .getByRole('button', { name: 'Revoke', exact: true }).click();
    const [rotation] = await Promise.all([
      owner.waitForResponse((r) => r.request().method() === 'POST' && r.url().endsWith('/rotate')),
      owner.getByRole('button', { name: 'Revoke Access', exact: true }).click(),
    ]);
    assert.equal(rotation.status(), 200, await rotation.text());
    const head = await (await fetch(witness + '/heads/' + manifest.fileUid)).json();
    assert.equal(head.version, 2);
    assert.equal(head.previous, before.digest);
    assert.equal((await apiGet(revoked, filePath)).status(), 403);
    await download(retained);

    await retained.route(app + filePath, (route) => route.fulfill({ json: before, status: 200 }));
    assert.match(await tryDownload(retained, manifest.fileUid), /freshness|checkpoint|version/);
    await retained.unroute(app + filePath);

    for (const participant of [owner, revoked]) {
      const result = await (await apiGet(participant, '/api/audit')).json();
      for (const eventType of ['FILE_SHARED', 'ACCESS_REVOKED']) {
        assert(result.events.some((event) => event.eventType === eventType
          && event.recipientUsername === revokedName && event.filename === name));
      }
    }

    await retained.evaluate(() => sessionStorage.clear());
    await retained.goto(app + '/login');
    await retained.locator('#login-username').fill(retainedName);
    await retained.locator('#login-password').fill(password);
    await retained.locator('button[type=submit]').click();
    await openWorkspace(retained, app);
    await download(retained);

    const large = await owner.evaluate(async () => {
      const { researchFiles } = await import('/src/services/api.js');
      const block = new Uint8Array(1024 * 1024);
      for (let i = 0; i < block.length; i++) block[i] = (i * 19 + Math.floor(i / 256)) & 255;
      const file = new File(Array(48).fill(block), 'research-48-mib.bin', { type: 'application/octet-stream' });
      const { data } = await researchFiles.upload(file);
      const { plaintext } = await researchFiles.download(data.fileId);
      const digest = async (blob) => Array.from(new Uint8Array(
        await crypto.subtle.digest('SHA-256', await blob.arrayBuffer()),
      ));
      const matches = plaintext.size === file.size &&
        JSON.stringify(await digest(file)) === JSON.stringify(await digest(plaintext));
      await researchFiles.deleteFile(data.fileId);
      return { matches, id: data.fileId };
    });
    assert(large.matches, 'The 48 MiB browser round trip matches the original SHA-256 digest');
    assert.equal((await (await fetch(witness + '/heads/' + large.id)).json()).deleted, true);
    assert.equal((await apiGet(owner, '/api/e2ee/files/' + large.id)).status(), 404);
  } finally {
    await browser.close();
  }
});
