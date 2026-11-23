import assert from 'node:assert/strict';
import { once } from 'node:events';
import { mkdtemp, readFile, readdir, rm, stat } from 'node:fs/promises';
import { request } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { createGateway } from '../src/server.mjs';

const maxBytes = 5 * 1024 * 1024;

// Each test gets an isolated storage directory and a real HTTP listener.
async function openLab(t) {
  const storageDir = await mkdtemp(join(tmpdir(), 'quarantine-test-'));
  let server;
  async function start() {
    server = await createGateway({ storageDir });
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    return `http://127.0.0.1:${server.address().port}`;
  }
  async function stop() {
    if (server?.listening) {
      await new Promise((resolve, reject) => {
        server.close((error) => error ? reject(error) : resolve());
        server.closeAllConnections();
      });
    }
  }
  t.after(async () => {
    await stop();
    await rm(storageDir, { recursive: true, force: true });
  });
  return {
    url: await start(),
    storageDir,
    async restart() {
      await stop();
      return start();
    },
  };
}

function upload(url, name, body) {
  return fetch(`${url}/api/files`, {
    method: 'POST',
    headers: { 'X-File-Name': encodeURIComponent(name), 'Content-Type': 'application/octet-stream' },
    body,
  });
}

async function list(url) {
  const response = await fetch(`${url}/api/files`);
  assert.equal(response.status, 200);
  return (await response.json()).files;
}

async function assertLocked(url, id) {
  const response = await fetch(`${url}/api/files/${id}/download`);
  assert.equal(response.status, 423);
  assert.match(response.headers.get('content-type'), /application\/json/);
  const body = await response.text();
  assert.equal(typeof JSON.parse(body).error, 'string');
  return body;
}

test('an uploaded document is listed and its direct download remains locked after restart', async (t) => {
  const lab = await openLab(t);
  const name = 'Résumé artwork.txt';
  const contents = Buffer.from('Sample artwork for the local demo');
  const response = await upload(lab.url, name, contents);
  assert.equal(response.status, 201);
  const { file } = await response.json();
  assert.equal(typeof file.id, 'string');
  assert.ok(file.id.length > 0);
  assert.equal(file.name, name);
  assert.equal(file.size, contents.length);
  assert.equal(file.status, 'quarantined');
  assert.ok(Number.isFinite(Date.parse(file.createdAt)));
  assert.deepEqual(await list(lab.url), [file]);
  await assertLocked(lab.url, file.id);

  const restartedUrl = await lab.restart();
  assert.deepEqual(await list(restartedUrl), [file]);
  assert.deepEqual(await readFile(join(lab.storageDir, file.id, 'payload')), contents);
  await assertLocked(restartedUrl, file.id);
  const unknown = await fetch(`${restartedUrl}/api/files/00000000-0000-4000-8000-000000000000/download`);
  assert.equal(unknown.status, 404);
});

test('an uploaded HTML file cannot be retrieved from the public site or the download endpoint', async (t) => {
  const { url } = await openLab(t);
  const name = 'sample.html';
  const marker = '<p>private-upload-marker</p>';
  const response = await upload(url, name, marker);
  assert.equal(response.status, 201);
  const { file } = await response.json();
  assert.ok(!(await assertLocked(url, file.id)).includes(marker));
  for (const path of [`/${name}`, `/uploads/${name}`, `/storage/${file.id}`, `/storage/${file.id}/payload`, `/storage/${file.id}/${name}`]) {
    const guessed = await fetch(url + path);
    assert.equal(guessed.status, 404, path);
    assert.ok(!(await guessed.text()).includes(marker), path);
  }
});

test('parallel uploads with the same display name remain separate quarantined files', async (t) => {
  const { url } = await openLab(t);
  const entries = await Promise.all(['one', 'two', 'three', 'four'].map(async (contents) => {
    const response = await upload(url, 'artwork.txt', contents);
    assert.equal(response.status, 201);
    return (await response.json()).file;
  }));
  const ids = entries.map((entry) => entry.id);
  assert.equal(new Set(ids).size, entries.length);
  assert.deepEqual((await list(url)).map((entry) => entry.id).sort(), ids.sort());
  await Promise.all(ids.map((id) => assertLocked(url, id)));
});

test('invalid display names and excessive declared sizes leave the file list empty', async (t) => {
  const { url } = await openLab(t);
  for (const name of ['../artwork.txt', 'line\nbreak.txt']) {
    const response = await upload(url, name, 'synthetic');
    assert.equal(response.status, 400);
    assert.equal(typeof (await response.json()).error, 'string');
  }
  const response = await upload(url, 'large.bin', Buffer.alloc(maxBytes + 1));
  assert.equal(response.status, 413);
  assert.deepEqual(await list(url), []);
});

test('the limit accepts exactly 5 MiB', async (t) => {
  const { url } = await openLab(t);
  const response = await upload(url, 'boundary.bin', Buffer.alloc(maxBytes));
  assert.equal(response.status, 201);
  assert.equal((await response.json()).file.size, maxBytes);
});

test('a chunked upload remains unlisted midstream and is rejected when its last byte exceeds the limit', async (t) => {
  const { url } = await openLab(t);
  const req = request(`${url}/api/files`, {
    method: 'POST', headers: { 'X-File-Name': 'chunks.bin', 'Transfer-Encoding': 'chunked' },
  });
  t.after(() => req.destroy());
  const reply = once(req, 'response');
  await new Promise((resolve, reject) => {
    req.write(Buffer.alloc(maxBytes), (error) => error ? reject(error) : resolve());
  });
  assert.deepEqual(await list(url), []);
  req.end(Buffer.from([1]));
  const [response] = await reply;
  response.resume();
  assert.equal(response.statusCode, 413);
  assert.deepEqual(await list(url), []);
});

async function waitUntil(condition, failureMessage) {
  const deadline = Date.now() + 5000;
  do {
    if (await condition()) return;
    await delay(20);
  } while (Date.now() < deadline);
  assert.fail(failureMessage);
}

test('disconnecting during an upload discards the bytes already written to private storage', async (t) => {
  const { url, storageDir } = await openLab(t);
  const req = request(`${url}/api/files`, {
    method: 'POST', headers: { 'X-File-Name': 'cancelled.txt', 'Transfer-Encoding': 'chunked' },
  });
  req.on('error', () => {}); // This client intentionally resets an unfinished request.
  t.after(() => req.destroy());
  req.write('incomplete artwork');
  await waitUntil(async () => {
    const dir = (await readdir(storageDir)).find(name => name.startsWith('.incoming-'));
    if (!dir) return false;
    try {
      return (await stat(join(storageDir, dir, 'payload'))).size > 0;
    } catch (error) {
      if (error.code === 'ENOENT') return false;
      throw error;
    }
  }, 'The partial upload never reached staging.');
  assert.deepEqual(await list(url), []);
  req.destroy();
  await waitUntil(async () => (await readdir(storageDir)).length === 0, 'Staged bytes remained after disconnect.');
  assert.deepEqual(await list(url), []);
});
