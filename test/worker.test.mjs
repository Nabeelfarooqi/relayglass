import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { createGateway } from '../src/server.mjs';

const clean = { status: 'clean', detail: 'Test scanner finished.' };

async function until(read, message) {
  const deadline = Date.now() + 5000;
  do {
    const result = await read();
    if (result) return result;
    await delay(15);
  } while (Date.now() < deadline);
  assert.fail(message);
}

// Exercise the real intake, storage and worker. Only the external scanner is injectable.
async function lab(t, scan) {
  const storageDir = await mkdtemp(join(tmpdir(), 'worker-test-'));
  const server = await createGateway({ storageDir, engine: scan ? 'clamav' : 'sha256', scan });
  t.after(async () => {
    await new Promise(resolve => {
      server.close(resolve);
      server.closeAllConnections();
    });
    await rm(storageDir, { recursive: true, force: true, maxRetries: 3 });
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const base = `http://127.0.0.1:${server.address().port}/api`;
  const request = (path, options) => fetch(base + path, { signal: AbortSignal.timeout(5000), ...options });
  const state = async () => (await request('/files')).json();

  return {
    storageDir, state,
    async upload(body) {
      const response = await request('/files', { method: 'POST', headers: { 'X-File-Name': 'sample.txt' }, body });
      assert.equal(response.status, 201);
      return (await response.json()).file.id;
    },
    async control(path, expectedError, headers = { 'X-Gateway-Control': '1' }) {
      const response = await request(path, { method: 'POST', headers });
      if (expectedError) assert.equal(response.status, expectedError);
      else assert.ok(response.ok, `${path} returned ${response.status}`);
      return response.json();
    },
    waitFor(id, status) {
      return until(async () => (await state()).files.find(f => f.id === id && f.scan.status === status),
        `File ${id} did not reach ${status}.`);
    },
    async locked(id) {
      await Promise.all(['GET', 'HEAD'].map(async method => {
        const response = await request(`/files/${id}/download`, { method });
        assert.equal(response.status, 423);
        if (method === 'GET') assert.equal(typeof (await response.json()).error, 'string');
        else assert.equal(await response.text(), '');
      }));
    },
  };
}

test('worker controls reject absent or incorrect headers and cross-origin requests', async t => {
  const api = await lab(t);
  await api.control('/worker/pause', 403, {});
  await api.control('/worker/pause', 403, { 'X-Gateway-Control': '0' });
  await api.control('/worker/pause', 403, { 'X-Gateway-Control': '1', Origin: 'https://example.org' });
  assert.equal((await api.state()).worker.paused, false);
});

test('paused uploads wait for resume and match the exact bytes, even with identical names', async t => {
  const api = await lab(t);
  const fixture = 'QUARANTINE-LAB-FIXTURE-v1';
  assert.equal((await api.control('/worker/pause')).worker.paused, true);
  const [first, second] = await Promise.all([api.upload(fixture), api.upload(fixture + '\n')]);
  for (const file of (await api.state()).files) {
    assert.equal(file.scan.status, 'queued');
    assert.equal(file.scan.attempts, 0);
    await api.locked(file.id);
  }
  assert.equal((await api.control('/worker/resume')).worker.paused, false);
  const blocked = await api.waitFor(first, 'blocked');
  const other = await api.waitFor(second, 'no_match');
  assert.equal(blocked.sha256, createHash('sha256').update(fixture).digest('hex'));
  assert.notEqual(blocked.sha256, other.sha256);
  assert.equal(blocked.scan.engine, 'sha256');
  assert.equal(other.status, 'quarantined');
  await Promise.all([api.locked(first), api.locked(second)]);
});

test('concurrent downloads stay locked during a real pending operation and after a clean verdict', async t => {
  const gate = Promise.withResolvers();
  let scanned;
  const api = await lab(t, async bytes => {
    scanned = bytes.toString();
    return gate.promise;
  });
  const id = await api.upload('private artwork');
  await until(() => scanned, 'Scanner did not receive the file.');
  assert.equal(scanned, 'private artwork');
  assert.equal((await api.state()).worker.activeId, id);
  await api.waitFor(id, 'scanning');
  await Promise.all(Array.from({ length: 10 }, () => api.locked(id)));
  gate.resolve(clean);
  assert.equal((await api.waitFor(id, 'clean')).status, 'quarantined');
  await api.locked(id);
});

test('pausing in flight discards a stale clean result and resumes with a fresh attempt', async t => {
  let firstSignal;
  const stale = Promise.withResolvers();
  const fresh = Promise.withResolvers();
  let resumed = false;
  const api = await lab(t, async (bytes, { signal }) => {
    if (firstSignal) {
      resumed = true;
      return fresh.promise;
    }
    firstSignal = signal;
    return stale.promise;
  });
  const id = await api.upload('sample');
  await until(() => firstSignal, 'Scanner did not start.');
  await api.control('/worker/pause');
  assert.ok(firstSignal.aborted);
  await api.waitFor(id, 'queued');
  await api.locked(id);
  await api.control('/worker/resume');
  await until(() => resumed, 'Scanner did not restart.');
  stale.resolve(clean);
  await api.locked(id);
  assert.equal((await api.state()).files[0].scan.status, 'scanning');
  fresh.resolve({ status: 'infected', detail: 'Synthetic test verdict.' });
  assert.equal((await api.waitFor(id, 'infected')).scan.attempts, 2);
  await api.locked(id);
});

test('an unavailable scanner leaves a locked error that can be retried once restored', async t => {
  let online = false;
  const api = await lab(t, async () => {
    if (!online) throw new Error('Offline');
    return clean;
  });
  const id = await api.upload('sample');
  await api.waitFor(id, 'error');
  await api.locked(id);
  online = true;
  await api.control(`/files/${id}/retry`);
  assert.equal((await api.waitFor(id, 'clean')).scan.attempts, 2);
  await api.control(`/files/${id}/retry`, 409);
  await api.locked(id);
});

test('replacing a payload with same-size bytes during scanning invalidates the result', async t => {
  const gate = Promise.withResolvers();
  let started = false;
  const api = await lab(t, async () => {
    started = true;
    return gate.promise;
  });
  const id = await api.upload('first');
  await until(() => started, 'Scanner did not start.');
  await writeFile(join(api.storageDir, id, 'payload'), 'other');
  gate.resolve(clean);
  await api.waitFor(id, 'error');
  await api.locked(id);
});
