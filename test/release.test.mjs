import assert from 'node:assert/strict';
import { once } from 'node:events';
import { mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { createReviewer, loadReviewer } from '../src/reviewer.mjs';
import { createGateway } from '../src/server.mjs';

// The real gateway, worker and reviewer check. Only the antivirus verdict is chosen by the test.
async function lab(t, verdict) {
  const home = await mkdtemp(join(tmpdir(), 'release-test-'));
  const storageDir = join(home, 'storage');
  const events = [];
  const { reviewer, newCode } = await loadReviewer(join(home, 'reviewer'));
  const server = await createGateway({
    storageDir, engine: 'clamav', reviewer, scan: () => ({ status: verdict, detail: 'Test verdict.' }),
    audit: async (event, file, http) => { events.push([event, http]); },
  });
  t.after(async () => {
    await new Promise(resolve => { server.close(resolve); server.closeAllConnections(); });
    await rm(home, { recursive: true, force: true, maxRetries: 3 });
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const base = `http://127.0.0.1:${server.address().port}`;
  const files = async () => (await (await fetch(base + '/api/files')).json()).files;
  return {
    storageDir, events, code: newCode,
    async upload(name, body) {
      const response = await fetch(base + '/api/files', { method: 'POST', body,
        headers: { 'X-File-Name': encodeURIComponent(name) } });
      const { file } = await response.json();
      for (let i = 0; i < 200 && (await files()).find(f => f.id === file.id).scan.status !== verdict; i++) await delay(15);
      return file.id;
    },
    download: (id, code, options = {}) => fetch(`${base}/api/files/${id}/download`, {
      ...options, headers: { ...(code && { Authorization: 'Bearer ' + code }), ...options.headers },
    }),
  };
}

test('a reviewer gets the exact bytes of a clean file, as a download', async t => {
  const gateway = await lab(t, 'clean');
  const id = await gateway.upload("Résumé (final)'s.html", '<script>alert(1)</script>');
  const response = await gateway.download(id, gateway.code);
  assert.equal(response.status, 200);
  assert.equal(await response.text(), '<script>alert(1)</script>');
  assert.equal(response.headers.get('content-type'), 'application/octet-stream');
  assert.equal(response.headers.get('x-content-type-options'), 'nosniff');
  const disposition = response.headers.get('content-disposition');
  assert.match(disposition, /^attachment; filename\*=UTF-8''[\w%.-]+$/);
  assert.equal(decodeURIComponent(disposition.split("''")[1]), "Résumé (final)'s.html");
  assert.deepEqual(gateway.events.at(-1), ['released', 200]);
  assert.equal((await gateway.download(id, gateway.code, { method: 'HEAD' })).headers.get('content-length'), '25');
});

test('without a reviewer code a clean file stays locked', async t => {
  const gateway = await lab(t, 'clean');
  const id = await gateway.upload('a.txt', 'clean bytes');
  const response = await gateway.download(id);
  assert.equal(response.status, 423);
  assert.doesNotMatch(await response.text(), /clean bytes/);
  assert.deepEqual(gateway.events.at(-1), ['download_denied', 423]);
});

test('a reviewer cannot release an infected file', async t => {
  const gateway = await lab(t, 'infected');
  const id = await gateway.upload('a.txt', 'bad bytes');
  assert.equal((await gateway.download(id, gateway.code)).status, 423);
});

test('a file changed after its scan is not released', async t => {
  const gateway = await lab(t, 'clean');
  const id = await gateway.upload('a.txt', 'scanned bytes');
  await writeFile(join(gateway.storageDir, id, 'payload'), 'swapped bytes');
  const response = await gateway.download(id, gateway.code);
  assert.equal(response.status, 423);
  assert.doesNotMatch(await response.text(), /swapped bytes/);
});

test('another website cannot use a stolen code', async t => {
  const gateway = await lab(t, 'clean');
  const id = await gateway.upload('a.txt', 'clean bytes');
  const response = await gateway.download(id, gateway.code, { headers: { Origin: 'https://evil.example' } });
  assert.equal(response.status, 403);
});

test('five wrong codes lock the check, and each one is recorded', async t => {
  const gateway = await lab(t, 'clean');
  const id = await gateway.upload('a.txt', 'clean bytes');
  for (let i = 0; i < 5; i++) assert.equal((await gateway.download(id, 'guess-' + i)).status, 401);
  const locked = await gateway.download(id, gateway.code);
  assert.equal(locked.status, 401);
  assert.match((await locked.json()).error, /15 minutes/);
  assert.equal(gateway.events.filter(([event]) => event === 'reviewer_rejected').length, 6);
});

test('the lock ends after 15 minutes and a correct code resets the count', async t => {
  const home = await mkdtemp(join(tmpdir(), 'reviewer-test-'));
  t.after(() => rm(home, { recursive: true, force: true }));
  const path = join(home, 'reviewer');
  const { newCode } = await loadReviewer(path);
  assert.match(newCode, /^([0-9a-f]{6}-){4}[0-9a-f]{6}$/);
  const saved = await readFile(path, 'utf8');
  assert.doesNotMatch(saved, new RegExp(newCode));
  if (process.platform !== 'win32') assert.equal((await stat(path)).mode & 0o777, 0o600);
  assert.equal((await loadReviewer(path)).newCode, undefined);

  let time = 0;
  const reviewer = createReviewer(saved, () => time);
  const right = 'Bearer ' + newCode;
  for (let i = 0; i < 4; i++) assert.equal(reviewer.check('Bearer no'), 'wrong');
  assert.equal(reviewer.check(right), 'authorized');
  for (let i = 0; i < 5; i++) assert.equal(reviewer.check('Basic abc'), 'wrong');
  assert.equal(reviewer.check(right), 'locked');
  time += 15 * 60_000;
  assert.equal(reviewer.check(right), 'authorized');
  assert.equal(reviewer.check(undefined), 'missing');
  assert.throws(() => createReviewer('short'), /damaged/);
});
