import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { createGateway } from '../src/server.mjs';

test('startup migrates v0.1, recovers interrupted scans and preserves completed evidence', async t => {
  const storageDir = await mkdtemp(join(tmpdir(), 'restart-test-'));
  const bytes = 'QUARANTINE-LAB-FIXTURE-v1';
  const sha256 = createHash('sha256').update(bytes).digest('hex');
  const seed = async (status, missing = false, engine = 'sha256') => {
    const id = randomUUID();
    const createdAt = new Date().toISOString();
    const file = { id, name: 'demo.txt', createdAt, status: 'quarantined', size: bytes.length };
    if (status) {
      file.sha256 = sha256;
      file.scan = { status, engine, attempts: 1, updatedAt: createdAt, detail: 'Prior attempt' };
      file.history = [{ at: createdAt, event: 'Prior attempt' }];
    }
    await mkdir(join(storageDir, id));
    if (!missing) await writeFile(join(storageDir, id, 'payload'), bytes);
    await writeFile(join(storageDir, id, 'metadata.json'), JSON.stringify(file));
    return file;
  };
  const [legacy, interrupted, complete, missing, switched] = await Promise.all([
    seed(null), seed('scanning'), seed('blocked'), seed(null, true), seed('scanning', false, 'clamav'),
  ]);
  const server = await createGateway({ storageDir, engine: 'sha256' });
  t.after(async () => {
    await new Promise(resolve => server.close(resolve));
    await rm(storageDir, { recursive: true, force: true, maxRetries: 3 });
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const base = 'http://127.0.0.1:' + server.address().port + '/api/files';
  let files;
  for (let i = 0; i < 100; i++) {
    const response = await fetch(base);
    assert.equal(response.status, 200);
    files = (await response.json()).files;
    if (files.every(f => ['blocked', 'error'].includes(f.scan.status))) break;
    await delay(25);
  }
  const stored = file => files.find(f => f.id === file.id);
  assert.equal(files.length, 5);
  assert.equal(stored(legacy).sha256, sha256);
  assert.equal(stored(legacy).scan.status, 'blocked');
  assert.equal(stored(interrupted).scan.attempts, 2);
  assert.equal(stored(interrupted).scan.status, 'blocked');
  assert.match(stored(interrupted).history[1].event, /recovered/);
  assert.deepEqual(stored(complete), complete);
  assert.equal(stored(missing).scan.status, 'error');
  assert.equal(stored(switched).scan.status, 'error');
  assert.match(stored(switched).scan.detail, /Scanner changed/);
  for (const file of files) {
    assert.deepEqual(JSON.parse(await readFile(join(storageDir, file.id, 'metadata.json'))), file);
    const response = await fetch(base + '/' + file.id + '/download');
    assert.equal(response.status, 423);
    await response.text();
  }
});

test('an unknown scanner never falls back to the hash drill', async t => {
  const storageDir = await mkdtemp(join(tmpdir(), 'unknown-engine-'));
  t.after(() => rm(storageDir, { recursive: true, force: true }));
  await assert.rejects(createGateway({ storageDir, engine: 'clamav-typo' }), /GATEWAY_SCANNER/);
});
