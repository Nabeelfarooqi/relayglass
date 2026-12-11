import assert from 'node:assert/strict';
import { once } from 'node:events';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { createAudit } from '../src/audit.mjs';
import { createGateway } from '../src/server.mjs';

test('the SOC feed correlates parallel denials without recording names, bytes or paths', async t => {
  const storageDir = await mkdtemp(join(tmpdir(), 'audit-test-'));
  const path = join(storageDir, 'events.jsonl');
  const audit = await createAudit(path);
  const server = await createGateway({ storageDir, engine: 'sha256', audit });
  t.after(async () => {
    await new Promise(resolve => server.close(resolve));
    await rm(storageDir, { recursive: true, force: true, maxRetries: 3 });
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const base = 'http://127.0.0.1:' + server.address().port + '/api/';
  const control = async action => {
    const response = await fetch(base + 'worker/' + action, { method: 'POST', headers: { 'X-Gateway-Control': '1' } });
    assert.equal(response.status, 200);
    await response.text();
  };
  await control('pause');
  const response = await fetch(base + 'files', {
    method: 'POST', headers: { 'X-File-Name': 'PrivateName.txt' }, body: 'QUARANTINE-LAB-FIXTURE-v1',
  });
  const { file } = await response.json();
  await Promise.all(Array.from({ length: 5 }, async () => {
    const denied = await fetch(base + 'files/' + file.id + '/download');
    assert.equal(denied.status, 423);
    await denied.text();
  }));
  await control('resume');
  let raw;
  for (let i = 0; i < 100; i++) {
    raw = await readFile(path, 'utf8');
    if (raw.includes('"blocked"') && raw.endsWith('\n')) break;
    await delay(25);
  }
  assert.doesNotMatch(raw, /PrivateName|QUARANTINE-LAB|audit-test-|payload/);
  const lines = raw.trim().split('\n').map(line => JSON.parse(line));
  assert.equal(new Set(lines.map(e => e.qg_event_id)).size, 10);
  assert.deepEqual(lines.map(e => e.qg_event), [
    'worker_paused', 'upload', ...Array(5).fill('download_denied'), 'worker_resumed', 'scan', 'scan',
  ]);
  assert.equal(lines.at(-1).qg_result, 'blocked');
  for (const event of lines) {
    assert.equal(event.qg_source, 'file-quarantine-gateway');
    assert.ok(Number.isFinite(Date.parse(event.qg_time)));
    if (!event.qg_event.startsWith('worker_')) assert.equal(event.qg_file_id, file.id);
    if (event.qg_event === 'download_denied') assert.equal(event.qg_http, 423);
  }
});
