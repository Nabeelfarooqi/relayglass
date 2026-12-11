import assert from 'node:assert/strict';
import { EventEmitter, once } from 'node:events';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { createReplayJob } from '../src/replay-job.mjs';
import { createGateway } from '../src/server.mjs';

test('only an empty same-origin control request can start the fixed replay job', async t => {
  const storageDir = await mkdtemp(join(tmpdir(), 'gateway-replay-'));
  const child = new EventEmitter();
  child.kill = () => {};
  let launches = 0;
  const replayJob = createReplayJob((executable, args, options) => {
    launches++;
    assert.equal(executable, process.execPath);
    assert.deepEqual(args, [fileURLToPath(new URL('../soc/replay.mjs', import.meta.url))]);
    assert.equal(options.shell, false);
    assert.equal(options.stdio, 'ignore');
    return child;
  });
  const server = await createGateway({ storageDir, replayJob });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(async () => {
    await new Promise(resolve => {
      server.close(resolve);
      server.closeAllConnections();
    });
    await rm(storageDir, { recursive: true, force: true });
  });
  const origin = 'http://127.0.0.1:' + server.address().port;
  const url = origin + '/api/soc/replay';
  const headers = { Origin: origin, 'X-Gateway-Control': '1' };
  const job = async () => (await (await fetch(origin + '/api/soc/report')).json()).job;
  assert.equal((await job()).status, 'idle');
  assert.equal((await fetch(url, { method: 'POST', headers: { 'X-Gateway-Control': '1' } })).status, 403);
  assert.equal((await fetch(url, { method: 'POST', headers: { ...headers, Origin: 'https://example.org' } })).status, 403);
  assert.equal((await fetch(url, { method: 'POST', headers: { Origin: origin } })).status, 403);
  assert.equal((await fetch(url + '?id=1', { method: 'POST', headers })).status, 400);
  assert.equal((await fetch(url, { method: 'POST', headers, body: 'parameter' })).status, 400);
  assert.equal(launches, 0);
  const started = await fetch(url, { method: 'POST', headers });
  assert.equal(started.status, 202);
  assert.equal((await started.json()).job.status, 'running');
  assert.equal((await job()).status, 'running');
  assert.equal((await fetch(url, { method: 'POST', headers })).status, 409);
  child.emit('close', 2);
  assert.equal((await job()).status, 'complete');
  assert.equal((await fetch(url, { method: 'POST', headers })).status, 429);
  assert.equal(launches, 1);
});

test('a failed replay returns fixed recovery guidance and releases the worker', () => {
  const child = new EventEmitter();
  let killed = false;
  child.kill = () => { killed = true; };
  const controller = createReplayJob(() => child);
  controller.start();
  controller.stop();
  assert.equal(killed, true);
  child.emit('error', new Error('private details'));
  child.emit('close', 1);
  assert.equal(controller.state().status, 'error');
  assert.match(controller.state().message, /Docker Desktop/);
  assert.doesNotMatch(controller.state().message, /private details/);
});
