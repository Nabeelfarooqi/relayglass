import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { createGateway } from '../src/server.mjs';
import { readReport, reportName, saveReport } from '../src/soc-report.mjs';

function decisions() {
  const utc = new Date().toISOString();
  const first = randomUUID();
  const second = randomUUID();
  return [
    { file: first, utc, event: 'download_denied', rule: 110503, level: 3, privateValue: 'private sample' },
    { file: second, utc, event: 'scan', rule: 110501, level: 7 },
    { file: first, utc, event: 'download_denied', rule: 110504, level: 9 },
  ];
}

test('a completed replay is readable across gateway restarts, including ordinary rule matches', async t => {
  const home = await mkdtemp(join(tmpdir(), 'gateway-findings-'));
  const reportPath = join(home, reportName);
  const storageDir = join(home, 'storage');
  let server;
  async function start() {
    server = await createGateway({ storageDir, reportPath });
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    return 'http://127.0.0.1:' + server.address().port + '/api/soc/report';
  }
  async function stop() {
    if (server?.listening) await new Promise(resolve => {
      server.close(resolve);
      server.closeAllConnections();
    });
  }
  t.after(async () => {
    await stop();
    await rm(home, { recursive: true, force: true });
  });
  const url = await start();
  assert.deepEqual(await (await fetch(url)).json(), { report: null });
  const rows = decisions();
  await saveReport(reportPath, rows);
  const { report } = await (await fetch(url)).json();
  assert.equal(report.engine, 'Wazuh');
  assert.ok(Number.isFinite(Date.parse(report.generatedAt)));
  assert.deepEqual(report.files.map(file => file.id), [rows[0].file, rows[1].file]);
  assert.deepEqual(report.files[0].rows, [
    { utc: rows[0].utc, event: 'download_denied', rule: 110503, level: 3 },
    { utc: rows[2].utc, event: 'download_denied', rule: 110504, level: 9 },
  ]);
  assert.equal((await fetch(url, { method: 'POST' })).status, 404);
  assert.equal((await fetch(url, { headers: { Origin: 'https://example.org' } })).status, 403);
  await stop();
  const next = await start();
  assert.deepEqual((await (await fetch(next)).json()).report, report);
  await saveReport(reportPath, rows.filter(row => row.rule !== 110504));
  const ordinary = (await (await fetch(next)).json()).report;
  assert.deepEqual(ordinary.files.flatMap(file => file.rows.map(row => row.rule)), [110503, 110501]);
});

test('invalid replay data cannot replace a previous result', async t => {
  const home = await mkdtemp(join(tmpdir(), 'gateway-findings-'));
  t.after(() => rm(home, { recursive: true, force: true }));
  const path = join(home, reportName);
  const rows = decisions();
  await saveReport(path, rows);
  const previous = await readReport(path);
  await assert.rejects(saveReport(path, [...rows, { ...rows[0], event: 'private data' }]), /Invalid/);
  await assert.rejects(saveReport(path, Array(257).fill(rows[0])), /Too many/);
  assert.deepEqual(await readReport(path), previous);
  assert.deepEqual(await readdir(home), [reportName]);
});
