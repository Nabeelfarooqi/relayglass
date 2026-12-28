// Offline rule test only. Docker gets the XML and a small, read-only event batch.
// This uses the manager's test engine. It does not deploy an agent or dashboard.
import { spawnSync } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { homedir, tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { strict as assert } from 'node:assert';
import { reportName, saveReport } from '../src/soc-report.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
const verify = process.argv[2] === '--verify';
const readLog = async path => (await readFile(path, 'utf8')).split(/\r?\n/).filter(Boolean).map(line => JSON.parse(line));

// Each logtest batch is replayed at full speed. Restrict input to one recent
// pause/resume cycle and check the original time span independently.
async function latestDrill() {
  const path = join(homedir(), '.file-quarantine-gateway', 'events.jsonl');
  const events = await readLog(path);
  // Skip manual pause cycles that had only one upload.
  let start = -1;
  let uploads = 0;
  for (let i = events.length - 1; i >= 0; i--) {
    if (events[i].qg_event === 'upload') uploads++;
    if (events[i].qg_event === 'worker_resumed') uploads = 0;
    if (events[i].qg_event === 'worker_paused' && uploads === 2) {
      start = i;
      break;
    }
  }
  const resume = events.findIndex((e, i) => i > start && e.qg_event === 'worker_resumed');
  if (start < 0 || resume < 0) throw new Error('Finish Run drill in the gateway first.');
  const ids = events.slice(start, resume).filter(e => e.qg_event === 'upload').map(e => e.qg_file_id);
  const batch = [];
  for (const e of events.slice(start)) {
    if (e !== events[start] && e.qg_event === 'worker_paused') break;
    if (ids.includes(e.qg_file_id)) batch.push(e);
    if (batch.filter(row => row.qg_event === 'download_denied').length === 20) break;
  }
  const success = ids.length === 2 && ids.every(id =>
    batch.filter(e => e.qg_file_id === id && e.qg_event === 'download_denied' && e.qg_http === 423).length === 10);
  if (!success || !batch.some(e => e.qg_result === 'blocked') || !batch.some(e => e.qg_result === 'no_match')) {
    throw new Error('The latest pause cycle is incomplete. Click Run drill and wait for both results.');
  }
  const times = batch.map(e => Date.parse(e.qg_time));
  if (!(Math.max(...times) - Math.min(...times) < 60000)) throw new Error('Drill exceeds 60 seconds. Run it again.');
  return batch;
}

async function runManager(events) {
  const dir = await mkdtemp(join(tmpdir(), 'gateway-wazuh-'));
  try {
    const file = join(dir, 'batch.jsonl');
    await writeFile(file, events.map(e => JSON.stringify(e)).join('\n') + '\n', { mode: 0o600 });
    const image = 'wazuh/wazuh-manager:4.14.11';
    console.log('Replaying ' + events.length + ' events through ' + image + '. The first image download can take several minutes.');
    const child = spawnSync('docker', [
      'run', '--rm', '-i', '--network', 'none', '--entrypoint', '/bin/bash',
      '--mount', 'type=bind,src=' + join(root, 'soc', 'gateway_rules.xml') + ',dst=/tmp/rules.xml,readonly',
      '--mount', 'type=bind,src=' + file + ',dst=/tmp/fixtures.jsonl,readonly', image, '-s',
    ], {
      input: await readFile(join(root, 'scripts', 'wazuh-engine.sh'), 'utf8'),
      encoding: 'utf8', stdio: ['pipe', 'pipe', 'inherit'], maxBuffer: 4 * 1024 * 1024,
    });
    if (child.error?.code === 'ENOENT') throw new Error('Start Docker Desktop with Linux containers, then retry.');
    if (child.error) throw child.error;
    if (child.status !== 0) {
      console.error(child.stdout.slice(-1500));
      throw new Error('The isolated Wazuh manager did not complete the test.');
    }
    const results = child.stdout.split('**Phase 3:').slice(1).map(phase => {
      const id = phase.match(/\bid: '(\d+)'/)?.[1];
      const level = phase.match(/\blevel: '(\d+)'/)?.[1];
      if (!id || !level) throw new Error('Unexpected Wazuh output.');
      return { rule: Number(id), level: Number(level) };
    });
    if (results.length !== events.length) throw new Error('Wazuh did not return one decision per event. Check the installed rules.');
    return results;
  } finally {
    await rm(dir, { recursive: true, force: true, maxRetries: 3 });
  }
}

async function main() {
  const events = verify ? await readLog(join(root, 'soc', 'fixtures.jsonl')) : await latestDrill();
  if (verify) {
    // Five denials, five fresh IDs. A rule counting across files will fail this control.
    for (let i = 0; i < 5; i++) events.push({
      ...events[3], qg_file_id: String(4 + i).repeat(8) + '-7777-4444-8888-111111111111',
      qg_event_id: crypto.randomUUID(),
    });
  }
  if (verify) {
    // Added last, so the numbered checks above keep their positions.
    for (const [qg_event, qg_http] of [['released', 200], ['reviewer_rejected', 401]]) {
      events.push({ ...events[0], qg_event, qg_http, qg_result: 'clean', qg_event_id: crypto.randomUUID() });
    }
  }
  const decisions = await runManager(events);
  const rows = decisions.map((result, index) => ({
    utc: events[index].qg_time, file: events[index].qg_file_id, event: events[index].qg_event, ...result,
  }));
  console.table(rows);
  if (verify) {
    const expected = [110500, 110501, 110502, 110503, 110503, 110503, 110503, 110504, ...Array(5).fill(110503), 110505, 110506];
    assert.deepEqual(decisions.map(d => d.rule), expected);
    assert.deepEqual(decisions.map(d => d.level), [3, 7, 5, 3, 3, 3, 3, 9, 3, 3, 3, 3, 3, 5, 8]);
    console.log('Wazuh passed the same-file threshold, five-file negative control and reviewer events.');
  } else {
    await saveReport(join(homedir(), '.file-quarantine-gateway', reportName), rows);
    console.log('Saved the completed replay to the gateway console.');
    const correlated = new Set(rows.filter(row => row.rule === 110504).map(row => row.file));
    console.log('Files with a repeated-denial alert (110504): ' + correlated.size + ' of 2.');
    console.log('Compare these IDs with Save timeline. Replay time is compressed. This is an offline rule check.');
    if (correlated.size !== 2) process.exitCode = 2;
  }
}

main().catch(error => {
  console.error(error.code === 'ENOENT' ? 'Run the gateway drill first. Extract the full project before replay.' : error.message);
  process.exitCode = 1;
});
