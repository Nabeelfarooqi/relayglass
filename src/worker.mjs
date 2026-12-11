import { createHash, randomUUID } from 'node:crypto';
import { readFile, rename, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { retryFileAccess } from './storage.mjs';
import { blockedHashes } from './blocked-hashes.mjs';
import { scanClamd } from './clamd.mjs';

const digest = bytes => createHash('sha256').update(bytes).digest('hex');

function checkFingerprint(bytes) {
  return blockedHashes.has(digest(bytes))
    ? { status: 'blocked', detail: 'Exact match for a blocked training sample.' }
    : { status: 'no_match', detail: 'No blocked fingerprint matched. Antivirus has not cleared this file.' };
}

export function transition(file, engine, status, detail) {
  const at = new Date().toISOString();
  const attempts = (file.scan?.attempts ?? 0) + Number(status === 'scanning');
  return {
    ...file, status: 'quarantined',
    scan: { engine, status, attempts, detail, updatedAt: at },
    history: [...(file.history ?? []).slice(-49), { at, event: detail }],
  };
}

// Only one worker owns this directory. Replace metadata atomically so readers
// see either the preceding state or the complete new record, never half a JSON file.
export function createWorker({ storageDir, engine, scan, metadata, list, audit }) {
  if (engine !== 'sha256' && engine !== 'clamav') throw new Error('Choose sha256 or clamav for GATEWAY_SCANNER.');
  const inspect = scan ?? (engine === 'clamav' ? scanClamd : checkFingerprint);
  const allowed = engine === 'clamav' ? ['infected', 'clean'] : ['blocked', 'no_match'];
  const pending = new Set();
  let paused = false;
  let stopped = false;
  let active = null;
  let tail = Promise.resolve();
  const state = () => ({ engine, paused, activeId: active?.file.id ?? null });
  const bytesOf = file => retryFileAccess(() => readFile(join(storageDir, file.id, 'payload')));

  // Serialize state changes, never a network wait. Pause can interrupt a
  // running scan. A late answer must still own the exact same attempt.
  function serial(fn) {
    const next = tail.then(fn);
    tail = next.catch(() => {});
    return next;
  }

  async function save(file, status, detail) {
    const next = transition(file, engine, status, detail);
    const directory = join(storageDir, file.id);
    const temp = join(directory, '.meta-' + randomUUID());
    try {
      await writeFile(temp, JSON.stringify(next), { flag: 'wx', mode: 0o600 });
      await retryFileAccess(() => rename(temp, join(directory, 'metadata.json')));
    } catch (error) {
      await rm(temp, { force: true, maxRetries: 3 }).catch(() => {});
      throw error;
    }
    await audit('scan', next);
    return next;
  }

  function halt(error) {
    paused = true;
    console.error('Worker stopped. Check private storage and restart.', error.syscall ?? 'storage', error.code ?? 'Storage error');
  }

  async function run(job) {
    const { file, controller: { signal } } = job;
    let result;
    const changed = { status: 'error', detail: 'Stored bytes differ from the upload. Keep locked and investigate.' };
    try {
      const bytes = await bytesOf(file);
      signal.throwIfAborted();
      if (digest(bytes) !== file.sha256) {
        result = changed;
      } else {
        result = await inspect(bytes, { signal });
        signal.throwIfAborted();
        if (!allowed.includes(result?.status) || typeof result.detail !== 'string') {
          throw new Error('Unknown verdict');
        }
        if (digest(await bytesOf(file)) !== file.sha256) result = changed;
      }
    } catch {
      if (signal.aborted) return;
      result = { status: 'error', detail: engine === 'clamav'
        ? 'Scan failed. Check local ClamAV and the stored file, then retry.'
        : 'Scan failed. Check the stored file, then retry.' };
    }
    await serial(async () => {
      if (active !== job || signal.aborted || stopped) return;
      await save(file, result.status, result.detail);
      active = null;
      schedule();
    });
  }

  function schedule() {
    serial(async () => {
      if (stopped || paused || active || !pending.size) return;
      const id = pending.values().next().value;
      const file = await save(await metadata(id), 'scanning',
        engine === 'clamav' ? 'Sending file bytes to local ClamAV.' : 'Checking the SHA-256 fingerprint.');
      pending.delete(id);
      if (stopped) return;
      active = { file, controller: new AbortController() };
      run(active).catch(halt);
    }).catch(halt);
  }

  function enqueue(id) {
    pending.add(id);
    schedule();
  }

  async function recover() {
    for (let file of (await list()).reverse()) {
      if (stopped) break;
      if (!file.scan) {
        // An upload from v0.1 had no recorded digest. Establish a baseline now.
        try {
          file.sha256 = digest(await bytesOf(file));
        } catch {
          await save(file, 'error', 'Legacy upload unavailable. No fingerprint could be recorded.');
          continue;
        }
        file = await save(file, 'queued', 'First fingerprint recorded for a legacy upload.');
      } else if (['queued', 'scanning'].includes(file.scan.status) && file.scan.engine !== engine) {
        await save(file, 'error', 'Scanner changed on restart. Review the current engine before retrying.');
        continue;
      } else if (file.scan.status === 'scanning') {
        file = await save(file, 'queued', 'Interrupted scan recovered on startup.');
      }
      if (file.scan.status === 'queued') pending.add(file.id);
    }
    schedule();
  }

  function pause() {
    return serial(async () => {
      paused = true;
      await audit('worker_paused');
      if (active) {
        const job = active;
        job.controller.abort();
        await save(job.file, 'queued', 'Scan interrupted. Waiting for resume.');
        pending.add(job.file.id);
        active = null;
      }
      return state();
    });
  }

  function resume() {
    return serial(async () => {
      paused = false;
      await audit('worker_resumed');
      schedule();
      return state();
    });
  }

  function retry(id) {
    return serial(async () => {
      const file = await metadata(id);
      if (file.scan.status !== 'error') return null;
      const next = await save(file, 'queued', 'Retry requested.');
      enqueue(id);
      return next;
    });
  }

  function stop() {
    stopped = true;
    active?.controller.abort();
  }

  return { recover, state, enqueue, pause, resume, retry, stop };
}
