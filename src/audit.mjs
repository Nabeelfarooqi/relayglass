import { appendFile } from 'node:fs/promises';
import { randomUUID } from 'node:crypto';

// Flat, one-line JSON for a Wazuh agent. Explicit fields keep filenames, payloads,
// local paths and free text out of the feed. The file ID connects related events.
export async function createAudit(path) {
  await appendFile(path, '', { mode: 0o600 });
  let tail = Promise.resolve();
  return function audit(event, file, httpStatus) {
    const line = JSON.stringify({
      qg_source: 'file-quarantine-gateway',
      qg_event: event,
      qg_time: new Date().toISOString(),
      qg_event_id: randomUUID(),
      qg_file_id: file?.id,
      qg_engine: file?.scan?.engine,
      qg_result: file?.scan?.status,
      qg_attempt: file?.scan?.attempts,
      qg_http: httpStatus,
    });
    // Serialize concurrent writes. A logging fault must never unlock a download.
    tail = tail.then(() => appendFile(path, line + '\n', { mode: 0o600 }))
      .catch(error => console.error('Audit write failed. Event lost.', error.code));
    return tail;
  };
}
