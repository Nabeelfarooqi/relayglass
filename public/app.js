const el = id => document.getElementById(id);
const delay = ms => new Promise(resolve => setTimeout(resolve, ms));
const route = id => '/api/files/' + encodeURIComponent(id);
const download = id => route(id) + '/download';
const engines = { sha256: 'SHA-256 blocklist', clamav: 'ClamAV' };
const verdicts = {
  queued: 'Queued', scanning: 'Scanning', blocked: 'Blocked', no_match: 'No match',
  clean: 'Clean', infected: 'Infected', error: 'Scan error',
};
let files = [];
let worker;
let selectedId;
let busy = false;
let checking = false;
let requestVersion = 0;
let refreshing = false;
let evidence;

function show(id, message, error = false) {
  const target = el(id);
  target.textContent = message;
  target.classList.toggle('error', error);
}

function span(className, value) {
  const item = document.createElement('span');
  item.className = className;
  item.textContent = value;
  return item;
}

function badge(element, status) {
  element.dataset.status = status;
  element.textContent = verdicts[status] ?? 'Unknown';
}

function controls() {
  const disabled = busy || !worker;
  for (const id of ['toggle-worker', 'upload', 'file', 'retry']) el(id).disabled = disabled;
  el('refresh').disabled = busy;
  el('check').disabled = disabled || checking;
  const reason = !worker ? 'Connect to the gateway to run the drill.'
    : worker.engine !== 'sha256' ? 'The drill uses the SHA-256 blocklist. Restart in the default mode to run it.'
    : worker.paused ? 'Resume the scanner before starting the drill.'
    : worker.activeId || files.some(f => f.scan?.status === 'queued') ? 'Waiting for the queue to finish.'
    : '';
  el('drill').disabled = disabled || Boolean(reason);
  if (!busy) show('drill-info', reason || 'Two files, 20 download requests');
}

function inspect(id) {
  if (id !== selectedId) {
    show('response', '');
    show('copy-hash', 'Copy hash');
  }
  selectedId = id;
  for (const button of el('file-list').querySelectorAll('button')) {
    button.setAttribute('aria-pressed', String(button.dataset.id === id));
  }
  const file = files.find(item => item.id === id);
  el('download-check').hidden = !file;
  el('welcome').hidden = Boolean(file);
  if (!file) return;
  const scan = file.scan;
  show('selected-name', file.name);
  show('request-path', 'GET ' + download(file.id));
  badge(el('verdict'), scan?.status);
  show('detail', scan?.detail || 'No scan details recorded.');
  show('scan-engine', engines[scan?.engine] ?? 'Unknown');
  show('attempts', scan?.attempts ?? 0);
  show('hash', file.sha256 || 'Unavailable');
  el('copy-hash').hidden = !file.sha256;
  el('retry').hidden = scan?.status !== 'error';
  const events = (file.history || []).map(entry => {
    const row = document.createElement('li');
    const time = document.createElement('time');
    time.dateTime = entry.at;
    time.title = entry.at;
    time.textContent = entry.at.slice(11, 19);
    row.append(time, span('', entry.event));
    return row;
  });
  el('history').replaceChildren(...events);
}

function renderFiles(next, preferredId) {
  const changed = JSON.stringify(files) !== JSON.stringify(next);
  if (changed) {
    const focused = document.activeElement?.dataset.id;
    files = next;
    const rows = files.map(file => {
      const row = document.createElement('li');
      const button = document.createElement('button');
      button.className = 'file-row';
      button.dataset.id = file.id;
      const info = span('file-info', '');
      const name = span('file-name', file.name);
      name.dir = 'auto';
      const size = file.size === 1 ? '1 byte' : file.size.toLocaleString() + ' bytes';
      info.append(name, span('file-meta', size + ' / ' + file.createdAt.slice(11, 19) + ' UTC'));
      const state = span('badge', '');
      badge(state, file.scan?.status);
      button.append(info, state);
      button.addEventListener('click', () => inspect(file.id));
      row.append(button);
      return row;
    });
    el('file-list').replaceChildren(...rows);
    if (focused) rows.find(r => r.firstChild.dataset.id === focused)?.firstChild.focus({ preventScroll: true });
  }
  show('list-status', files.length);
  el('empty').hidden = files.length > 0;
  show('empty', 'No files in quarantine yet.');
  if (!changed && !preferredId) return;
  const target = preferredId ?? selectedId;
  inspect(files.some(f => f.id === target) ? target : files[0]?.id);
  if (preferredId) el('file-list').scrollTop = 0;
}

async function api(path, options = {}) {
  const response = await fetch(path, { cache: 'no-store', signal: AbortSignal.timeout(15000), ...options });
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || 'HTTP ' + response.status);
  return data;
}

const control = path => api(path, { method: 'POST', headers: { 'X-Gateway-Control': '1' } });
const upload = (name, body) => api('/api/files', {
  method: 'POST',
  headers: { 'Content-Type': 'application/octet-stream', 'X-File-Name': encodeURIComponent(name) },
  body,
});

async function refresh(preferredId) {
  const version = ++requestVersion;
  refreshing = true;
  try {
    const data = await api('/api/files');
    if (version !== requestVersion) return;
    worker = data.worker;
    const state = worker.paused ? 'paused' : worker.activeId ? 'scanning' : 'running';
    el('worker-state').dataset.state = state;
    const label = worker.paused ? 'Scanner paused' : worker.activeId ? 'Scanning' : 'Scanner running';
    if (el('worker-state').textContent !== label) show('worker-state', label);
    show('engine', engines[worker.engine]);
    show('toggle-label', worker.paused ? 'Resume scanner' : 'Pause scanner');
    el('toggle-icon').setAttribute('href', worker.paused ? '#play' : '#pause');
    el('hash-key').hidden = worker.engine !== 'sha256';
    el('av-key').hidden = worker.engine !== 'clamav';
    show('connection-error', '');
    renderFiles(data.files, preferredId);
    return data;
  } catch (error) {
    if (version !== requestVersion) return;
    worker = undefined;
    show('worker-state', 'Disconnected');
    el('worker-state').dataset.state = 'offline';
    show('connection-error', 'Cannot refresh the gateway. Displayed results may be stale. ' + error.message, true);
  } finally {
    if (version === requestVersion) {
      refreshing = false;
      controls();
    }
  }
}

// Serialize operator actions. An old poll must never overwrite a newer response.
async function perform(action, target = 'upload-status') {
  if (busy) return;
  busy = true;
  requestVersion++;
  controls();
  try {
    await action();
  } catch (error) {
    show(target, error.message, true);
  } finally {
    await refresh();
    busy = false;
    controls();
  }
}

el('refresh').addEventListener('click', () => refresh());
el('toggle-worker').addEventListener('click', () => perform(async () => {
  await control(worker.paused ? '/api/worker/resume' : '/api/worker/pause');
  show('upload-status', '');
}));
el('retry').addEventListener('click', () => perform(async () => {
  await control(route(selectedId) + '/retry');
  show('upload-status', '');
}));
el('file').addEventListener('change', () => {
  show('file-label', el('file').files[0]?.name || 'Choose a sample file');
  show('upload-status', '');
});
el('upload-form').addEventListener('submit', event => {
  event.preventDefault();
  const file = el('file').files[0];
  if (!file) return;
  if (file.size > 5 * 1024 * 1024) return show('upload-status', 'Choose a file up to 5 MiB.', true);
  perform(async () => {
    show('upload-status', 'Uploading…');
    const result = await upload(file.name, file);
    el('file').value = '';
    show('file-label', 'Choose a sample file');
    show('upload-status', result.file.name + ' entered quarantine.');
    await refresh(result.file.id);
  });
});

el('copy-hash').addEventListener('click', async () => {
  const id = selectedId;
  try {
    await navigator.clipboard.writeText(el('hash').textContent);
    if (id === selectedId) show('copy-hash', 'Copied');
  } catch {
    if (id === selectedId) {
      window.getSelection().selectAllChildren(el('hash'));
      show('copy-hash', 'Copy manually');
    }
  }
});

async function probe(id) {
  const response = await fetch(download(id), {
    cache: 'no-store', redirect: 'manual', signal: AbortSignal.timeout(5000),
  });
  // Measure the server response without saving or displaying file contents.
  await response.body?.cancel();
  return response.status;
}

el('check').addEventListener('click', async () => {
  const id = selectedId;
  checking = true;
  controls();
  show('response', 'Checking the direct link…');
  try {
    const status = await probe(id);
    if (selectedId !== id) return;
    show('response', status === 423 ? 'HTTP 423 — Download locked.' : 'Unexpected HTTP ' + status, status !== 423);
  } catch (error) {
    if (selectedId === id) show('response', 'Check failed. ' + error.message, true);
  } finally {
    checking = false;
    controls();
  }
});

// Five paired GETs per phase. A timeout, 404 or redirect never counts as a lock.
async function checkPair(ids, phase) {
  let locked = 0;
  for (let round = 0; round < 5; round++) {
    const statuses = await Promise.all(ids.map(async id => {
      const status = await probe(id).catch(() => 'network error');
      evidence.requests.push({ phase: phase === 'during' ? 'paused' : 'recovered',
        id, status, at: new Date().toISOString() });
      return status;
    }));
    locked += statuses.filter(code => code === 423).length;
    show(phase, locked + ' / ' + (round + 1) * 2 + ' locked');
    if (statuses.some(code => code !== 423)) {
      el(phase).dataset.unexpected = 'true';
      throw new Error('Expected HTTP 423 for both links. Received ' + statuses.join(' and ') + '.');
    }
    if (round < 4) await delay(200);
  }
}

function incidentTimeline({ startedAt, finishedAt, files, requests, passed }) {
  const count = list => list.filter(r => r.status === 423).length + ' of ' + list.length;
  const lines = [
    '# Incident timeline for the quarantine drill', '',
    'Authorized simulation with harmless samples. The browser generated the repeated requests. They do not establish malicious intent.', '',
    '**UTC window**  ' + startedAt + ' through ' + finishedAt, '',
    '**Gateway result**  ' + (passed ? 'Drill passed.' : 'Incomplete or unexpected result. Review the evidence.') +
      ' The browser recorded HTTP 423 on ' + count(requests) + ' download attempts in this run.', '',
    '## Files under review', '',
  ];
  const events = [];
  for (const file of files) {
    const checks = requests.filter(r => r.id === file.id);
    lines.push('### ' + file.name, '',
      '- File ID `' + file.id + '`',
      '- SHA-256 `' + file.sha256 + '`',
      '- Fingerprint verdict at last observation — ' + verdicts[file.scan.status],
      '- HTTP 423 responses — ' + count(checks), '');
    for (const entry of file.history) {
      events.push({ at: entry.at, id: file.id, detail: entry.event });
    }
  }
  for (const request of requests) {
    const result = request.status === 0 ? 'unreadable response' :
      typeof request.status === 'number' ? 'HTTP ' + request.status : request.status;
    events.push({ at: request.at, id: request.id, detail: 'Download GET (' + request.phase + ') — ' + result });
  }
  lines.push('## Event timeline', '',
    'Scan events use the gateway clock. Request results use the browser clock. All times are UTC.', '',
    '| UTC | File ID | Observation |', '| --- | --- | --- |');
  for (const event of events.sort((a, b) => a.at.localeCompare(b.at))) {
    lines.push('| ' + event.at + ' | `' + event.id + '` | ' + event.detail + ' |');
  }
  lines.push('', '## Response and verification', '',
    '1. Keep the samples quarantined. Preserve the JSON evidence and review any response other than HTTP 423.',
    '2. In Wazuh, filter by each file ID above using `data.qg_file_id` and `rule.id:110504`. The lab rule looks for five HTTP 423 denials for one file ID within 60 seconds.',
    '3. Compare alert times and file IDs with the gateway records. This report does not verify Wazuh alerts. If a match is missing, check event ingestion and rule loading before closing the case.', '',
    '## Analyst follow-up', '',
    '- [ ] Record the observed Wazuh alert IDs or explain any missing matches.',
    '- [ ] Decide whether to close this drill or investigate a discrepancy. Cite one timestamp and the corresponding file ID.', '');
  return lines.join('\n');
}

function saveReport(content, type, extension) {
  const downloadLink = document.createElement('a');
  const blob = new Blob([content], { type });
  downloadLink.href = URL.createObjectURL(blob);
  downloadLink.download = 'quarantine-drill-' + evidence.startedAt.replace(/[:.]/g, '-') + extension;
  downloadLink.click();
  setTimeout(() => URL.revokeObjectURL(downloadLink.href), 30000);
}

el('evidence').addEventListener('click', () =>
  saveReport(JSON.stringify(evidence, null, 2), 'application/json', '.json'));
el('timeline').addEventListener('click', () =>
  saveReport(incidentTimeline(evidence), 'text/markdown;charset=utf-8', '.md'));

async function drill() {
  evidence = { startedAt: new Date().toISOString(), engine: 'sha256', files: [], requests: [], passed: false };
  el('result').hidden = false;
  el('evidence').hidden = true;
  el('timeline').hidden = true;
  el('drill-panel').dataset.active = 'true';
  show('drill-label', 'Running…');
  for (const id of ['during', 'after']) {
    show(id, '—');
    el(id).dataset.unexpected = 'false';
  }
  let resumeNeeded = false;
  try {
    const before = await refresh();
    if (!before || worker.paused || worker.activeId || worker.engine !== 'sha256') {
      throw new Error('Wait for the SHA-256 scanner to be running and idle.');
    }
    show('drill-status', 'Pausing the scanner and uploading both samples…');
    await control('/api/worker/pause');
    resumeNeeded = true;
    const regular = (await upload('artwork.txt', 'Sample artwork')).file.id;
    const flagged = (await upload('flagged-demo.txt', 'QUARANTINE-LAB-FIXTURE-v1')).file.id;
    const ids = [regular, flagged];
    // Retain only this drill's synthetic records, never unrelated uploads.
    const snapshots = () => files.filter(file => ids.includes(file.id));
    const status = id => files.find(file => file.id === id)?.scan?.status;
    const queued = () => worker.paused && ids.every(id => status(id) === 'queued');
    if (!await refresh(flagged) || !queued()) throw new Error('Could not confirm both queued files.');
    evidence.files = snapshots();
    show('drill-status', 'Scanner paused. Testing both direct links while the files wait…');
    await checkPair(ids, 'during');
    if (!await refresh() || !queued()) throw new Error('Queue changed during the drill.');

    show('drill-status', 'Resuming the scanner and waiting for both verdicts…');
    await control('/api/worker/resume');
    resumeNeeded = false;
    const deadline = Date.now() + 10000;
    do {
      if (!await refresh() || worker.paused) throw new Error('Scanner recovery interrupted.');
      if (!ids.some(id => ['scanning', 'queued'].includes(status(id)))) break;
      await delay(150);
    } while (Date.now() < deadline);
    evidence.files = snapshots();
    if (status(regular) !== 'no_match' || status(flagged) !== 'blocked') {
      throw new Error('Unexpected scan result. Inspect artwork.txt and flagged-demo.txt in quarantine.');
    }
    show('drill-status', 'One fingerprint matched. Retesting both links after recovery…');
    await checkPair(ids, 'after');
    evidence.passed = true;
    const count = evidence.requests.length;
    show('drill-status', count + ' of ' + count + ' requests returned HTTP 423. Only flagged-demo.txt matched the blocklist. Both files stayed locked.');
  } finally {
    evidence.finishedAt = new Date().toISOString();
    el('evidence').hidden = !evidence.requests.length;
    el('timeline').hidden = !evidence.requests.length;
    el('drill-panel').dataset.active = 'false';
    show('drill-label', 'Run drill');
    if (resumeNeeded) {
      try {
        await control('/api/worker/resume');
      } catch {
        throw new Error('Drill interrupted. Check the scanner state and resume it manually if paused.');
      }
    }
  }
}

el('drill').addEventListener('click', () => perform(drill, 'drill-status'));
refresh();
setInterval(() => {
  if (!busy && !refreshing && !document.hidden) refresh();
}, 1500);
