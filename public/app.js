const element = id => document.getElementById(id);
const fileInput = element('file');
const fileList = element('file-list');
const checkButton = element('check');
let files = [];
let selectedId = null;
let listRequest = 0;
let downloadRequest = 0;

function show(id, message, error = false) {
  const target = element(id);
  target.textContent = message;
  target.classList.toggle('error', error);
}

async function responseMessage(response) {
  try {
    const body = await response.json();
    if (typeof body.error === 'string') return body.error;
  } catch {
    // A non-JSON response still has a useful HTTP status.
  }
  return response.statusText || 'Request failed';
}

function downloadPath(id) {
  return `/api/files/${encodeURIComponent(id)}/download`;
}

function selectFile(id) {
  const file = files.find(item => item.id === id);
  selectedId = file?.id ?? null;
  for (const button of fileList.querySelectorAll('button')) {
    button.setAttribute('aria-pressed', String(button.dataset.id === selectedId));
  }
  downloadRequest++;
  checkButton.disabled = false;
  show('response', '');
  element('download-check').hidden = !file;
  if (file) {
    element('selected-name').textContent = file.name;
    element('request-path').textContent = 'GET ' + downloadPath(file.id);
  }
}

function span(className, text) {
  const item = document.createElement('span');
  item.className = className;
  item.textContent = text;
  return item;
}

function renderFiles(preferredId) {
  const fragment = document.createDocumentFragment();
  for (const file of files) {
    const row = document.createElement('li');
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'file-row';
    button.dataset.id = file.id;
    const info = span('file-info', '');
    const size = file.size === 1 ? '1 byte' : `${file.size.toLocaleString()} bytes`;
    info.append(span('file-name', file.name),
      span('file-meta', `${size} · ${new Date(file.createdAt).toLocaleString()}`));
    button.append(info, span('file-state', file.status));
    button.addEventListener('click', () => selectFile(file.id));
    row.append(button);
    fragment.append(row);
  }
  fileList.replaceChildren(fragment);
  const preferred = files.find(file => file.id === preferredId);
  selectFile(preferred?.id ?? files[0]?.id);
  show('list-status', files.length ? `${files.length} ${files.length === 1 ? 'file' : 'files'}` : 'No files have been uploaded.');
}

async function refresh(preferredId = selectedId) {
  const request = ++listRequest;
  element('refresh').disabled = true;
  try {
    const response = await fetch('/api/files', { cache: 'no-store' });
    if (!response.ok) throw new Error(await responseMessage(response));
    const result = await response.json();
    if (request !== listRequest) return;
    files = result.files;
    renderFiles(preferredId);
  } catch (error) {
    if (request === listRequest) show('list-status', `Could not refresh the files. ${error.message}`, true);
  } finally {
    if (request === listRequest) element('refresh').disabled = false;
  }
}

element('refresh').addEventListener('click', () => refresh());
element('upload-form').addEventListener('submit', async event => {
  event.preventDefault();
  const file = fileInput.files[0];
  if (!file) return;
  if (file.size > 5 * 1024 * 1024) {
    show('upload-status', 'Choose a file no larger than 5 MiB.', true);
    return;
  }
  fileInput.disabled = true;
  element('upload').disabled = true;
  show('upload-status', 'Uploading…');
  try {
    const response = await fetch('/api/files', {
      method: 'POST',
      headers: { 'Content-Type': 'application/octet-stream', 'X-File-Name': encodeURIComponent(file.name) },
      body: file,
    });
    if (!response.ok) throw new Error(await responseMessage(response));
    const result = await response.json();
    show('upload-status', `${result.file.name} entered quarantine.`);
    fileInput.value = '';
    await refresh(result.file.id);
  } catch (error) {
    show('upload-status', `Upload failed. ${error.message}`, true);
  } finally {
    fileInput.disabled = false;
    element('upload').disabled = false;
  }
});

checkButton.addEventListener('click', async () => {
  if (!selectedId) return;
  const request = ++downloadRequest;
  checkButton.disabled = true;
  show('response', 'Checking the direct download…');
  try {
    const response = await fetch(downloadPath(selectedId), { cache: 'no-store' });
    let message;
    if (response.ok) {
      await response.body?.cancel();
      message = 'The server allowed the download.';
    } else {
      message = await responseMessage(response);
    }
    if (request === downloadRequest) {
      show('response', `HTTP ${response.status} · ${message}`, response.status !== 423);
    }
  } catch (error) {
    if (request === downloadRequest) show('response', `Could not reach the download endpoint. ${error.message}`, true);
  } finally {
    if (request === downloadRequest) checkButton.disabled = false;
  }
});

refresh();
