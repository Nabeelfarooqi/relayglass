import { createHash, randomUUID } from 'node:crypto';
import { createServer } from 'node:http';
import { mkdir, mkdtemp, open, readFile, readdir, rename, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { retryFileAccess } from './storage.mjs';
import { createWorker, transition } from './worker.mjs';
import { readReport } from './soc-report.mjs';
import { mayRelease } from './release-policy.mjs';

const limit = 5 * 1024 * 1024;
const assets = new Map([
  ['/', ['index.html', 'text/html; charset=utf-8']],
  ['/briefing.js', ['briefing.js', 'text/javascript; charset=utf-8']],
  ['/app.js', ['app.js', 'text/javascript; charset=utf-8']],
  ['/styles.css', ['styles.css', 'text/css; charset=utf-8']],
  ['/relayglass.png', ['relayglass.png', 'image/png']],
  ['/workshop.webp', ['workshop.webp', 'image/webp']],
]);
const uuid = '[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}';
const publishedId = new RegExp('^' + uuid + '$');
const downloadPath = new RegExp('^/api/files/(' + uuid + ')/download$');
const retryPath = new RegExp('^/api/files/(' + uuid + ')/retry$');

class RequestError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function displayName(header) {
  let name;
  try {
    name = decodeURIComponent(header ?? '').trim();
  } catch {
    throw new RequestError(400, 'The filename encoding is invalid.');
  }
  if (!name || name === '.' || name === '..' || Buffer.byteLength(name) > 255 ||
      /[\\/\u0000-\u001f\u007f]/u.test(name)) {
    throw new RequestError(400, 'Choose a filename without path separators or control characters (max 255 bytes).');
  }
  return name;
}

async function quarantine(req, storageDir, engine) {
  const name = displayName(req.headers['x-file-name']);
  if (Number(req.headers['content-length']) > limit) throw new RequestError(413, 'Files may be up to 5 MiB.');
  const staging = await mkdtemp(join(storageDir, '.incoming-'));
  let published = false;
  try {
    const payload = await open(join(staging, 'payload'), 'wx', 0o600);
    const hash = createHash('sha256');
    let size = 0;
    try {
      for await (const chunk of req.iterator({ destroyOnReturn: false })) {
        size += chunk.length;
        if (size > limit) throw new RequestError(413, 'Files may be up to 5 MiB.');
        await payload.writeFile(chunk);
        hash.update(chunk);
      }
    } finally {
      await payload.close();
    }
    const initial = { id: randomUUID(), name, size, sha256: hash.digest('hex'),
      status: 'quarantined', createdAt: new Date().toISOString() };
    const file = engine ? transition(initial, engine, 'queued', 'Upload quarantined. Waiting for scan.') : initial;
    await writeFile(join(staging, 'metadata.json'), JSON.stringify(file), { flag: 'wx', mode: 0o600 });
    // Publish metadata and bytes together. The browser only sees published IDs.
    await retryFileAccess(() => rename(staging, join(storageDir, file.id)));
    published = true;
    return file;
  } finally {
    if (!published) await rm(staging, { recursive: true, force: true });
  }
}

function json(res, status, data) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(data));
}

export async function createGateway({ storageDir, engine, scan, audit = () => {}, reportPath, replayJob, reviewer }) {
  await mkdir(storageDir, { recursive: true, mode: 0o700 });
  async function metadata(id) {
    const path = join(storageDir, id, 'metadata.json');
    const file = JSON.parse(await retryFileAccess(() => readFile(path, 'utf8')));
    if (file.id !== id) throw new Error('Stored file ID does not match its directory.');
    return file;
  }

  async function list() {
    const entries = await readdir(storageDir, { withFileTypes: true });
    const ids = entries.filter(e => e.isDirectory() && publishedId.test(e.name));
    const files = await Promise.all(ids.map(e => metadata(e.name)));
    return files.sort((a, b) => b.createdAt.localeCompare(a.createdAt) || a.id.localeCompare(b.id));
  }

  // The verdict belongs to exact bytes, so check them again at the moment they leave.
  async function release(req, res, file) {
    const bytes = await retryFileAccess(() => readFile(join(storageDir, file.id, 'payload')));
    if (createHash('sha256').update(bytes).digest('hex') !== file.sha256) {
      await audit('download_denied', file, 423);
      throw new RequestError(423, 'The stored file changed after it was scanned. Download locked.');
    }
    await audit('released', file, 200);
    res.writeHead(200, {
      // Always a download, never a page the browser could run.
      'Content-Type': 'application/octet-stream',
      'Content-Disposition': "attachment; filename*=UTF-8''" + encodeURIComponent(file.name)
        .replace(/['()*]/g, c => '%' + c.charCodeAt(0).toString(16).toUpperCase()),
      'Content-Length': bytes.length,
    });
    res.end(req.method === 'HEAD' ? undefined : bytes);
  }

  const worker = engine === undefined ? null : createWorker({ storageDir, engine, scan, metadata, list, audit });
  let ready;
  const server = createServer(async (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Content-Security-Policy', "default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");
    try {
      const host = req.headers.host;
      const port = req.socket.localPort;
      if (host !== '127.0.0.1:' + port && host !== 'localhost:' + port) {
        throw new RequestError(403, 'Use the local gateway address.');
      }
      if (req.headers.origin && req.headers.origin !== 'http://' + host) {
        throw new RequestError(403, 'This request must come from the local gateway.');
      }
      const path = req.url.split('?')[0];
      await ready;
      if (path === '/api/soc/report' && req.method === 'GET') {
        const job = replayJob?.state();
        return json(res, 200, { report: await readReport(reportPath), job });
      }
      if (replayJob && path === '/api/soc/replay' && req.method === 'POST') {
        req.resume();
        if (req.headers.origin !== 'http://' + host || req.headers['x-gateway-control'] !== '1') {
          throw new RequestError(403, 'Start a replay from the local gateway console.');
        }
        if (req.url !== path || req.headers['transfer-encoding'] ||
            (req.headers['content-length'] ?? '0') !== '0') {
          throw new RequestError(400, 'This action accepts no parameters.');
        }
        const result = replayJob.start();
        if (result.error) throw new RequestError(result.statusCode, result.error);
        return json(res, result.statusCode, { job: result.job });
      }
      if (path === '/api/files' && req.method === 'POST') {
        const file = await quarantine(req, storageDir, engine);
        await audit('upload', file, 201);
        worker?.enqueue(file.id);
        return json(res, 201, { file });
      }
      if (path === '/api/files' && req.method === 'GET') {
        return json(res, 200, { files: await list(), worker: worker?.state() });
      }
      const retry = retryPath.exec(path);
      if (worker && req.method === 'POST' && (retry || path === '/api/worker/pause' || path === '/api/worker/resume')) {
        req.resume();
        if (req.headers['x-gateway-control'] !== '1') throw new RequestError(403, 'Missing control header.');
        if (retry) {
          const file = await worker.retry(retry[1]);
          if (!file) throw new RequestError(409, 'Only failed scans can be retried.');
          return json(res, 200, { file });
        }
        return json(res, 200, { worker: await (path.endsWith('/pause') ? worker.pause() : worker.resume()) });
      }
      const match = downloadPath.exec(path);
      if (match && (req.method === 'GET' || req.method === 'HEAD')) {
        const file = await metadata(match[1]);
        const review = reviewer?.check(req.headers.authorization) ?? 'missing';
        if (review === 'wrong' || review === 'locked') {
          await audit('reviewer_rejected', file, 401);
          throw new RequestError(401, review === 'locked'
            ? 'Too many wrong codes. Try again in 15 minutes.' : 'That reviewer code is not valid.');
        }
        if (!mayRelease({ scanStatus: file.scan?.status, reviewerAuthorized: review === 'authorized' })) {
          await audit('download_denied', file, 423);
          throw new RequestError(423, 'File is quarantined. Download locked.');
        }
        return await release(req, res, file);
      }
      if (req.method === 'GET' && assets.has(path)) {
        const [file, type] = assets.get(path);
        const body = await readFile(new URL('../public/' + file, import.meta.url));
        res.writeHead(200, { 'Content-Type': type });
        return res.end(body);
      }
      throw new RequestError(404, 'File or route not found.');
    } catch (error) {
      req.resume();
      if (res.destroyed) return;
      if (error instanceof RequestError) return json(res, error.status, { error: error.message });
      if (error.code === 'ENOENT') return json(res, 404, { error: 'File or route not found.' });
      console.error('Gateway request failed:', error.message);
      return json(res, 500, { error: 'The gateway could not complete this request.' });
    }
  });
  if (worker) {
    // A second launcher that loses the port race must not change the queue.
    server.once('listening', () => {
      ready = worker.recover();
      ready.catch(() => console.error('Queue recovery failed. Check private storage.'));
    });
    server.once('close', worker.stop);
  }
  if (replayJob) server.once('close', replayJob.stop);
  return server;
}
