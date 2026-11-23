import { randomUUID } from 'node:crypto';
import { createServer } from 'node:http';
import { mkdir, mkdtemp, open, readFile, readdir, rename, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';

const limit = 5 * 1024 * 1024;
const assets = new Map([
  ['/', ['index.html', 'text/html; charset=utf-8']],
  ['/app.js', ['app.js', 'text/javascript; charset=utf-8']],
  ['/styles.css', ['styles.css', 'text/css; charset=utf-8']],
]);
const uuid = '[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}';
const publishedId = new RegExp('^' + uuid + '$');
const downloadPath = new RegExp('^/api/files/(' + uuid + ')/download$');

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

async function quarantine(req, storageDir) {
  const name = displayName(req.headers['x-file-name']);
  if (Number(req.headers['content-length']) > limit) throw new RequestError(413, 'Files may be up to 5 MiB.');
  const staging = await mkdtemp(join(storageDir, '.incoming-'));
  let published = false;
  try {
    const payload = await open(join(staging, 'payload'), 'wx', 0o600);
    let size = 0;
    try {
      for await (const chunk of req.iterator({ destroyOnReturn: false })) {
        size += chunk.length;
        if (size > limit) throw new RequestError(413, 'Files may be up to 5 MiB.');
        await payload.writeFile(chunk);
      }
    } finally {
      await payload.close();
    }
    const file = { id: randomUUID(), name, size, status: 'quarantined', createdAt: new Date().toISOString() };
    await writeFile(join(staging, 'metadata.json'), JSON.stringify(file), { flag: 'wx', mode: 0o600 });
    // Publish metadata and bytes together. The browser only sees published IDs.
    await rename(staging, join(storageDir, file.id));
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

export async function createGateway({ storageDir }) {
  await mkdir(storageDir, { recursive: true, mode: 0o700 });
  async function metadata(id) {
    return JSON.parse(await readFile(join(storageDir, id, 'metadata.json'), 'utf8'));
  }

  return createServer(async (req, res) => {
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
      if (path === '/api/files' && req.method === 'POST') {
        return json(res, 201, { file: await quarantine(req, storageDir) });
      }
      if (path === '/api/files' && req.method === 'GET') {
        const entries = await readdir(storageDir, { withFileTypes: true });
        const ids = entries.filter(e => e.isDirectory() && publishedId.test(e.name));
        const files = await Promise.all(ids.map(e => metadata(e.name)));
        files.sort((a, b) => b.createdAt.localeCompare(a.createdAt) || a.id.localeCompare(b.id));
        return json(res, 200, { files });
      }
      const match = downloadPath.exec(path);
      if (match && (req.method === 'GET' || req.method === 'HEAD')) {
        await metadata(match[1]);
        // A future release gate belongs here, before opening the private payload.
        throw new RequestError(423, 'File is quarantined. Download locked.');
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
}
