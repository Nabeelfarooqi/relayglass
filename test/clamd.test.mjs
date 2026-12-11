import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createServer } from 'node:net';
import test from 'node:test';
import { scanClamd } from '../src/clamd.mjs';

// Model one clamd connection. Only send a reply after receiving the full request.
async function daemon(t, bytes, respond) {
  const chunks = [];
  const expectedSize = 10 + 4 + bytes.length + (bytes.length ? 4 : 0);
  const sockets = new Set();
  const server = createServer(socket => {
    sockets.add(socket);
    socket.once('close', () => sockets.delete(socket));
    socket.on('error', () => {}); // Cancellation deliberately drops the client.
    let total = 0;
    socket.on('data', chunk => {
      chunks.push(chunk);
      total += chunk.length;
      if (total === expectedSize) respond(socket);
    });
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(async () => {
    for (const socket of sockets) socket.destroy();
    await new Promise(resolve => server.close(resolve));
  });
  return {
    options: { port: server.address().port, timeoutMs: 3000 },
    request: () => Buffer.concat(chunks),
  };
}

test('INSTREAM preserves binary bytes and parses a fragmented reply', async t => {
  const bytes = Buffer.from([0, 128, 255, 13, 10]);
  const mock = await daemon(t, bytes, socket => {
    socket.write('stream: O');
    setImmediate(() => socket.end('K\0'));
  });
  const result = await scanClamd(bytes, mock.options);
  assert.equal(result.status, 'clean');
  assert.deepEqual(mock.request(), Buffer.concat([
    Buffer.from('zINSTREAM\0'), Buffer.from([0, 0, 0, 5]), bytes, Buffer.alloc(4),
  ]));
});

test('a zero-byte upload has one terminating chunk', async t => {
  const bytes = Buffer.alloc(0);
  const mock = await daemon(t, bytes, socket => socket.end('stream: OK\0'));
  assert.equal((await scanClamd(bytes, mock.options)).status, 'clean');
  assert.deepEqual(mock.request(), Buffer.from('zINSTREAM\0\0\0\0\0'));
});

test('a full-size scan can report a named detection', async t => {
  const bytes = Buffer.alloc(5 * 1024 * 1024, 123);
  const mock = await daemon(t, bytes, socket => socket.end('stream: Lab.Test-1.UNOFFICIAL FOUND\0'));
  const verdict = await scanClamd(bytes, mock.options);
  assert.equal(verdict.status, 'infected');
  assert.match(verdict.detail, /Lab\.Test-1\.UNOFFICIAL/);
  assert.deepEqual(mock.request().subarray(14, -4), bytes);
});

test('an unavailable daemon causes an error', async () => {
  const server = createServer();
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const port = server.address().port;
  await new Promise(resolve => server.close(resolve));
  await assert.rejects(scanClamd(Buffer.from('demo'), { port, timeoutMs: 5000 }), /ECONNREFUSED/);
});

test('oversized input, timeouts and interrupted scans never return clean', async t => {
  const bytes = Buffer.from('demo');
  const controller = new AbortController();
  const mock = await daemon(t, bytes, () => controller.abort());
  const options = { ...mock.options, signal: controller.signal };
  await assert.rejects(scanClamd(bytes, options), { name: 'AbortError' });
  await assert.rejects(scanClamd(bytes, options), { name: 'AbortError' });
  await assert.rejects(scanClamd(Buffer.alloc(5 * 1024 * 1024 + 1)), /5 MiB/);
  const stalled = await daemon(t, bytes, () => {});
  await assert.rejects(scanClamd(bytes, { ...stalled.options, timeoutMs: 100 }), /timed out/);
});

test('the daemon must return exactly one complete, recognized response', async t => {
  for (const [name, reply] of [
    ['empty', ''],
    ['truncated', 'stream: OK'],
    ['error', 'INSTREAM size limit exceeded. ERROR\0'],
    ['mixed', 'stream: OK\0stream: Lab.Test FOUND\0'],
    ['bad signature', 'stream: \n FOUND\0'],
    ['non-ASCII', Buffer.from('stream: ÏK\0', 'latin1')],
    ['oversized', 'x'.repeat(1025)],
  ]) {
    await t.test(name, async t => {
      const bytes = Buffer.from('sample');
      const mock = await daemon(t, bytes, socket => socket.end(reply));
      await assert.rejects(scanClamd(bytes, mock.options), /ClamAV/);
    });
  }
});
