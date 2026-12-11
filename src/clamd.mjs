import { createConnection } from 'node:net';

const maxBytes = 5 * 1024 * 1024;
const maxReply = 1024;

function verdict(reply) {
  // zINSTREAM uses NUL-terminated records. Accept exactly one record, at EOF.
  if (reply === 'stream: OK\0') {
    return { status: 'clean', detail: 'ClamAV reported no detection.' };
  }
  const match = /^stream: ([A-Za-z0-9._:+-]{1,240}) FOUND\0$/.exec(reply);
  if (match) return { status: 'infected', detail: 'ClamAV detected ' + match[1] + '.' };
  throw new Error('ClamAV did not return a valid scan verdict.');
}

// No paths, filenames, or client-controlled network addresses reach clamd.
export async function scanClamd(bytes, { signal, port = 3310, timeoutMs = 30000 } = {}) {
  signal?.throwIfAborted();
  if (!(bytes instanceof Uint8Array) || bytes.length > maxBytes) {
    throw new RangeError('ClamAV expects at most 5 MiB of file bytes.');
  }
  if (!Number.isInteger(timeoutMs) || timeoutMs <= 0 || timeoutMs > 2147483647) {
    throw new RangeError('Invalid ClamAV deadline.');
  }
  // Send one bounded chunk prefixed by its network-order length, then a zero length.
  // For an empty file the length prefix is already the terminator.
  const length = Buffer.alloc(4);
  length.writeUInt32BE(bytes.length);
  const frame = Buffer.concat([Buffer.from('zINSTREAM\0'), length, bytes,
    Buffer.alloc(bytes.length ? 4 : 0)]);
  const socket = createConnection({ host: '127.0.0.1', port, signal });
  const deadline = setTimeout(() => socket.destroy(new Error('ClamAV scan timed out.')), timeoutMs);
  try {
    let sent = false;
    socket.write(frame, error => { sent = !error; });
    let reply = '';
    for await (const chunk of socket) {
      if (reply.length + chunk.length > maxReply) throw new Error('ClamAV reply too large.');
      reply += chunk.toString('latin1');
    }
    signal?.throwIfAborted();
    if (!sent) throw new Error('ClamAV closed before the upload completed.');
    return verdict(reply);
  } finally {
    clearTimeout(deadline);
    socket.destroy();
  }
}
