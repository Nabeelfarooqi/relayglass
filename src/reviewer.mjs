import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';

const hash = code => createHash('sha256').update(code).digest();
const freeAttempts = 5;
const lockMs = 15 * 60_000;

// Checks the reviewer's code. Five wrong codes lock every check for 15 minutes, right code included.
export function createReviewer(savedHash, now = Date.now) {
  const expected = Buffer.from(savedHash, 'hex');
  if (expected.length !== 32) throw new Error('The saved reviewer code is damaged. Delete it and restart.');
  let failures = 0;
  let lockedUntil = 0;
  return {
    check(authorization) {
      if (authorization === undefined) return 'missing';
      if (now() < lockedUntil) return 'locked';
      const code = /^Bearer (\S+)$/.exec(authorization)?.[1] ?? '';
      if (timingSafeEqual(hash(code), expected)) {
        failures = 0;
        return 'authorized';
      }
      if (++failures >= freeAttempts) {
        failures = 0;
        lockedUntil = now() + lockMs;
      }
      return 'wrong';
    },
  };
}

// Creates a code on first use. Only its hash is saved, so the code can be shown just once.
// 120 random bits can't be guessed from the hash, so a slow password hash isn't needed.
export async function loadReviewer(path) {
  try {
    return { reviewer: createReviewer((await readFile(path, 'utf8')).trim()) };
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
  const code = randomBytes(15).toString('hex').match(/.{6}/g).join('-');
  const saved = hash(code).toString('hex');
  await writeFile(path, saved, { flag: 'wx', mode: 0o600 });
  return { reviewer: createReviewer(saved), newCode: code };
}
