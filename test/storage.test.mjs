import test from 'node:test';
import assert from 'node:assert/strict';
import { retryFileAccess } from '../src/storage.mjs';

test('a transient Windows sharing conflict retries the same operation', async () => {
  let calls = 0;
  const answer = await retryFileAccess(async () => {
    calls++;
    if (calls === 1) throw Object.assign(new Error('temporary conflict'), { code: 'EPERM' });
    return 'replaced';
  }, 'win32');
  assert.equal(answer, 'replaced');
  assert.equal(calls, 2);
});

test('unexpected storage failures propagate immediately and persistent conflicts are bounded', async () => {
  for (const [platform, code, expected] of [['linux', 'EPERM', 1], ['win32', 'ENOENT', 1], ['win32', 'EBUSY', 8]]) {
    let calls = 0;
    const error = Object.assign(new Error('failure'), { code });
    await assert.rejects(retryFileAccess(() => {
      calls++;
      throw error;
    }, platform), e => e === error);
    assert.equal(calls, expected);
  }
});
