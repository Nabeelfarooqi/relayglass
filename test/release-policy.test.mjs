import assert from 'node:assert/strict';
import test from 'node:test';
import { mayRelease } from '../src/release-policy.mjs';

test('the release policy grants only a clean file to an authorized reviewer', async t => {
  const cases = [
    ['clean', true, true],
    ['clean', false, false],
    ['pending', true, false],
    ['queued', true, false],
    ['scanning', true, false],
    ['blocked', true, false],
    ['no_match', true, false],
    ['clean', undefined, false],
    ['infected', true, false],
    ['error', true, false],
    ['unknown', true, false],
    [undefined, true, false],
    ['clean', 'true', false],
  ];
  for (const [scanStatus, reviewerAuthorized, expected] of cases) {
    await t.test(`scan=${scanStatus} and reviewer authorization=${JSON.stringify(reviewerAuthorized)}`, () => {
      assert.equal(mayRelease({ scanStatus, reviewerAuthorized }), expected);
    });
  }
});
