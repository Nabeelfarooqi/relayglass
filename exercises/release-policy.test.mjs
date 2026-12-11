import assert from 'node:assert/strict';
import test from 'node:test';

// Write this module yourself, then run npm run test:policy.
let mayRelease;
try {
  ({ mayRelease } = await import('../src/release-policy.mjs'));
} catch (error) {
  if (error.code !== 'ERR_MODULE_NOT_FOUND' ||
      error.url !== new URL('../src/release-policy.mjs', import.meta.url).href) throw error;
}

test('the release policy grants only a clean file to an authorized reviewer', async t => {
  assert.equal(typeof mayRelease, 'function',
    'Create src/release-policy.mjs and export a function named mayRelease. See README for the decision table.');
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
