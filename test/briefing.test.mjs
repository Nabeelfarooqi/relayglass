import assert from 'node:assert/strict';
import test from 'node:test';
import { composeBriefing } from '../public/briefing.js';

test('the briefing distinguishes a prior Wazuh replay from a current drill', () => {
  const worker = { paused: false, activeId: null };
  const files = [{ id: 'one' }, { id: 'two' }];
  const evidence = { files, requests: [{ status: 423 }, { status: 500 }], passed: false };
  const report = { files: [
    { id: 'one', rows: [{ rule: 110504 }, { rule: 110504 }] },
    { id: 'two', rows: [{ rule: 110504 }, { rule: 110501 }] },
  ] };
  const matching = composeBriefing({ worker, files, evidence, report });
  assert.match(matching, /1 of 2 download requests/);
  assert.match(matching, /For these files, Wazuh found repeated denials on 2 of 2 files and a signature match on 1/);
  const historical = composeBriefing({ worker, files, evidence: { ...evidence, files: [{ id: 'other' }] }, report });
  assert.match(historical, /last completed replay/);
  assert.doesNotMatch(composeBriefing({ worker, files }), /HTTP 423|Wazuh found/);
  assert.match(composeBriefing({ worker }), /queue is empty/);
});
