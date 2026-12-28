import { randomUUID } from 'node:crypto';
import { open, rename, rm, writeFile } from 'node:fs/promises';
import { retryFileAccess } from './storage.mjs';

export const reportName = 'wazuh-report.json';
const maximumBytes = 64 * 1024;
const maximumRows = 256;
const fileId = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

function utcTime(value) {
  if (typeof value !== 'string' || value.length !== 24) return false;
  const date = new Date(value);
  return Number.isFinite(date.getTime()) && date.toISOString() === value;
}

// The dashboard receives a projection of the rule decisions, including low-level
// matches. The input logs and any extra keys in a saved file stay private.
function checkedReport(report) {
  if (report?.engine !== 'Wazuh' || !utcTime(report.generatedAt) ||
      !Array.isArray(report.files) || report.files.length !== 2) {
    throw new Error('Invalid Wazuh drill report.');
  }
  let count = 0;
  const ids = new Set();
  const files = report.files.map(file => {
    if (typeof file?.id !== 'string' || !fileId.test(file.id) || ids.has(file.id) ||
        !Array.isArray(file.rows) || !file.rows.length || file.rows.length + count > maximumRows) {
      throw new Error('Invalid Wazuh file record.');
    }
    ids.add(file.id);
    count += file.rows.length;
    const rows = file.rows.map(row => {
      if (!utcTime(row?.utc) || !['upload', 'scan', 'download_denied', 'reviewer_rejected', 'released'].includes(row.event) ||
          !Number.isSafeInteger(row.rule) || row.rule < 1 || row.rule > 999999 ||
          !Number.isSafeInteger(row.level) || row.level < 0 || row.level > 16) {
        throw new Error('Invalid Wazuh event decision.');
      }
      return { utc: row.utc, event: row.event, rule: row.rule, level: row.level };
    });
    return { id: file.id, rows };
  });
  return { generatedAt: report.generatedAt, engine: 'Wazuh', files };
}

export async function saveReport(path, decisions) {
  if (decisions.length > maximumRows) throw new Error('Too many decisions for one drill.');
  const grouped = Map.groupBy(decisions, decision => decision.file);
  const files = Array.from(grouped, ([id, rows]) => ({ id, rows }));
  const report = checkedReport({ generatedAt: new Date().toISOString(), engine: 'Wazuh', files });
  const temporary = path + '.' + randomUUID() + '.tmp';
  try {
    await writeFile(temporary, JSON.stringify(report), { mode: 0o600, flag: 'wx' });
    await retryFileAccess(() => rename(temporary, path));
  } finally {
    await rm(temporary, { force: true });
  }
}

export async function readReport(path) {
  if (!path) return null;
  let handle;
  try {
    handle = await retryFileAccess(() => open(path, 'r'));
  } catch (error) {
    if (error.code === 'ENOENT') return null;
    throw error;
  }
  try {
    if ((await handle.stat()).size > maximumBytes) throw new Error('Wazuh report is too large.');
    return checkedReport(JSON.parse(await handle.readFile('utf8')));
  } finally {
    await handle.close();
  }
}
