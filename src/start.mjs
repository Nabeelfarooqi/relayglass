import { spawn } from 'node:child_process';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { createGateway } from './server.mjs';
import { createAudit } from './audit.mjs';
import { reportName } from './soc-report.mjs';
import { createReplayJob } from './replay-job.mjs';
import { mkdir } from 'node:fs/promises';
import { loadReviewer } from './reviewer.mjs';

const home = join(homedir(), '.file-quarantine-gateway');
const storageDir = join(home, 'storage');
await mkdir(home, { recursive: true, mode: 0o700 });
const auditPath = join(home, 'events.jsonl');
const audit = await createAudit(auditPath);
const engine = process.env.GATEWAY_SCANNER ?? 'sha256';
const { reviewer, newCode } = await loadReviewer(join(home, 'reviewer'));
const server = await createGateway({
  storageDir, engine, audit, reportPath: join(home, reportName), replayJob: createReplayJob(), reviewer,
});
function shutdown() {
  server.close();
  server.closeAllConnections();
}
process.once('SIGINT', shutdown);
process.once('SIGTERM', shutdown);
server.on('error', error => {
  console.error(error.code === 'EADDRINUSE' ? 'Port 3100 is in use. Close the other gateway before restarting.' : error.message);
  process.exitCode = 1;
});
server.listen(3100, '127.0.0.1', () => {
  const url = 'http://127.0.0.1:3100';
  console.log('Open the gateway at ' + url);
  console.log('Private storage: ' + storageDir);
  console.log('Wazuh event log: ' + auditPath);
  console.log('Scanner: ' + (engine === 'sha256' ? 'local SHA-256 training blocklist' : 'local ClamAV'));
  if (newCode) console.log('\nReviewer code, shown once: ' + newCode + '\nKeep it somewhere safe. It releases files that ClamAV marked clean.\n');
  if (process.platform === 'win32' && process.argv.includes('--open')) {
    const browser = spawn(join(process.env.SystemRoot, 'System32', 'rundll32.exe'),
      ['url.dll,FileProtocolHandler', url], { stdio: 'ignore', windowsHide: true, detached: true });
    browser.on('error', () => console.error('Please open ' + url + ' in your browser.'));
    browser.unref();
  }
});
