import { spawn } from 'node:child_process';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { createGateway } from './server.mjs';

const storageDir = join(homedir(), '.file-quarantine-gateway', 'storage');
const engine = process.env.GATEWAY_SCANNER ?? 'sha256';
const server = await createGateway({ storageDir, engine });
server.on('error', error => {
  console.error(error.code === 'EADDRINUSE' ? 'Port 3100 is in use. Close the other gateway before restarting.' : error.message);
  process.exitCode = 1;
});
server.listen(3100, '127.0.0.1', () => {
  const url = 'http://127.0.0.1:3100';
  console.log('Open the gateway at ' + url);
  console.log('Private storage: ' + storageDir);
  console.log('Scanner: ' + (engine === 'sha256' ? 'local SHA-256 training blocklist' : 'local ClamAV'));
  if (process.platform === 'win32' && process.argv.includes('--open')) {
    const browser = spawn(join(process.env.SystemRoot, 'System32', 'rundll32.exe'),
      ['url.dll,FileProtocolHandler', url], { stdio: 'ignore', windowsHide: true, detached: true });
    browser.on('error', () => console.error('Please open ' + url + ' in your browser.'));
    browser.unref();
  }
});
