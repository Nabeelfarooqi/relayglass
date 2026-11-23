import { homedir } from 'node:os';
import { join } from 'node:path';
import { createGateway } from './server.mjs';

const storageDir = join(homedir(), '.file-quarantine-gateway', 'storage');
const server = await createGateway({ storageDir });
server.on('error', error => {
  console.error(error.code === 'EADDRINUSE' ? 'Port 3100 is in use. Close the other gateway before restarting.' : error.message);
  process.exitCode = 1;
});
server.listen(3100, '127.0.0.1', () => {
  console.log('Open the gateway at http://127.0.0.1:3100');
  console.log('Private storage: ' + storageDir);
});
