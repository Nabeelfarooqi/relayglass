import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const replayPath = fileURLToPath(new URL('../soc/replay.mjs', import.meta.url));
const errorMessage = 'Finish a drill, check Docker Desktop is running Linux containers, then retry. Replay-Wazuh.cmd shows detailed errors.';

export function createReplayJob(spawnProcess = spawn) {
  let active;
  let nextStart = 0;
  let job = { status: 'idle', message: 'Ready to replay a completed drill.' };

  function start() {
    if (active) return { statusCode: 409, error: 'A Wazuh replay is already running.' };
    if (Date.now() < nextStart) return { statusCode: 429, error: 'Wait two seconds before starting another replay.' };
    // Only this bundled module can be launched, with no caller-supplied arguments.
    const child = spawnProcess(process.execPath, [replayPath], { shell: false, stdio: 'ignore', windowsHide: true });
    active = child;
    job = { status: 'running', message: 'Replaying the latest drill. The first image download can take several minutes.' };
    function finish(status, message) {
      if (active !== child) return;
      active = undefined;
      nextStart = Date.now() + 2000;
      job = { status, message };
    }
    child.once('error', () => finish('error', errorMessage));
    child.once('close', code => {
      // Code 2 is a completed replay with fewer correlation alerts than the baseline.
      if (code === 0 || code === 2) finish('complete', 'Replay complete. Inspect the Wazuh findings below.');
      else finish('error', errorMessage);
    });
    return { statusCode: 202, job };
  }

  return { start, state: () => job, stop: () => active?.kill() };
}
