import { setTimeout as delay } from 'node:timers/promises';

// Windows can briefly deny a rename or read when another handle is open.
// Retrying the same operation preserves the old metadata until atomic replace
// succeeds. Never remove the destination first or retry an arbitrary write.
export async function retryFileAccess(operation, platform = process.platform) {
  const waits = [10, 20, 40, 80, 160, 320, 640];
  for (let i = 0; ; i++) {
    try {
      return await operation();
    } catch (error) {
      if (platform !== 'win32' || i === waits.length ||
          !['EPERM', 'EBUSY', 'EACCES'].includes(error.code)) throw error;
      await delay(waits[i]);
    }
  }
}
