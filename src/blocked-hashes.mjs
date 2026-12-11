// One lowercase SHA-256 per entry. This is a training blocklist, not antivirus.
// Add a fingerprint from your own harmless sample and restart the gateway.
export const blockedHashes = new Set([
  // "QUARANTINE-LAB-FIXTURE-v1" in UTF-8 without a trailing newline.
  'c1b2ac20fb25c20b52fca2ef6a994ee34190c1eb29e4d6729ca970271e74680f',
]);

for (const hash of blockedHashes) {
  if (!/^[a-f0-9]{64}$/.test(hash)) throw new Error('Invalid SHA-256 in src/blocked-hashes.mjs');
}
