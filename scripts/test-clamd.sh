#!/usr/bin/env bash
# Optional Linux CI check. The daemon knows only our generated lab signature.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
container=
cleanup() {
  result=$?
  if [[ -n "$container" ]]; then
    if (( result != 0 )); then docker logs "$container" >&2 || true; fi
    docker rm -f "$container" >/dev/null || true
  fi
  rm -rf -- "$work"
}
trap cleanup EXIT

mkdir -p "$work/config/db"
cat > "$work/config/clamd.conf" <<'CONFIG'
Foreground yes
TCPSocket 3310
TCPAddr 0.0.0.0
DatabaseDirectory /lab/db
CONFIG
node --input-type=module - "$work" <<'NODE'
import { createHash, randomBytes } from 'node:crypto';
import { writeFileSync } from 'node:fs';
const dir = process.argv[2];
const sample = randomBytes(256);
const hash = createHash('sha256').update(sample).digest('hex');
writeFileSync(dir + '/sample.bin', sample);
writeFileSync(dir + '/config/db/lab.hsb', hash + ':256:Gateway.Fixture\n');
NODE
chmod 755 "$work/config" "$work/config/db"
chmod 644 "$work/config/clamd.conf" "$work/config/db/lab.hsb"

container=$(docker run -d --no-healthcheck --user clamav --entrypoint clamd \
  --publish 127.0.0.1::3310 --mount "type=bind,src=$work/config,dst=/lab,readonly" \
  clamav/clamav:1.4_base --config-file=/lab/clamd.conf)
address=$(docker port "$container" 3310/tcp)
node --input-type=module - "$work" "${address##*:}" <<'NODE'
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { setTimeout as delay } from 'node:timers/promises';
import { scanClamd } from './src/clamd.mjs';
const options = { port: Number(process.argv[3]), timeoutMs: 3000 };
const sample = readFileSync(process.argv[2] + '/sample.bin');
const other = Buffer.from(sample);
other[0] ^= 1;
let control;
for (let i = 0; i < 40; i++) {
  try {
    control = await scanClamd(other, options);
    break;
  } catch (error) {
    if (i === 39) throw error;
    await delay(250);
  }
}
assert.equal(control.status, 'clean');
const match = await scanClamd(sample, options);
assert.equal(match.status, 'infected');
assert.match(match.detail, /Gateway\.Fixture/);
console.log('Real clamd on a synthetic database:', control.detail, match.detail);
NODE
