#!/usr/bin/env bash
# Exercise the manager's rule engine, without an indexer, dashboard or live agent.
set -euo pipefail
cd "$(dirname "$0")/.."

# This image and its initialization hook are pinned together. The two inputs
# are read-only, no ports are published and the container has no network.
docker run --rm -i --network none --entrypoint /bin/bash \
  --mount "type=bind,src=$PWD/soc/gateway_rules.xml,dst=/tmp/rules.xml,readonly" \
  --mount "type=bind,src=$PWD/soc/fixtures.jsonl,dst=/tmp/fixtures.jsonl,readonly" \
  wazuh/wazuh-manager:4.14.11 -s <<'CONTAINER'
set -euo pipefail
# Restore the manager's packaged configuration before adding the custom rules.
bash /etc/cont-init.d/0-wazuh-init </dev/null
cd /var/ossec
trap 'tail -n 50 logs/ossec.log >&2 || true' ERR
install -o root -g wazuh -m 640 /tmp/rules.xml etc/rules/gateway_rules.xml
bin/wazuh-db </dev/null
bin/wazuh-analysisd -t </dev/null
bin/wazuh-analysisd </dev/null
for attempt in {1..60}; do
  [[ -S queue/sockets/logtest ]] && break
  sleep 1
done
[[ -S queue/sockets/logtest ]]

# Keep all eight events in one logtest session so frequency counters survive.
bin/wazuh-logtest </tmp/fixtures.jsonl > /tmp/results 2>&1 || { cat /tmp/results; exit 1; }
cat /tmp/results
# Only phase 3 contains rule IDs. Ignore similarly named decoded input fields.
sed -nE "/^\*\*Phase 3:/,/^[[:space:]]*level:/ {
  s/^[[:space:]]*(id|level): '([0-9]+)'$/\2/p
}" /tmp/results > /tmp/fields
mapfile -t fields < /tmp/fields
actual="${fields[*]}"
# One benign event, a blocked fingerprint, an error, then five denials.
# The fifth denial must trigger the correlation, and none of the first four may.
expected='110501 7 110502 5 110503 3 110503 3 110503 3 110503 3 110504 9'
if [[ "$actual" != "110500 3 $expected" ]]; then
  echo "Unexpected Wazuh rule/level sequence: $actual" >&2
  exit 1
fi
echo "Wazuh validated all eight gateway events, including the fifth denial."
CONTAINER
