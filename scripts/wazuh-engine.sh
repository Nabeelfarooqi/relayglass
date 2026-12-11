#!/usr/bin/env bash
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

# Keep all events in one session so frequency counters survive.
bin/wazuh-logtest </tmp/fixtures.jsonl > /tmp/results 2>&1 || { cat /tmp/results; exit 1; }
cat /tmp/results
