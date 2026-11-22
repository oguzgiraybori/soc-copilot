#!/usr/bin/env bash
# Wait until all four range agents are active in Wazuh and Caldera answers.
set -uo pipefail
cd "$(dirname "$0")/.."
HOSTS=(web-01 db-01 ws-01 sink-01)

echo "==> waiting for Wazuh agents"
for _ in $(seq 1 60); do
  active=$(docker compose --env-file secrets/lab.env exec -T wazuh-manager /var/ossec/bin/agent_control -l 2>/dev/null | grep -c "Active" || true)
  [ "$active" -ge "${#HOSTS[@]}" ] && break
  sleep 5
done
docker compose --env-file secrets/lab.env exec -T wazuh-manager /var/ossec/bin/agent_control -l | grep -E "Name:" || true

echo "==> waiting for Caldera"
for _ in $(seq 1 60); do
  code=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8888/ || true)
  [ "$code" = "200" ] && { echo "caldera: HTTP 200"; break; }
  sleep 5
done
