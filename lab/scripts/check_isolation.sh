#!/usr/bin/env bash
# Verify the safety properties of the lab (R1.2, R11.3, acceptance criteria §14):
#   1. range hosts cannot reach the internet (no DNS, no TCP to an outside address)
#   2. range hosts CAN reach each other and Caldera (the range itself works)
#   3. every port Docker publishes is bound to 127.0.0.1 only
# Run on the VPS. The outside check (only SSH answers) runs from the laptop:
#   python scripts/check_exposure.py <vps-ip>
set -uo pipefail
cd "$(dirname "$0")/.."
fail=0
ok()  { echo "  PASS  $*"; }
bad() { echo "  FAIL  $*"; fail=1; }

echo "==> 1. no internet from range hosts"
for h in web-01 db-01 ws-01 sink-01; do
  c="soc-lab-$h-1"
  if docker exec "$c" getent hosts example.com >/dev/null 2>&1; then bad "$h resolves example.com"; else ok "$h: no external DNS"; fi
  if docker exec "$c" timeout 5 bash -c 'exec 3<>/dev/tcp/1.1.1.1/443' >/dev/null 2>&1; then bad "$h reached 1.1.1.1:443"; else ok "$h: no route to 1.1.1.1:443"; fi
done

echo "==> 2. range connectivity"
docker exec soc-lab-ws-01-1 timeout 5 bash -c 'exec 3<>/dev/tcp/10.10.0.11/80' >/dev/null 2>&1 && ok "ws-01 -> web-01:80" || bad "ws-01 cannot reach web-01:80"
docker exec soc-lab-web-01-1 timeout 5 bash -c 'exec 3<>/dev/tcp/10.10.0.200/8888' >/dev/null 2>&1 && ok "web-01 -> caldera:8888" || bad "web-01 cannot reach caldera"

echo "==> 3. published ports bound to 127.0.0.1 only"
pub=$(docker ps --format '{{.Names}} {{.Ports}}' | grep -E '0\.0\.0\.0:|\[::\]:|:::' || true)
if [ -n "$pub" ]; then bad "public bindings: $pub"; else ok "no container port on a public interface"; fi
docker ps --format '  {{.Names}}: {{.Ports}}' | grep 127.0.0.1 || true

[ "$fail" = 0 ] && echo "==> isolation checks PASSED" || { echo "==> isolation checks FAILED"; exit 1; }
