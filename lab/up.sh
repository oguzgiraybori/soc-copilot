#!/usr/bin/env bash
# ONE command: build and start the whole lab from a clean state (R1.3).
#   lab/up.sh            # noise level 1
#   BENIGN_NOISE=2 lab/up.sh
set -euo pipefail
cd "$(dirname "$0")"

./scripts/gen_secrets.sh
COMPOSE=(docker compose --env-file secrets/lab.env)

echo "==> building images"
docker build -q -t soc/range-base:latest hosts/base
"${COMPOSE[@]}" build -q

echo "==> starting from a clean state"
"${COMPOSE[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
"${COMPOSE[@]}" up -d

./scripts/wait_ready.sh
./scripts/check_isolation.sh
echo "==> lab is up. Tunnel from the laptop:  ssh -N -L 8888:127.0.0.1:8888 -L 8000:127.0.0.1:8000 soc@<vps>"
