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
"${COMPOSE[@]}" --profile copilot down -v --remove-orphans >/dev/null 2>&1 || true
# Create the mounted folders ourselves: a folder Docker creates for a bind mount is root-owned.
mkdir -p ../runs ../models ../state ../secrets && chmod 700 ../secrets
"${COMPOSE[@]}" --profile copilot up -d --build

./scripts/wait_ready.sh
./scripts/check_isolation.sh
echo "==> lab is up (Copilot live on 127.0.0.1:8000). Tunnel from the laptop:  ssh -N -L 8888:127.0.0.1:8888 -L 8000:127.0.0.1:8000 soc@<vps>"
