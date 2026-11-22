#!/usr/bin/env bash
# ONE command: stop the lab and remove its containers, networks and volumes (R1.3).
# Saved runs (runs/) are not touched.
set -euo pipefail
cd "$(dirname "$0")"
docker compose --env-file secrets/lab.env --profile copilot down -v --remove-orphans
