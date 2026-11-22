#!/usr/bin/env bash
# Copy all saved runs from the VPS to the laptop (R11.6): tar over SSH, so nothing
# but SSH is needed. Existing local runs are kept; same-name files are overwritten.
#   scripts/pull_runs.sh [user@vps]
set -euo pipefail
VPS="${1:-soc@34.17.185.174}"
cd "$(dirname "$0")/.."
mkdir -p runs
ssh "$VPS" 'cd ~/soc-copilot/runs && tar czf - --exclude=.gitkeep .' | tar xzf - -C runs
echo "runs on the laptop:"
ls -1 runs | grep -v '^\.gitkeep$' || true
