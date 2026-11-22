#!/usr/bin/env bash
# Helpers for the benign activity generators (R1.4).
# Every benign action is also written to /var/log/benign/actions.jsonl (not
# monitored by Wazuh). That file is the *benign* ground truth: the labeler uses it
# to spot alerts that an attack step and a benign action could both explain.

BENIGN_LOG=/var/log/benign/actions.jsonl
NOISE="${BENIGN_NOISE:-1}"   # 0 = off, 1 = normal, 2 = busy, 3 = very busy

benign_log() {  # benign_log <actor> <action> <detail>
  # Timestamp with bash builtins only: running `date` here would itself show up in
  # the command telemetry as a "discovery" command that no real user typed.
  local now="$EPOCHREALTIME" ts frac
  printf -v ts '%(%Y-%m-%dT%H:%M:%S)T' "${now%.*}"
  frac="${now#*.}"
  ts="${ts}.${frac:0:3}Z"
  printf '{"ts":"%s","host":"%s","actor":"%s","action":"%s","detail":%s}\n' \
    "$ts" "${RANGE_HOST:-$(hostname)}" "$1" "$2" "$(printf '%s' "$3" | jq -Rs .)" >> "$BENIGN_LOG"
}

# Sleep a random time between $1 and $2 seconds, shortened by the noise level.
benign_sleep() {
  local lo="$1" hi="$2" n="${NOISE}"
  [ "$n" -lt 1 ] && n=1
  local s=$(( (lo + RANDOM % (hi - lo + 1)) / n ))
  [ "$s" -lt 1 ] && s=1
  sleep "$s"
}

# Run a command as <user> (or root) and log it as a benign action.
benign_run() {  # benign_run <user> <action> <command...>
  local user="$1" action="$2"; shift 2
  benign_log "$user" "$action" "$*"
  if [ "$user" = "root" ]; then
    bash -c "$*" >/dev/null 2>&1
  else
    su - "$user" -c "$*" >/dev/null 2>&1
  fi
}

pick() { local a=("$@"); printf '%s' "${a[RANDOM % ${#a[@]}]}"; }
