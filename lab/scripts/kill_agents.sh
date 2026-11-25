#!/usr/bin/env bash
# Stop every Caldera agent still running on the range hosts, from the VPS host side.
#
# Why: a demo isolates web-01 in the middle of the attack, so Caldera's end-of-operation cleanup
# cannot reach it and its agent survives the Reconnect. The next run without a range reset
# (run_scenario.py --no-reset) then cannot place its foothold: the running /tmp/.sysupd cannot be
# overwritten (rehearsal of 25 Nov, decisions log P11).
#
# How: `docker top` lists the containers' processes and `kill` stops the agents from the host,
# so nothing runs inside a range host: snoopy logs nothing and no alert reaches a live Copilot.
# An agent is any process started with "-server http://caldera..." (the foothold's .sysupd and
# the agents the attack spreads to other hosts). Needs passwordless sudo (Google Cloud default).
#   lab/scripts/kill_agents.sh        prints what it stopped; exit 1 if an agent survives
set -uo pipefail

agents() {  # "<host pid> <command>" of every agent in a container
  docker top "$1" -eo pid,args 2>/dev/null | awk 'NR > 1 && /-server http:\/\/caldera/'
}

for host in web-01 db-01 ws-01 sink-01; do
  agents "soc-lab-$host-1" | while read -r pid cmd; do
    sudo -n kill "$pid" && echo "  stopped agent on $host (host pid $pid: $cmd)"
  done
done
sleep 1
left=0
for host in web-01 db-01 ws-01 sink-01; do
  if [ -n "$(agents "soc-lab-$host-1")" ]; then
    echo "  STILL RUNNING on $host:"; agents "soc-lab-$host-1"; left=1
  fi
done
[ "$left" -eq 0 ] && echo "  no Caldera agent left on the range hosts"
exit "$left"
