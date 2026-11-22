#!/usr/bin/env bash
# Benign activity on ws-01 (R1.4): alice's normal working day.
source /opt/range/benign-lib.sh

UAS=(
  "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
  "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0"
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Edg/131.0"
)
PAGES=(/ /about.html /contact.html /tracking.html "/tracking.html?id=$RANDOM" /favicon.ico /images/logo.png /careers)

while true; do
  case $((RANDOM % 10)) in
    0|1|2) benign_run alice web_browse "curl -s -o /dev/null -A '$(pick "${UAS[@]}")' 'http://10.10.0.11$(pick "${PAGES[@]}")'" ;;
    3) benign_run alice web_admin "ssh web-01 'sudo tail -n 20 /var/log/nginx/access.log'" ;;
    4) benign_run alice report_check "ssh db-01 'wc -l /srv/exports/customers.csv'" ;;
    5) benign_run alice edit_notes "echo \"meeting notes \$(date)\" >> ~/Documents/notes.txt" ;;
    6) benign_run alice local_cmds "ls -la ~/Documents && whoami && ps -u alice" ;;
    7) benign_run alice failed_login "ssh -o BatchMode=yes bob@10.10.0.12 true" ;;
    8) benign_run root package_check "dpkg -l | wc -l && crontab -l" ;;
    9) benign_run alice doc_archive "tar czf ~/Documents/notes-\$(date +%H%M).tar.gz -C ~/Documents notes.txt" ;;
  esac
  benign_sleep 15 75
done
