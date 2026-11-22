#!/usr/bin/env bash
# Benign activity on db-01 (R1.4): database dumps, monitoring, report jobs, cleanup.
source /opt/range/benign-lib.sh

while true; do
  case $((RANDOM % 8)) in
    0) benign_run root db_dump "mysqldump crm | gzip > /var/backups/crm-\$(date +%H%M).sql.gz" ;;
    1) benign_run root monitoring "uptime && free -m && df -h /" ;;
    2) benign_run root process_check "ps aux --sort=-%mem | head -5" ;;
    3) benign_run root conn_check "netstat -tn | grep -c ESTABLISHED" ;;
    4) benign_run deploy report "cut -d, -f4 /srv/exports/customers.csv | sort | uniq -c > /tmp/city-report.txt" ;;
    5) benign_run deploy cleanup "find /srv/backups -name '*.tar.gz' -mmin +60 -delete" ;;
    6) benign_run root export_archive "tar czf /var/backups/exports-\$(date +%H%M).tar.gz /srv/exports" ;;
    7) benign_run root old_dumps "find /var/backups -name 'crm-*.sql.gz' -mmin +30 -delete" ;;
  esac
  benign_sleep 25 100
done
