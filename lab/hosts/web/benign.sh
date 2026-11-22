#!/usr/bin/env bash
# Benign activity on web-01 (R1.4): routine admin checks plus the site backup job.
# Several of these look like attacker discovery/collection on purpose (uname, ps,
# tar, scp with host-key checking off): that is what makes triage a real problem.
source /opt/range/benign-lib.sh

last_backup=0
while true; do
  case $((RANDOM % 7)) in
    0) benign_run root healthcheck "curl -s -o /dev/null http://127.0.0.1/health" ;;
    1) benign_run root log_review "tail -n 200 /var/log/nginx/access.log | awk '{print \$1}' | sort | uniq -c | sort -rn | head -5" ;;
    2) benign_run root disk_check "df -h / && du -sh /var/www/html" ;;
    3) benign_run root process_check "ps aux --sort=-%cpu | head -5" ;;
    4) benign_run root config_test "nginx -t" ;;
    5) benign_run root sysinfo "uname -a && uptime" ;;
    6) benign_run root net_check "ss -tlnp | head -20" ;;
  esac

  # Site backup to db-01 every ~15 minutes (same SSH path an attacker would reuse).
  now=$(date +%s)
  if [ $((now - last_backup)) -gt $((900 / NOISE)) ]; then
    benign_run root site_backup "tar czf /var/backups/www-\$(date +%H%M).tar.gz -C /var/www html && scp -q -o StrictHostKeyChecking=no -o ConnectTimeout=5 /var/backups/www-*.tar.gz deploy@10.10.0.12:/srv/backups/ ; rm -f /var/backups/www-*.tar.gz"
    last_backup=$now
  fi
  benign_sleep 20 90
done
