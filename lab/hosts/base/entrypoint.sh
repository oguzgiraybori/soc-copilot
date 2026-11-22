#!/usr/bin/env bash
# Start-up for every range host: configure + start the Wazuh agent, syslog, cron,
# sshd, then the role's own services and its benign activity generator.
set -u

HOST="${RANGE_HOST:-$(hostname)}"
MANAGER="${WAZUH_MANAGER:-wazuh-manager}"

# --- Wazuh agent -----------------------------------------------------------------
CONF=/var/ossec/etc/ossec.conf
cp /opt/range/ossec-agent.conf "$CONF"
sed -i "s/__MANAGER__/${MANAGER}/g; s/__AGENT_NAME__/${HOST}/g" "$CONF"
if [ -f /opt/range/role-localfiles.xml ]; then
  # Insert role-specific log sources (e.g. nginx access log) at the marker.
  sed -i "/<!--ROLE_LOCALFILES-->/r /opt/range/role-localfiles.xml" "$CONF"
fi
printf '%s' "${WAZUH_REGISTRATION_PASSWORD:-}" > /var/ossec/etc/authd.pass
chown root:wazuh /var/ossec/etc/authd.pass "$CONF"
chmod 640 /var/ossec/etc/authd.pass "$CONF"

# --- base services ---------------------------------------------------------------------
touch /var/log/auth.log /var/log/syslog
chown syslog:adm /var/log/auth.log /var/log/syslog 2>/dev/null || true
rsyslogd
cron
/usr/sbin/sshd

# --- role services (web server, database, ftp, ...) ------------------------------------
if [ -x /opt/range/role-init.sh ]; then
  /opt/range/role-init.sh
fi

# The agent starts after the role so its log files already exist.
/var/ossec/bin/wazuh-control start

# --- benign activity (R1.4) ----------------------------------------------------------------
if [ -x /opt/range/benign.sh ] && [ "${BENIGN_NOISE:-1}" != "0" ]; then
  nohup /opt/range/benign.sh >/var/log/benign/generator.out 2>&1 &
fi

echo "[range] ${HOST} up (manager=${MANAGER}, noise=${BENIGN_NOISE:-1})"
# Keep the container in the foreground; show the agent log for `docker logs`.
exec tail -F /var/ossec/logs/ossec.log
