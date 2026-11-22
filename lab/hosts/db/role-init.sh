#!/usr/bin/env bash
# db-01 role: start MariaDB (localhost only) and load the fake CRM data once.
mkdir -p /run/mysqld && chown mysql:mysql /run/mysqld
if [ ! -d /var/lib/mysql/mysql ]; then
  mariadb-install-db --user=mysql >/dev/null 2>&1
fi
(mysqld_safe >/dev/null 2>&1 &)
for _ in $(seq 1 30); do mysqladmin ping >/dev/null 2>&1 && break; sleep 1; done
if ! mysql -e 'use crm' >/dev/null 2>&1; then
  mysql < /opt/range/seed.sql
fi
