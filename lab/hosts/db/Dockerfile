# db-01: internal database server holding the company's customer data.
# deploy = service account used by web-01's backup job (key-based SSH from web-01);
# it owns the CSV exports, which is exactly what makes it worth stealing.
FROM soc/range-base:latest

RUN apt-get update && apt-get install -y --no-install-recommends mariadb-server mariadb-client \
    && rm -rf /var/lib/apt/lists/*

COPY hosts/db/90-range.cnf /etc/mysql/mariadb.conf.d/90-range.cnf
COPY hosts/db/gen_customers.py hosts/db/role-init.sh hosts/db/benign.sh /opt/range/

RUN groupadd analysts \
    && useradd -m -s /bin/bash deploy \
    && useradd -m -s /bin/bash -G analysts alice \
    && mkdir -p /srv/backups /srv/exports /home/deploy/.ssh /home/alice/.ssh \
    && python3 /opt/range/gen_customers.py csv > /srv/exports/customers.csv \
    && python3 /opt/range/gen_customers.py sql > /opt/range/seed.sql \
    && chown -R deploy:deploy /srv/backups \
    && chown deploy:analysts /srv/exports /srv/exports/customers.csv \
    && chmod 750 /srv/exports && chmod 640 /srv/exports/customers.csv

COPY build/keys/backup_ed25519.pub /home/deploy/.ssh/authorized_keys
COPY build/keys/alice_ed25519.pub /home/alice/.ssh/authorized_keys

RUN chown -R deploy:deploy /home/deploy/.ssh && chown -R alice:alice /home/alice/.ssh \
    && chmod 700 /home/deploy/.ssh /home/alice/.ssh \
    && chmod 600 /home/deploy/.ssh/authorized_keys /home/alice/.ssh/authorized_keys \
    && chmod +x /opt/range/*.sh
