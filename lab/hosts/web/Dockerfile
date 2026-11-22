# web-01: internet-facing web server (nginx). The assumed-breach foothold (R2.2).
# A legitimate nightly backup job copies the site to db-01 over SSH with root's key;
# that key, the matching known_hosts entry and root's shell history are what a real
# attacker would find and reuse (credential reuse -> lateral movement, T1552/T1021.004).
FROM soc/range-base:latest

RUN apt-get update && apt-get install -y --no-install-recommends nginx \
    && rm -rf /var/lib/apt/lists/*

COPY hosts/web/site/ /var/www/html/
COPY hosts/web/nginx-site.conf /etc/nginx/sites-available/default
COPY hosts/web/role-init.sh hosts/web/benign.sh /opt/range/
COPY hosts/web/role-localfiles.xml /opt/range/role-localfiles.xml
COPY hosts/web/root_bash_history /root/.bash_history

# alice is a web admin: she may reload nginx and read its logs with sudo.
RUN useradd -m -s /bin/bash alice \
    && printf 'alice ALL=(root) NOPASSWD: /usr/sbin/nginx, /usr/bin/tail\n' > /etc/sudoers.d/alice \
    && chmod 440 /etc/sudoers.d/alice && mkdir -p /root/.ssh /home/alice/.ssh /var/backups

COPY build/keys/backup_ed25519 /root/.ssh/id_ed25519
COPY build/keys/backup_ed25519.pub /root/.ssh/id_ed25519.pub
COPY build/keys/alice_ed25519.pub /home/alice/.ssh/authorized_keys
# alice copied her private key to the web server, and root has an SSH config entry for
# her workstation: the credential reused by scenarios S4/S5 (T1552.004 -> T1021.004).
COPY build/keys/alice_ed25519 /home/alice/.ssh/id_ed25519
COPY hosts/web/root_ssh_config /root/.ssh/config

RUN chmod 700 /root/.ssh && chmod 600 /root/.ssh/id_ed25519 \
    && chown -R alice:alice /home/alice/.ssh && chmod 700 /home/alice/.ssh \
    && chmod 600 /home/alice/.ssh/authorized_keys /home/alice/.ssh/id_ed25519 /root/.ssh/config \
    && chmod +x /opt/range/*.sh
