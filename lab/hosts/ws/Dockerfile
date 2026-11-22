# ws-01: employee workstation (user alice). Alice browses the company website,
# administers web-01 over SSH, and checks reports on db-01.
FROM soc/range-base:latest

RUN useradd -m -s /bin/bash alice && mkdir -p /home/alice/.ssh /home/alice/Documents
COPY build/keys/alice_ed25519 /home/alice/.ssh/id_ed25519
COPY build/keys/alice_ed25519.pub /home/alice/.ssh/id_ed25519.pub
COPY build/keys/alice_ed25519.pub /home/alice/.ssh/authorized_keys
COPY hosts/ws/ssh_config /home/alice/.ssh/config
COPY hosts/ws/benign.sh /opt/range/

RUN chown -R alice:alice /home/alice && chmod 700 /home/alice/.ssh \
    && chmod 600 /home/alice/.ssh/id_ed25519 /home/alice/.ssh/config /home/alice/.ssh/authorized_keys \
    && chmod +x /opt/range/*.sh
