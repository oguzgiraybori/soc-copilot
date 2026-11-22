# sink-01: exfiltration sink (brief §5). It stands for an attacker-controlled
# external server, but lives inside the range, so stolen (fake) data never leaves
# the VPS. Runs an FTP server that Caldera's stock FTP-exfiltration ability uses.
# The FTP account below is a dummy, range-internal value (not a real secret).
FROM soc/range-base:latest

RUN apt-get update && apt-get install -y --no-install-recommends vsftpd \
    && rm -rf /var/lib/apt/lists/*

RUN useradd -m -s /bin/bash drop && echo 'drop:Exf1lDrop-RangeOnly' | chpasswd \
    && mkdir -p /home/drop/incoming /var/run/vsftpd/empty \
    && chown drop:drop /home/drop/incoming

COPY hosts/sink/vsftpd.conf /etc/vsftpd.conf
COPY hosts/sink/role-init.sh /opt/range/
COPY hosts/sink/role-localfiles.xml /opt/range/role-localfiles.xml
RUN chmod +x /opt/range/*.sh
