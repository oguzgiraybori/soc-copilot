# Base image for every range host (R1.1): Ubuntu 24.04 + Wazuh agent + the
# telemetry a SOC would normally have (syslog, sshd logs, command lines via snoopy).
# Packages are installed at BUILD time (with internet). At RUN time the hosts sit
# on internal Docker networks with no internet at all (R1.2).
FROM ubuntu:24.04

ARG WAZUH_VERSION=4.14.10-1
ENV DEBIAN_FRONTEND=noninteractive TZ=UTC

# Ordinary admin tooling. net-tools gives ifconfig/netstat/arp, which several stock
# Caldera discovery abilities call; curl/openssh-client are used by lateral-movement
# and exfiltration abilities as well as by the benign activity generator.
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl gnupg lsb-release apt-transport-https \
      rsyslog openssh-server openssh-client cron sudo procps psmisc lsof \
      net-tools iproute2 iputils-ping dnsutils less vim-tiny nano \
      python3 tar gzip zip unzip file jq git gpg \
      snoopy \
    && rm -rf /var/lib/apt/lists/*

# Wazuh agent from the official repository, pinned to the manager's version.
RUN curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --dearmor -o /usr/share/keyrings/wazuh.gpg \
    && echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" > /etc/apt/sources.list.d/wazuh.list \
    && apt-get update && apt-get install -y --no-install-recommends wazuh-agent=${WAZUH_VERSION} \
    && rm -rf /var/lib/apt/lists/* /etc/apt/sources.list.d/wazuh.list

# rsyslog inside a container: no kernel log access, so drop imklog.
RUN sed -i 's/^module(load="imklog"/#module(load="imklog"/' /etc/rsyslog.conf

# snoopy: log every exec of a dynamically linked program (command line, user, cwd)
# to syslog -> /var/log/auth.log -> Wazuh (decision D8). Our Wazuh decoder parses
# exactly this message format (lab/wazuh/local_decoder.xml).
COPY snoopy.ini /etc/snoopy.ini
RUN LIB="$(find / -name 'libsnoopy.so*' -type f 2>/dev/null | head -1)" \
    && test -n "$LIB" && echo "$LIB" > /etc/ld.so.preload

# sshd: key-based logins inside the range (lateral movement uses keys).
RUN mkdir -p /run/sshd && ssh-keygen -A \
    && sed -i 's/^#\?PermitRootLogin .*/PermitRootLogin prohibit-password/; s/^#\?PasswordAuthentication .*/PasswordAuthentication yes/; s/^#\?LogLevel .*/LogLevel VERBOSE/' /etc/ssh/sshd_config

COPY ossec-agent.conf /opt/range/ossec-agent.conf
COPY entrypoint.sh benign-lib.sh /opt/range/
RUN chmod +x /opt/range/*.sh && mkdir -p /var/log/benign

ENTRYPOINT ["/opt/range/entrypoint.sh"]
