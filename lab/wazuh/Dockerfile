# Wazuh manager without the indexer pipeline (decision D7): Filebeat would only
# keep retrying an indexer that this lab does not run, so its service is removed.
FROM wazuh/wazuh-manager:4.14.10
RUN rm -rf /etc/services.d/filebeat
