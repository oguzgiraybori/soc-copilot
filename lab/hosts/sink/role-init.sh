#!/usr/bin/env bash
# sink-01 role: FTP server that receives the (fake) stolen data.
touch /var/log/vsftpd.log
(vsftpd /etc/vsftpd.conf >/dev/null 2>&1 &)
