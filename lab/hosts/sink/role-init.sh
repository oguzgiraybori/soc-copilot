#!/usr/bin/env bash
# sink-01 role: FTP server that receives the (fake) stolen data.
(vsftpd /etc/vsftpd.conf >/dev/null 2>&1 &)
