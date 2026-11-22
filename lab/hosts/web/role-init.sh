#!/usr/bin/env bash
# web-01 role: start nginx.
mkdir -p /var/log/nginx && touch /var/log/nginx/access.log /var/log/nginx/error.log
nginx
