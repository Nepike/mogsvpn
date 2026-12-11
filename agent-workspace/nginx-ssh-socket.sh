#!/bin/sh
set -eu

socket=/run/ssh-firefox/web.sock
listen_config=/var/tmp/nginx/listen.conf

test -s "$listen_config"
if [ -S "$socket" ]; then
    rm -- "$socket"
fi
printf 'listen unix:%s;\n' "$socket" >> "$listen_config"
