#!/bin/sh
set -eu

printf "%s PLUTO_PEER_DNS_INFO='%s' PLUTO_PEER_DOMAIN_INFO='%s'\n" \
   "${PLUTO_VERB:-}" "${PLUTO_PEER_DNS_INFO:-}" "${PLUTO_PEER_DOMAIN_INFO:-}" \
   >>/interop/logs/updown.env

exec /usr/libexec/ipsec/_updown "$@"
