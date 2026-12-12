#!/bin/sh
set -eu
umask 0022

capture_filter='udp port 500 or udp port 4500 or ip proto 50'
if [ -n "${IKEV2_REMOTE_ADDRESS:-}" ]; then
   remote_address=$(getent ahostsv4 "${IKEV2_REMOTE_ADDRESS}" | awk 'NR == 1 { print $1; exit }')
   [ -n "${remote_address}" ]
   iptables -t nat -A POSTROUTING -d "${remote_address}" -p udp --sport 500 -j MASQUERADE --to-ports 5500
   iptables -t nat -A POSTROUTING -d "${remote_address}" -p udp --sport 4500 -j MASQUERADE --to-ports 5501
   if [ -n "${IKEV2_REMOTE_IKE_PORT:-}" ]; then
      iptables -t nat -A OUTPUT -d "${remote_address}" -p udp --dport 500 -j DNAT --to-destination "${remote_address}:${IKEV2_REMOTE_IKE_PORT}"
      iptables -t nat -A OUTPUT -d "${remote_address}" -p udp --dport 4500 -j DNAT --to-destination "${remote_address}:${IKEV2_REMOTE_NATT_PORT}"
      capture_filter="${capture_filter} or udp port ${IKEV2_REMOTE_IKE_PORT} or udp port ${IKEV2_REMOTE_NATT_PORT}"
   fi
fi

if [ "${IKEV2_ENABLE_IPV6:-no}" = yes ]; then
   printf '0\n' >/proc/sys/net/ipv6/conf/all/disable_ipv6
   printf '0\n' >/proc/sys/net/ipv6/conf/default/disable_ipv6
   printf '0\n' >/proc/sys/net/ipv6/conf/eth0/disable_ipv6
fi
if [ -n "${IKEV2_INNER_ADDRESS:-}" ]; then
   ip address add "${IKEV2_INNER_ADDRESS}" dev lo
fi
if [ "${IKEV2_RESOLVE_DNS:-no}" = yes ]; then
   sed -i 's/ socket-default vici$/ socket-default vici resolve/' /etc/strongswan.conf
fi
if [ "${IKEV2_RSA_PSS:-no}" = yes ]; then
   sed -i 's/^   rsa_pss = no$/   rsa_pss = yes/' /etc/strongswan.conf
fi
if [ "${IKEV2_RSA_PSS_TRAILERFIELD:-no}" = yes ]; then
   sed -i 's/^   rsa_pss_trailerfield = no$/   rsa_pss_trailerfield = yes/' /etc/strongswan.conf
fi
if [ "${IKEV2_SIGNATURE_AUTHENTICATION:-yes}" = no ]; then
   sed -i "/^charon-systemd {$/a\\   signature_authentication = no" /etc/strongswan.conf
fi
if [ -n "${IKEV2_TLS_VERSION_MAX:-}" ]; then
   sed -i "/^charon-systemd {$/a\\   tls {\\n      version_max = ${IKEV2_TLS_VERSION_MAX}\\n   }" /etc/strongswan.conf
fi
if [ -n "${IKEV2_NAT_KEEP_ALIVE_SECONDS:-}" ]; then
   sed -i "/^charon-systemd {$/a\\   keep_alive = ${IKEV2_NAT_KEEP_ALIVE_SECONDS}s" /etc/strongswan.conf
fi
if [ -n "${IKEV2_RETRANSMIT_TIMEOUT:-}" ]; then
   sed -i "/^charon-systemd {$/a\\   retransmit_timeout = ${IKEV2_RETRANSMIT_TIMEOUT}" /etc/strongswan.conf
fi
if [ -n "${IKEV2_COOKIE_THRESHOLD:-}" ]; then
   sed -i "/^charon-systemd {$/a\\   cookie_threshold = ${IKEV2_COOKIE_THRESHOLD}\\n   cookie_threshold_ip = ${IKEV2_COOKIE_THRESHOLD}" /etc/strongswan.conf
fi
if [ "${IKEV2_USERSPACE_ESP:-no}" = yes ]; then
   sed -i 's/ kernel-netlink / chapoly kernel-libipsec kernel-netlink /' /etc/strongswan.conf
   mkdir -p /dev/net
   [ -c /dev/net/tun ] || mknod /dev/net/tun c 10 200
   chmod 0600 /dev/net/tun
fi
tcpdump -n -U --immediate-mode -i eth0 -w /interop/logs/outer.pcap "(${capture_filter})" >/interop/logs/tcpdump.log 2>&1 &
echo "$!" >/run/strongswan-interop-tcpdump.pid
capture_attempt=0
while ! grep -q 'listening on eth0' /interop/logs/tcpdump.log; do
   capture_attempt=$((capture_attempt + 1))
   if [ "$capture_attempt" -ge 500 ] || ! kill -0 "$(cat /run/strongswan-interop-tcpdump.pid)"; then
      cat /interop/logs/tcpdump.log
      exit 1
   fi
   sleep 0.01
done

mkdir -p /run/strongswan
install -m 0644 /dev/null /interop/logs/charon.log
exec /usr/sbin/charon-systemd
