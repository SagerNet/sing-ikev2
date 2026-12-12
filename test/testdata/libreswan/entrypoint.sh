#!/bin/sh
set -eu
umask 0022

capture_filter='udp port 500 or udp port 4500 or tcp or ip proto 50'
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
if [ -n "${IKEV2_NAT_KEEP_ALIVE_SECONDS:-}" ]; then
   sed -i "/^	dnssec-enable=no$/a\\	keep-alive=${IKEV2_NAT_KEEP_ALIVE_SECONDS}" /etc/ipsec.conf
fi

mkdir -p /run/pluto /var/lib/ipsec/nss /interop/logs
ipsec checknss
/usr/libexec/ipsec/addconn --config /etc/ipsec.conf --checkconfig

tcpdump -n -U --immediate-mode -i eth0 -w /interop/logs/outer.pcap "(${capture_filter})" >/interop/logs/tcpdump.log 2>&1 &
echo "$!" >/run/libreswan-interop-tcpdump.pid
capture_attempt=0
while ! grep -q 'listening on eth0' /interop/logs/tcpdump.log; do
   capture_attempt=$((capture_attempt + 1))
   if [ "$capture_attempt" -ge 500 ] || ! kill -0 "$(cat /run/libreswan-interop-tcpdump.pid)"; then
      cat /interop/logs/tcpdump.log
      exit 1
   fi
   sleep 0.01
done

install -m 0644 /dev/null /interop/logs/pluto.log
exec /usr/libexec/ipsec/pluto --config /etc/ipsec.conf --nofork
