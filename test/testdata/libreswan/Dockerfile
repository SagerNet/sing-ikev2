FROM debian:trixie-slim

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install --yes --no-install-recommends \
        iproute2 \
        iptables \
        iputils-ping \
        libreswan \
        tcpdump \
    && rm -rf /var/lib/apt/lists/*

COPY ipsec.conf /etc/ipsec.conf
COPY entrypoint.sh /usr/local/bin/libreswan-interop
COPY interop-updown.sh /usr/local/bin/libreswan-interop-updown

RUN chmod 0755 /usr/local/bin/libreswan-interop /usr/local/bin/libreswan-interop-updown \
    && chmod 0644 /etc/ipsec.conf \
    && mkdir -p /etc/ipsec.d /var/lib/ipsec/nss /run/pluto /interop/logs

ENTRYPOINT ["/usr/local/bin/libreswan-interop"]
