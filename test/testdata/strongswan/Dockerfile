ARG DEBIAN_SUITE=trixie
FROM debian:${DEBIAN_SUITE}-slim

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install --yes --no-install-recommends \
        charon-systemd \
        iptables \
        iproute2 \
        iputils-ping \
        libcharon-extauth-plugins \
        libcharon-extra-plugins \
        libstrongswan-extra-plugins \
        strongswan-swanctl \
        tcpdump \
    && rm -rf /var/lib/apt/lists/*

COPY strongswan.conf /etc/strongswan.conf
COPY entrypoint.sh /usr/local/bin/strongswan-interop

RUN chmod 0755 /usr/local/bin/strongswan-interop \
    && mkdir -p /etc/swanctl/x509 /etc/swanctl/x509ca /etc/swanctl/rsa /etc/swanctl/pkcs8 /interop/logs

ENTRYPOINT ["/usr/local/bin/strongswan-interop"]
