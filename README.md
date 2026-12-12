# sing-ikev2

IKEv2 client and server library for Go.

Both endpoints process IPsec ESP in userspace and support UDP and TCP
encapsulation. Applications exchange IPv4 and IPv6 packets with the tunnel
and manage their own network interfaces and routes.

## Usage

Requires Go 1.26.11 or later.

```sh
go get github.com/sagernet/sing-ikev2
```

See [the interoperability tests](test/interop_test.go) for examples of
starting a client or server and exchanging packets with strongSwan.

## Tests

Run `make test` for the full suite. The interoperability tests build and run
strongSwan and Libreswan in privileged Linux containers using Docker.
Libreswan TCP tests require ESP-in-TCP support in the Docker host kernel.

To test pre-shared keys, certificates, EAP-MSCHAPv2 and EAP-TLS over
loopback without Docker, run

```sh
go -C test test -run '^TestServerMultipleAuthenticationMethods$' -v
```
