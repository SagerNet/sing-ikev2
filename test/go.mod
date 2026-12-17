module github.com/sagernet/sing-ikev2/test

go 1.26.11

require (
	github.com/sagernet/sing v0.9.7-0.20261130041551-abc96ebc087c
	github.com/sagernet/sing-ikev2 v0.0.0-00010101000000-000000000000
	github.com/sagernet/sing-tun v0.9.7-0.20261217041505-f007fa411c3f
)

require (
	filippo.io/bigmod v0.1.0 // indirect
	github.com/google/btree v1.1.3 // indirect
	go4.org/netipx v0.0.0-20260823151212-3075585bcbeb // indirect
	golang.org/x/crypto v0.48.0 // indirect
	golang.org/x/sys v0.47.0 // indirect
)

replace github.com/sagernet/sing-ikev2 => ../
