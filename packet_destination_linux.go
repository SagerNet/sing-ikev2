//go:build linux

package ikev2

import "golang.org/x/sys/unix"

const ipv4PacketInfoOption = unix.IP_PKTINFO
