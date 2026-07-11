//go:build darwin

package ikev2

import "golang.org/x/sys/unix"

const ipv4PacketInfoOption = unix.IP_RECVPKTINFO
