package ikev2

import "net/netip"

const (
	PacketFrontHeadroom = espHeaderLength + espMaximumIVLength + ikeTCPLengthSize
	PacketRearHeadroom  = espMaximumPadding + 2 + espMaximumICVLength

	espAEADMaximumPadding     = 3
	espAEADICVLength          = 16
	espMinimumMaximumOverhead = espHeaderLength + espMinimumIVLength + espAEADMaximumPadding + 2 + espAEADICVLength
)

func TunnelMTU(ipv6 bool, tcpEncapsulation bool) uint32 {
	peer := netip.IPv4Unspecified()
	if ipv6 {
		peer = netip.IPv6Unspecified()
	}
	return uint32(outerMTU - encapsulationOverhead(peer, tcpEncapsulation) - espHeaderLength - espMaximumIVLength - PacketRearHeadroom)
}

func MaxTunnelMTU() uint32 {
	return uint32(outerMTU - encapsulationOverhead(netip.IPv4Unspecified(), false) - espMinimumMaximumOverhead)
}
