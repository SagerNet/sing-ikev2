//go:build !linux && !darwin

package ikev2

import (
	"net"
	"net/netip"
)

const packetDestinationControlSize = 0

type packetSource struct {
	addr netip.Addr
}

func enablePacketDestination(conn *net.UDPConn) bool {
	return false
}

func readPacketWithDestination(reader udpMessageReader, buffer []byte, control []byte) (int, netip.AddrPort, packetSource, error) {
	n, _, _, source, err := reader.ReadMsgUDPAddrPort(buffer, control)
	return n, source, packetSource{}, err
}

func buildPacketSource(source packetSource) []byte {
	return nil
}
