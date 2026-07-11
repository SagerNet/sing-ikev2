//go:build !linux && !darwin

package ikev2

import (
	"net"
	"net/netip"
)

type packetSource struct {
	addr netip.Addr
}

func enablePacketDestination(conn *net.UDPConn) bool {
	return false
}

func buildPacketSource(source packetSource) []byte {
	return nil
}

func (s *Server) readUDPWithDestination(listener *serverPacketListener) {
}
