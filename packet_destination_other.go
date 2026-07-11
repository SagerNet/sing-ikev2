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

func newUDPPacketSourceWriter(conn *net.UDPConn) packetSourceBatchWriter {
	return nil
}

func (s *Server) readUDPWithDestination(listener *serverPacketListener) {
}
