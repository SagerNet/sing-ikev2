//go:build linux || darwin

package ikev2

import (
	"encoding/binary"
	"net"
	"net/netip"
	"time"

	M "github.com/sagernet/sing/common/metadata"

	"golang.org/x/sys/unix"
)

const packetDestinationControlSize = 128

type packetSource struct {
	addr    netip.Addr
	ifindex uint32
}

func enablePacketDestination(conn *net.UDPConn) bool {
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return false
	}
	localAddress := conn.LocalAddr().(*net.UDPAddr)
	var enabled bool
	err = rawConn.Control(func(fd uintptr) {
		if localAddress.IP.To4() != nil {
			enabled = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, ipv4PacketInfoOption, 1) == nil
			return
		}
		enabled = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO, 1) == nil
		_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, ipv4PacketInfoOption, 1)
	})
	return err == nil && enabled
}

func parsePacketDestination(control []byte) packetSource {
	for len(control) > 0 {
		header, data, remainder, err := unix.ParseOneSocketControlMessage(control)
		if err != nil {
			return packetSource{}
		}
		switch {
		case header.Level == unix.IPPROTO_IP && header.Type == unix.IP_PKTINFO && len(data) >= unix.SizeofInet4Pktinfo:
			return packetSource{
				addr:    netip.AddrFrom4([4]byte(data[8:12])),
				ifindex: binary.NativeEndian.Uint32(data[0:4]),
			}
		case header.Level == unix.IPPROTO_IPV6 && header.Type == unix.IPV6_PKTINFO && len(data) >= unix.SizeofInet6Pktinfo:
			return packetSource{
				addr:    netip.AddrFrom16([16]byte(data[0:16])).Unmap(),
				ifindex: binary.NativeEndian.Uint32(data[16:20]),
			}
		}
		control = remainder
	}
	return packetSource{}
}

func putCmsghdr(control []byte, level int32, msgType int32, dataLen int) []byte {
	cmsgLen := unix.CmsgLen(dataLen)
	if unix.SizeofCmsghdr == 16 {
		binary.NativeEndian.PutUint64(control[0:8], uint64(cmsgLen))
	} else {
		binary.NativeEndian.PutUint32(control[0:4], uint32(cmsgLen))
	}
	binary.NativeEndian.PutUint32(control[unix.SizeofCmsghdr-8:unix.SizeofCmsghdr-4], uint32(level))
	binary.NativeEndian.PutUint32(control[unix.SizeofCmsghdr-4:unix.SizeofCmsghdr], uint32(msgType))
	return control[unix.CmsgLen(0):cmsgLen]
}

func buildPacketSource(source packetSource) []byte {
	if !source.addr.IsValid() {
		return nil
	}
	if source.addr.Is4() {
		control := make([]byte, unix.CmsgSpace(unix.SizeofInet4Pktinfo))
		body := putCmsghdr(control, unix.IPPROTO_IP, unix.IP_PKTINFO, unix.SizeofInet4Pktinfo)
		addr := source.addr.As4()
		copy(body[4:8], addr[:])
		return control
	}
	control := make([]byte, unix.CmsgSpace(unix.SizeofInet6Pktinfo))
	body := putCmsghdr(control, unix.IPPROTO_IPV6, unix.IPV6_PKTINFO, unix.SizeofInet6Pktinfo)
	addr := source.addr.As16()
	copy(body[0:16], addr[:])
	if source.addr.IsLinkLocalUnicast() {
		binary.NativeEndian.PutUint32(body[16:20], source.ifindex)
	}
	return control
}

func (s *Server) readUDPWithDestination(listener *serverPacketListener) {
	control := make([]byte, packetDestinationControlSize)
	var retryDelay time.Duration
	for {
		options := udpReadWaitOptions(s.options.IncomingPacketHeadroom(), s.options.MTU, 0)
		buffer := options.NewPacketBuffer()
		n, controlLength, _, source, err := listener.udpConn.ReadMsgUDPAddrPort(buffer.FreeBytes(), control)
		if err != nil {
			buffer.Release()
			if !s.waitReadRetry("read IKEv2 UDP transport", err, &retryDelay) {
				return
			}
			continue
		}
		retryDelay = 0
		buffer.Truncate(n)
		options.PostReturn(buffer)
		s.handleDatagram(listener, buffer, M.SocksaddrFromNetIP(source).Unwrap(), parsePacketDestination(control[:controlLength]))
	}
}
