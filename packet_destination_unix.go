//go:build linux || darwin

package ikev2

import (
	"net"
	"net/netip"
	"syscall"
	"unsafe"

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
	for len(control) >= unix.SizeofCmsghdr {
		header := (*unix.Cmsghdr)(unsafe.Pointer(&control[0]))
		length := int(header.Len)
		if length < unix.CmsgLen(0) || length > len(control) {
			return packetSource{}
		}
		data := control[unix.CmsgLen(0):length]
		switch {
		case header.Level == unix.IPPROTO_IP && header.Type == unix.IP_PKTINFO && len(data) >= unix.SizeofInet4Pktinfo:
			info := (*unix.Inet4Pktinfo)(unsafe.Pointer(&data[0]))
			return packetSource{addr: netip.AddrFrom4(info.Addr), ifindex: uint32(info.Ifindex)}
		case header.Level == unix.IPPROTO_IPV6 && header.Type == unix.IPV6_PKTINFO && len(data) >= unix.SizeofInet6Pktinfo:
			info := (*unix.Inet6Pktinfo)(unsafe.Pointer(&data[0]))
			return packetSource{addr: netip.AddrFrom16(info.Addr).Unmap(), ifindex: uint32(info.Ifindex)}
		}
		control = control[min(unix.CmsgSpace(length-unix.CmsgLen(0)), len(control)):]
	}
	return packetSource{}
}

func buildPacketSource(source packetSource) []byte {
	if !source.addr.IsValid() {
		return nil
	}
	if source.addr.Is4() {
		control := make([]byte, unix.CmsgSpace(unix.SizeofInet4Pktinfo))
		header := (*unix.Cmsghdr)(unsafe.Pointer(&control[0]))
		header.Level = unix.IPPROTO_IP
		header.Type = unix.IP_PKTINFO
		header.SetLen(unix.CmsgLen(unix.SizeofInet4Pktinfo))
		info := (*unix.Inet4Pktinfo)(unsafe.Pointer(&control[unix.CmsgLen(0)]))
		info.Spec_dst = source.addr.As4()
		return control
	}
	control := make([]byte, unix.CmsgSpace(unix.SizeofInet6Pktinfo))
	header := (*unix.Cmsghdr)(unsafe.Pointer(&control[0]))
	header.Level = unix.IPPROTO_IPV6
	header.Type = unix.IPV6_PKTINFO
	header.SetLen(unix.CmsgLen(unix.SizeofInet6Pktinfo))
	info := (*unix.Inet6Pktinfo)(unsafe.Pointer(&control[unix.CmsgLen(0)]))
	info.Addr = source.addr.As16()
	if source.addr.IsLinkLocalUnicast() {
		info.Ifindex = source.ifindex
	}
	return control
}

func peekUDPPacket(fd uintptr, buffer *[1]byte) syscall.Errno {
	for {
		_, _, errno := unix.Syscall6(unix.SYS_RECVFROM, fd, uintptr(unsafe.Pointer(&buffer[0])), 1, unix.MSG_PEEK, 0, 0)
		if errno != syscall.EINTR {
			return errno
		}
	}
}
