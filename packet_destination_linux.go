//go:build linux

package ikev2

import (
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"golang.org/x/sys/unix"
)

const (
	ipv4PacketInfoOption      = unix.IP_PKTINFO
	linuxPacketMmsgBatchCount = 64
)

type packetMmsghdr struct {
	msgHdr unix.Msghdr
	msgLen uint32
}

type linuxPacketSourceWriter struct {
	rawConn        syscall.RawConn
	forceInet6     bool
	access         sync.Mutex
	names          []unix.RawSockaddrAny
	iovecs         []unix.Iovec
	msgvec         []packetMmsghdr
	pending        []packetMmsghdr
	writeErr       syscall.Errno
	messageTooLong bool
}

func newUDPPacketSourceWriter(conn *net.UDPConn) packetSourceBatchWriter {
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return nil
	}
	return &linuxPacketSourceWriter{
		rawConn:    rawConn,
		forceInet6: conn.LocalAddr().(*net.UDPAddr).IP.To4() == nil,
	}
}

func (w *linuxPacketSourceWriter) writeBatch(buffers []*buf.Buffer, control []byte, peer netip.AddrPort) error {
	if len(buffers) == 0 {
		return nil
	}
	w.access.Lock()
	defer w.access.Unlock()
	defer buf.ReleaseMulti(buffers)
	size := len(buffers)
	if cap(w.names) < size {
		w.names = make([]unix.RawSockaddrAny, size)
	} else {
		w.names = w.names[:size]
	}
	if cap(w.iovecs) < size {
		w.iovecs = make([]unix.Iovec, size)
	} else {
		w.iovecs = w.iovecs[:size]
	}
	if cap(w.msgvec) < size {
		w.msgvec = make([]packetMmsghdr, size)
	} else {
		w.msgvec = w.msgvec[:size]
	}
	defer func() {
		clear(w.iovecs)
		clear(w.msgvec)
		w.names = w.names[:0]
		w.iovecs = w.iovecs[:0]
		w.msgvec = w.msgvec[:0]
		w.pending = nil
	}()
	for i, buffer := range buffers {
		w.names[i] = unix.RawSockaddrAny{}
		w.iovecs[i] = unix.Iovec{}
		w.msgvec[i] = packetMmsghdr{}
		w.msgvec[i].msgHdr.Name = (*byte)(unsafe.Pointer(&w.names[i]))
		w.msgvec[i].msgHdr.Namelen = M.AddrPortToRawSockaddrAny(&w.names[i], peer, w.forceInet6)
		w.msgvec[i].msgHdr.Control = &control[0]
		w.msgvec[i].msgHdr.SetControllen(len(control))
		if !buffer.IsEmpty() {
			w.iovecs[i] = buffer.Iovec(buffer.Len())
			w.msgvec[i].msgHdr.Iov = &w.iovecs[i]
			w.msgvec[i].msgHdr.SetIovlen(1)
		}
	}
	w.pending = w.msgvec
	w.writeErr, w.messageTooLong = 0, false
	err := w.rawConn.Write(w.write)
	if w.writeErr != 0 {
		err = os.NewSyscallError("sendmmsg", w.writeErr)
	} else if err == nil && w.messageTooLong {
		err = os.NewSyscallError("sendmmsg", syscall.EMSGSIZE)
	}
	return err
}

func (w *linuxPacketSourceWriter) write(fd uintptr) bool {
	for len(w.pending) > 0 {
		r0, _, errno := unix.Syscall6(unix.SYS_SENDMMSG, fd, uintptr(unsafe.Pointer(&w.pending[0])), uintptr(len(w.pending)), 0, 0, 0)
		switch errno {
		case 0:
		case syscall.EINTR:
			continue
		case syscall.EAGAIN:
			return false
		case syscall.EMSGSIZE:
			w.messageTooLong = true
			w.pending = w.pending[1:]
			continue
		default:
			if errno == syscall.EWOULDBLOCK {
				return false
			}
			w.writeErr = errno
			return true
		}
		if r0 == 0 {
			w.writeErr = syscall.EIO
			return true
		}
		w.pending = w.pending[int(r0):]
	}
	return true
}

func (s *Server) readUDPWithDestination(listener *serverPacketListener) {
	rawConn, err := listener.udpConn.SyscallConn()
	if err != nil {
		s.readUDPWithDestinationSingle(listener)
		return
	}
	buffers := make([]*buf.Buffer, linuxPacketMmsgBatchCount)
	sources := make([]M.Socksaddr, linuxPacketMmsgBatchCount)
	locals := make([]packetSource, linuxPacketMmsgBatchCount)
	names := make([]unix.RawSockaddrAny, linuxPacketMmsgBatchCount)
	controls := make([][packetDestinationControlSize]byte, linuxPacketMmsgBatchCount)
	iovecs := make([]unix.Iovec, linuxPacketMmsgBatchCount)
	msgvec := make([]packetMmsghdr, linuxPacketMmsgBatchCount)
	var (
		readN         int
		readErr       error
		released      = true
		probe         bool
		probeBuffer   [1]byte
		activeOptions N.ReadWaitOptions
		retryDelay    time.Duration
	)
	releaseBuffers := func() {
		clear(iovecs)
		clear(msgvec)
		buf.ReleaseMulti(buffers)
		clear(buffers)
		released = true
	}
	defer releaseBuffers()
	readBatch := func(fd uintptr) bool {
		if probe {
			probe = false
			errno := peekUDPPacket(fd, &probeBuffer)
			if errno == syscall.EAGAIN || errno == syscall.EWOULDBLOCK {
				return false
			}
			if errno != 0 {
				readN = 0
				readErr = os.NewSyscallError("recvfrom", errno)
				return true
			}
		}
		options := udpReadWaitOptions(s.options.IncomingPacketHeadroom(), s.options.MTU, 0)
		if !released && options != activeOptions {
			releaseBuffers()
		}
		activeOptions = options
		for i := range msgvec {
			buffer := buffers[i]
			if buffer == nil {
				buffer = options.NewPacketBuffer()
				buffers[i] = buffer
			}
			iovecs[i] = buffer.Iovec(buffer.FreeLen())
			names[i] = unix.RawSockaddrAny{}
			clear(controls[i][:])
			msgvec[i] = packetMmsghdr{}
			msgvec[i].msgHdr.Name = (*byte)(unsafe.Pointer(&names[i]))
			msgvec[i].msgHdr.Namelen = unix.SizeofSockaddrAny
			msgvec[i].msgHdr.Iov = &iovecs[i]
			msgvec[i].msgHdr.SetIovlen(1)
			msgvec[i].msgHdr.Control = &controls[i][0]
			msgvec[i].msgHdr.SetControllen(packetDestinationControlSize)
		}
		released = false
		for {
			r0, _, recvErrno := unix.Syscall6(unix.SYS_RECVMMSG, fd, uintptr(unsafe.Pointer(&msgvec[0])), uintptr(len(msgvec)), 0, 0, 0)
			switch recvErrno {
			case 0:
				readN = int(r0)
				readErr = nil
			case syscall.EINTR:
				continue
			case syscall.EAGAIN:
				releaseBuffers()
				return false
			default:
				if recvErrno == syscall.EWOULDBLOCK {
					releaseBuffers()
					return false
				}
				readN = 0
				readErr = os.NewSyscallError("recvmmsg", recvErrno)
			}
			break
		}
		if readN == 0 && readErr == nil {
			readErr = io.EOF
		}
		for i := range readN {
			buffer := buffers[i]
			buffer.Truncate(int(msgvec[i].msgLen))
			options.PostReturn(buffer)
			sources[i] = M.SocksaddrFromRawSockaddrAny(&names[i]).Unwrap()
			locals[i] = parsePacketDestination(controls[i][:msgvec[i].msgHdr.Controllen])
		}
		return true
	}
	for {
		readN = 0
		readErr = nil
		probe = released
		err = rawConn.Read(readBatch)
		if err == nil {
			err = readErr
		}
		if err != nil {
			releaseBuffers()
			if !s.waitReadRetry("read IKEv2 UDP transport", err, &retryDelay) {
				return
			}
			continue
		}
		clear(iovecs)
		clear(msgvec)
		retryDelay = 0
		for i := range readN {
			buffer := buffers[i]
			buffers[i] = nil
			s.handleDatagram(listener, buffer, sources[i], locals[i])
		}
	}
}

func (s *Server) readUDPWithDestinationSingle(listener *serverPacketListener) {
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
