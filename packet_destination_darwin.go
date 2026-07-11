//go:build darwin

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
	ipv4PacketInfoOption   = unix.IP_RECVPKTINFO
	darwinPacketBatchCount = 64
)

type darwinMsghdrX struct {
	name       *byte
	namelen    uint32
	iov        *unix.Iovec
	iovlen     int32
	control    *byte
	controllen uint32
	flags      int32
	datalen    uint64
}

type darwinPacketSourceWriter struct {
	rawConn        syscall.RawConn
	forceInet6     bool
	access         sync.Mutex
	names          []unix.RawSockaddrAny
	iovecs         []unix.Iovec
	msghdrs        []unix.Msghdr
	index          int
	writeErr       syscall.Errno
	messageTooLong bool
}

func newUDPPacketSourceWriter(conn *net.UDPConn) packetSourceBatchWriter {
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return nil
	}
	return &darwinPacketSourceWriter{
		rawConn:    rawConn,
		forceInet6: conn.LocalAddr().(*net.UDPAddr).IP.To4() == nil,
	}
}

func (w *darwinPacketSourceWriter) writeBatch(buffers []*buf.Buffer, control []byte, peer netip.AddrPort) error {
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
	if cap(w.msghdrs) < size {
		w.msghdrs = make([]unix.Msghdr, size)
	} else {
		w.msghdrs = w.msghdrs[:size]
	}
	defer func() {
		clear(w.iovecs)
		clear(w.msghdrs)
		w.names = w.names[:0]
		w.iovecs = w.iovecs[:0]
		w.msghdrs = w.msghdrs[:0]
	}()
	for i, buffer := range buffers {
		w.names[i] = unix.RawSockaddrAny{}
		w.iovecs[i] = unix.Iovec{}
		w.msghdrs[i] = unix.Msghdr{
			Name:       (*byte)(unsafe.Pointer(&w.names[i])),
			Namelen:    M.AddrPortToRawSockaddrAny(&w.names[i], peer, w.forceInet6),
			Control:    &control[0],
			Controllen: uint32(len(control)),
		}
		if !buffer.IsEmpty() {
			w.iovecs[i] = buffer.Iovec(buffer.Len())
			w.msghdrs[i].Iov = &w.iovecs[i]
			w.msghdrs[i].Iovlen = 1
		}
	}
	w.index = 0
	w.writeErr, w.messageTooLong = 0, false
	err := w.rawConn.Write(w.write)
	if w.writeErr != 0 {
		err = os.NewSyscallError("sendmsg", w.writeErr)
	} else if err == nil && w.messageTooLong {
		err = os.NewSyscallError("sendmsg", syscall.EMSGSIZE)
	}
	return err
}

func (w *darwinPacketSourceWriter) write(fd uintptr) bool {
	for w.index < len(w.msghdrs) {
		_, _, errno := unix.Syscall(unix.SYS_SENDMSG, fd, uintptr(unsafe.Pointer(&w.msghdrs[w.index])), 0)
		switch errno {
		case 0:
			w.index++
		case syscall.EINTR:
			continue
		case syscall.EAGAIN:
			return false
		case syscall.EMSGSIZE:
			w.messageTooLong = true
			w.index++
		default:
			if errno == syscall.EWOULDBLOCK {
				return false
			}
			w.writeErr = errno
			return true
		}
	}
	return true
}

func (s *Server) readUDPWithDestination(listener *serverPacketListener) {
	rawConn, err := listener.udpConn.SyscallConn()
	if err != nil {
		s.readUDPWithDestinationSingle(listener)
		return
	}
	buffers := make([]*buf.Buffer, darwinPacketBatchCount)
	sources := make([]M.Socksaddr, darwinPacketBatchCount)
	locals := make([]packetSource, darwinPacketBatchCount)
	names := make([]unix.RawSockaddrAny, darwinPacketBatchCount)
	controls := make([][packetDestinationControlSize]byte, darwinPacketBatchCount)
	iovecs := make([]unix.Iovec, darwinPacketBatchCount)
	msgvec := make([]darwinMsghdrX, darwinPacketBatchCount)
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
			msgvec[i] = darwinMsghdrX{
				name:       (*byte)(unsafe.Pointer(&names[i])),
				namelen:    unix.SizeofSockaddrAny,
				iov:        &iovecs[i],
				iovlen:     1,
				control:    &controls[i][0],
				controllen: packetDestinationControlSize,
			}
		}
		released = false
		for {
			r0, _, recvErrno := unix.Syscall6(unix.SYS_RECVMSG_X, fd, uintptr(unsafe.Pointer(&msgvec[0])), uintptr(len(msgvec)), 0, 0, 0)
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
				readErr = os.NewSyscallError("recvmsg_x", recvErrno)
			}
			break
		}
		if readN == 0 && readErr == nil {
			readErr = io.EOF
		}
		for i := range readN {
			buffer := buffers[i]
			buffer.Truncate(int(msgvec[i].datalen))
			options.PostReturn(buffer)
			sources[i] = M.SocksaddrFromRawSockaddrAny(&names[i]).Unwrap()
			locals[i] = parsePacketDestination(controls[i][:msgvec[i].controllen])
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
