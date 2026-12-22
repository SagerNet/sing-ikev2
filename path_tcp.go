package ikev2

import (
	std_bufio "bufio"
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"math"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type tcpPath struct {
	conn             net.Conn
	reader           *std_bufio.Reader
	vectorisedWriter N.VectorisedWriter
	extendedWriter   N.ExtendedWriter
	dialed           M.Socksaddr
	pathTraits       pathTraits
	writeAccess      sync.Mutex
	closed           atomic.Bool

	cancelConn context.CancelFunc

	accepted   bool
	serverPeer atomic.Pointer[serverPeer]
	holdAccess sync.Mutex
	holders    int
	held       bool
}

func newTCPPath(conn net.Conn, destination M.Socksaddr, accepted bool) *tcpPath {
	var vectorisedWriter N.VectorisedWriter
	var extendedWriter N.ExtendedWriter
	if N.CalculateFrontHeadroom(conn) == 0 && N.CalculateRearHeadroom(conn) == 0 {
		var hasVectorised bool
		vectorisedWriter, hasVectorised = bufio.CreateVectorisedWriter(conn)
		if !hasVectorised {
			extendedWriter = bufio.NewExtendedWriter(conn)
		}
	}
	local, peer := resolvePathEndpoints(conn, destination)
	return &tcpPath{
		conn:             conn,
		reader:           std_bufio.NewReader(conn),
		vectorisedWriter: vectorisedWriter,
		extendedWriter:   extendedWriter,
		dialed:           destination,
		pathTraits:       tcpPathTraits(local, peer),
		accepted:         accepted,
	}
}

func (p *tcpPath) ref() pathRef {
	return pathRef{direct: p}
}

func (p *tcpPath) traits() pathTraits {
	return p.pathTraits
}

func (p *tcpPath) destination() M.Socksaddr {
	return p.dialed
}

func (p *tcpPath) writeStreamPrefix() error {
	_ = p.conn.SetWriteDeadline(time.Now().Add(tcpWriteTimeout))
	_, err := p.conn.Write(ikeTCPStreamPrefix)
	if err != nil {
		p.close()
		return E.Cause(err, "write IKE TCP stream prefix")
	}
	return nil
}

func (p *tcpPath) writeIKE(packets [][]byte) error {
	return p.writeIKEWithTimeout(packets, tcpWriteTimeout)
}

func (p *tcpPath) writeFinalIKE(packets [][]byte) error {
	stopClose := time.AfterFunc(tcpFinalWriteTimeout, func() {
		_ = p.close()
	})
	defer stopClose.Stop()
	return p.writeIKEWithTimeout(packets, tcpFinalWriteTimeout)
}

func (p *tcpPath) writeIKEWithTimeout(packets [][]byte, timeout time.Duration) error {
	if len(packets) == 0 {
		return nil
	}
	buffers := make([]*buf.Buffer, 0, len(packets))
	for _, packet := range packets {
		frameLength := ikeTCPLengthSize + nonESPMarkerLength + len(packet)
		if frameLength > math.MaxUint16 {
			buf.ReleaseMulti(buffers)
			return E.New("IKE TCP frame exceeds maximum length: ", frameLength)
		}
		buffer := buf.NewSize(frameLength)
		binary.BigEndian.PutUint16(buffer.Extend(ikeTCPLengthSize), uint16(frameLength))
		clear(buffer.Extend(nonESPMarkerLength))
		common.Must1(buffer.Write(packet))
		buffers = append(buffers, buffer)
	}
	return p.writeFrames(buffers, timeout)
}

func (p *tcpPath) writeESP(buffers []*buf.Buffer) error {
	for _, buffer := range buffers {
		frameLength := ikeTCPLengthSize + buffer.Len()
		if frameLength > math.MaxUint16 {
			buf.ReleaseMulti(buffers)
			return E.New("ESP TCP frame exceeds maximum length: ", frameLength)
		}
		binary.BigEndian.PutUint16(buffer.ExtendHeader(ikeTCPLengthSize), uint16(frameLength))
	}
	return p.writeFrames(buffers, tcpWriteTimeout)
}

func (p *tcpPath) writeFrames(buffers []*buf.Buffer, timeout time.Duration) error {
	p.writeAccess.Lock()
	if p.closed.Load() {
		p.writeAccess.Unlock()
		buf.ReleaseMulti(buffers)
		return net.ErrClosed
	}
	_ = p.conn.SetWriteDeadline(time.Now().Add(timeout))
	var err error
	switch {
	case p.vectorisedWriter != nil:
		err = p.vectorisedWriter.WriteVectorised(buffers)
	case p.extendedWriter != nil:
		for index, buffer := range buffers {
			err = p.extendedWriter.WriteBuffer(buffer)
			if err != nil {
				buf.ReleaseMulti(buffers[index+1:])
				break
			}
		}
	default:
		for _, buffer := range buffers {
			_, err = p.conn.Write(buffer.Bytes())
			if err != nil {
				break
			}
		}
		buf.ReleaseMulti(buffers)
	}
	p.writeAccess.Unlock()
	if err != nil {
		p.close()
		return E.Cause(err, "write IKE TCP frames")
	}
	return nil
}

func (p *tcpPath) retain() {
	if !p.accepted {
		return
	}
	p.holdAccess.Lock()
	p.holders++
	p.held = true
	p.holdAccess.Unlock()
}

func (p *tcpPath) release() {
	if !p.accepted {
		return
	}
	p.holdAccess.Lock()
	p.holders--
	unused := p.holders <= 0
	p.holdAccess.Unlock()
	if unused {
		p.close()
	}
}

func (p *tcpPath) everHeld() bool {
	p.holdAccess.Lock()
	defer p.holdAccess.Unlock()
	return p.held
}

func (p *tcpPath) close() error {
	if p.closed.Swap(true) {
		return nil
	}
	err := p.conn.Close()
	if p.cancelConn != nil {
		p.cancelConn()
	}
	return err
}

func (p *tcpPath) readStreamPrefix() error {
	var prefix [tcpStreamPrefixLength]byte
	_, err := io.ReadFull(p.reader, prefix[:])
	if err != nil {
		return err
	}
	if !bytes.Equal(prefix[:], ikeTCPStreamPrefix) {
		return E.New("invalid IKE TCP stream prefix")
	}
	return nil
}

func (p *tcpPath) readFrame(options pathReadOptions) (*buf.Buffer, error) {
	var frameLength int
	for frameLength == 0 {
		var lengthBytes [ikeTCPLengthSize]byte
		_, err := io.ReadFull(p.reader, lengthBytes[:])
		if err != nil {
			return nil, err
		}
		frameLength = int(binary.BigEndian.Uint16(lengthBytes[:])) - ikeTCPLengthSize
		if frameLength < 0 {
			return nil, E.New("invalid IKE TCP frame length: ", frameLength+ikeTCPLengthSize)
		}
	}
	frontHeadroom := max(0, options.incomingHeadroom()-espMinimumHeaderLength)
	buffer := buf.NewSize(frontHeadroom + frameLength)
	buffer.Advance(frontHeadroom)
	_, err := buffer.ReadFullFrom(p.reader, frameLength)
	if err != nil {
		buffer.Release()
		return nil, err
	}
	return buffer, nil
}

func (p *tcpPath) serve(receiver pathReceiver, options pathReadOptions) {
	ref := p.ref()
	for {
		buffer, err := p.readFrame(options)
		if err != nil {
			p.close()
			receiver.pathFailed(p, err)
			return
		}
		deliverInbound(receiver, ref, buffer, true)
	}
}
