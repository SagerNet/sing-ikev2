package ikev2

import (
	"bytes"
	"encoding/binary"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	N "github.com/sagernet/sing/common/network"
)

const (
	dataPacketQueueSize = 1024
	dataPacketReadBatch = 256
	handshakeInboxLimit = 64
)

type dataPacketQueue chan *buf.Buffer

func (q dataPacketQueue) push(buffer *buf.Buffer) {
	select {
	case q <- buffer:
	default:
		buffer.Release()
	}
}

func (q dataPacketQueue) batch(first *buf.Buffer) []*buf.Buffer {
	buffers := make([]*buf.Buffer, 1, min(1+len(q), dataPacketReadBatch))
	buffers[0] = first
	for len(buffers) < dataPacketReadBatch {
		select {
		case buffer := <-q:
			buffers = append(buffers, buffer)
		default:
			return buffers
		}
	}
	return buffers
}

func (q dataPacketQueue) drain() {
	for {
		select {
		case buffer := <-q:
			buffer.Release()
		default:
			return
		}
	}
}

func newDataPacketBuffers(packets [][]byte, frontHeadroom int, rearHeadroom int) []*buf.Buffer {
	return common.Map(packets, func(packet []byte) *buf.Buffer {
		buffer := buf.NewSize(frontHeadroom + len(packet) + rearHeadroom)
		buffer.Advance(frontHeadroom)
		common.Must1(buffer.Write(packet))
		return buffer
	})
}

type pathFailure struct {
	path ikePath
	err  error
}

func (s *peerSession) openESP(ref pathRef, buffer *buf.Buffer) bool {
	snapshot := s.data.Load()
	if snapshot == nil {
		buffer.Release()
		return false
	}
	spi := binary.BigEndian.Uint32(buffer.Bytes())
	association := common.Find(snapshot.inbound, func(candidate *espSA) bool {
		return candidate.inboundSPI == spi
	})
	if association == nil {
		buffer.Release()
		return false
	}
	advancedHighest, err := association.open(buffer)
	if err == nil {
		err = validateInnerIPPacket(buffer.Bytes(), snapshot.peerRanges, snapshot.localRanges)
	}
	if err != nil {
		buffer.Release()
		s.logger.TraceContext(s.ctx, "discard ESP packet: ", err)
		return false
	}
	s.markInbound(s.clock.now())
	if advancedHighest && !s.originalInitiator && ref != snapshot.ref && s.seenPath.Swap(&ref) == nil {
		s.wake()
	}
	return true
}

func (s *peerSession) writePackets(buffers []*buf.Buffer) ([]RejectedPacket, error) {
	s.writeAccess.Lock()
	defer s.writeAccess.Unlock()
	snapshot := s.data.Load()
	if snapshot == nil {
		buf.ReleaseMulti(buffers)
		return nil, errSessionClosed
	}
	var rejected []RejectedPacket
	sealed := make([]*buf.Buffer, 0, len(buffers))
	var largest int
	for _, buffer := range buffers {
		packet := buffer.Bytes()
		source, destination, err := sourceAndDestinationFromIPPacket(packet)
		switch {
		case err != nil:
			buffer.Release()
			continue
		case !addressRangesContain(snapshot.peerRanges, destination):
			rejected = append(rejected, RejectedPacket{Reason: PacketRejectNoRoute, Packet: bytes.Clone(packet)})
			buffer.Release()
			continue
		case !addressRangesContain(snapshot.localRanges, source):
			buffer.Release()
			continue
		case len(packet) > snapshot.mtu:
			rejected = append(rejected, RejectedPacket{Reason: PacketRejectTooBig, MTU: uint32(snapshot.mtu), Packet: bytes.Clone(packet)})
			buffer.Release()
			continue
		}
		sealedBuffer, err := snapshot.outbound.seal(buffer)
		if err != nil {
			s.logger.TraceContext(s.ctx, "discard outbound packet: ", err)
			continue
		}
		largest = max(largest, sealedBuffer.Len())
		sealed = append(sealed, sealedBuffer)
	}
	if len(sealed) == 0 {
		return rejected, nil
	}
	s.markOutbound()
	err := snapshot.path.writeESP(sealed)
	if err != nil {
		if N.IsPacketTooBig(err) && snapshot.path.traits().datagram {
			s.lowerPathMTU(largest + snapshot.overhead)
		} else {
			s.logger.DebugContext(s.ctx, "write ESP packets: ", err)
		}
	}
	return rejected, nil
}

func (s *peerSession) markOutbound() {
	if !s.originalInitiator {
		return
	}
	if s.unansweredSince.Load() != 0 {
		return
	}
	now := s.clock.now()
	if !s.unansweredSince.CompareAndSwap(0, int64(now)) {
		return
	}
	deadline := int64(now + clientLivenessTimeout)
	nextWake := s.nextWakeAt.Load()
	if nextWake == 0 || nextWake > deadline {
		s.nextWakeAt.CompareAndSwap(nextWake, deadline)
		s.wake()
	}
}

func (s *peerSession) lowerPathMTU(outerSize int) {
	plateau := int64(lowerPathMTUPlateau(outerSize))
	for {
		current := s.pathMTUHint.Load()
		if current != 0 && current <= plateau {
			return
		}
		if s.pathMTUHint.CompareAndSwap(current, plateau) {
			s.wake()
			return
		}
	}
}
