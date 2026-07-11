package ikev2

import (
	"bytes"
	"context"
	"net/netip"

	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
)

type RouteMissError struct {
	Packet []byte
}

func (e *RouteMissError) Error() string {
	return "IKEv2 server has no session for the packet destination"
}

func (s *Server) Contains(address netip.Addr) bool {
	return s.pool.contains(address)
}

func (s *Server) SessionMTU(destination netip.Addr) (uint32, bool) {
	if !s.started.Load() || s.ctx.Err() != nil {
		return 0, false
	}
	session := s.pool.lookupSession(destination)
	if session == nil {
		return 0, false
	}
	snapshot := session.snapshot.Load()
	if snapshot == nil || snapshot.mtu <= 0 {
		return 0, false
	}
	return uint32(snapshot.mtu), true
}

func (s *Server) ReadDataPackets(ctx context.Context) ([]*buf.Buffer, error) {
	if !s.started.Load() {
		if s.ctx.Err() != nil {
			return nil, ErrServerClosed
		}
		return nil, errServerNotStarted
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.ctx.Done():
		return nil, ErrServerClosed
	case buffer := <-s.incoming:
		buffers := make([]*buf.Buffer, 1, serverReadBatchSize)
		buffers[0] = buffer
		for len(buffers) < serverReadBatchSize {
			select {
			case buffer = <-s.incoming:
				buffers = append(buffers, buffer)
			default:
				return buffers, nil
			}
		}
		return buffers, nil
	}
}

func (s *Server) RouteOutbound(packet []byte) OutboundQueue {
	_, destination, err := sourceAndDestinationFromIPPacket(packet)
	if err != nil {
		return nil
	}
	return s.pool.lookup(destination)
}

func (s *Server) WriteDataPacketsByDestination(packets [][]byte) ([]*RouteMissError, error) {
	return s.WriteDataPacketBuffersByDestination(newOutboundBuffers(packets, s.FrontHeadroom(), s.RearHeadroom()))
}

func (s *Server) WriteDataPacketBuffersByDestination(buffers []*buf.Buffer) ([]*RouteMissError, error) {
	if s.ctx.Err() != nil {
		buf.ReleaseMulti(buffers)
		return nil, ErrServerClosed
	}
	if !s.started.Load() {
		buf.ReleaseMulti(buffers)
		return nil, errServerNotStarted
	}
	var (
		routeMisses  []*RouteMissError
		invalidError error
		currentQueue OutboundQueue
		batch        []*buf.Buffer
	)
	for _, buffer := range buffers {
		_, destination, err := sourceAndDestinationFromIPPacket(buffer.Bytes())
		if err != nil {
			invalidError = E.Cause(err, "parse outbound packet")
			buffer.Release()
			continue
		}
		queue := s.pool.lookup(destination)
		if queue == nil {
			routeMisses = append(routeMisses, &RouteMissError{Packet: bytes.Clone(buffer.Bytes())})
			buffer.Release()
			continue
		}
		if len(batch) > 0 && queue != currentQueue {
			currentQueue.WriteBuffers(batch)
			batch = nil
		}
		currentQueue = queue
		batch = append(batch, buffer)
	}
	if len(batch) > 0 {
		currentQueue.WriteBuffers(batch)
	}
	return routeMisses, invalidError
}
