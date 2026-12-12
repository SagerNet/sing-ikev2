package ikev2

import (
	"cmp"
	"context"
	"net"
	"net/netip"
	"slices"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const tcpFallbackRetransmissionStages = 3

type clientPath interface {
	ikePath
	destination() M.Socksaddr
	serve(receiver pathReceiver, options pathReadOptions)
	close() error
}

type clientPathDialer struct {
	dialer           N.Dialer
	server           M.Socksaddr
	lookupAddresses  func(ctx context.Context, domain string) ([]netip.Addr, error)
	transport        Transport
	natTraversalPort uint16
	tcpFallbackPort  uint16
}

type clientPathAttempt struct {
	transport            Transport
	retransmissionDelays []time.Duration
}

func newClientPathDialer(options ClientOptions) (*clientPathDialer, error) {
	dialer := &clientPathDialer{
		dialer:          options.Dialer,
		server:          options.Server,
		lookupAddresses: options.LookupAddresses,
		transport:       cmp.Or(options.Transport, TransportUDP),
	}
	if dialer.dialer == nil {
		dialer.dialer = N.SystemDialer
	}
	if dialer.server.IsIP() {
		dialer.server.Addr = dialer.server.Addr.Unmap()
	}
	if options.NATTraversalPort != 0 && dialer.transport != TransportUDP {
		return nil, E.New("nat_traversal_port requires UDP transport")
	}
	switch dialer.transport {
	case TransportUDP:
		dialer.server.Port = cmp.Or(options.Server.Port, IKEPort)
		dialer.natTraversalPort = cmp.Or(options.NATTraversalPort, NATTPort)
		if dialer.server.Port == dialer.natTraversalPort {
			dialer.transport = TransportUDPEncapsulation
		}
	case TransportUDPEncapsulation:
		dialer.server.Port = cmp.Or(options.Server.Port, NATTPort)
	case TransportTCP:
		dialer.server.Port = cmp.Or(options.Server.Port, TCPPort)
	default:
		return nil, E.New("unknown IKEv2 transport: ", string(options.Transport))
	}
	if options.TCPFallback {
		if dialer.transport == TransportTCP {
			return nil, E.New("tcp_fallback requires UDP transport")
		}
		dialer.tcpFallbackPort = cmp.Or(options.TCPFallbackPort, TCPPort)
	} else if options.TCPFallbackPort != 0 {
		return nil, E.New("tcp_fallback_port requires tcp_fallback")
	}
	return dialer, nil
}

func (d *clientPathDialer) attempts(retransmissionDelays []time.Duration) []clientPathAttempt {
	if d.tcpFallbackPort == 0 {
		return []clientPathAttempt{{transport: d.transport, retransmissionDelays: retransmissionDelays}}
	}
	return []clientPathAttempt{
		{transport: d.transport, retransmissionDelays: retransmissionDelays[:min(len(retransmissionDelays), tcpFallbackRetransmissionStages)]},
		{transport: TransportTCP, retransmissionDelays: retransmissionDelays},
	}
}

func (d *clientPathDialer) resolve(ctx context.Context) ([]M.Socksaddr, error) {
	if d.server.IsIP() {
		return []M.Socksaddr{d.server}, nil
	}
	var (
		addresses []netip.Addr
		err       error
	)
	switch {
	case d.lookupAddresses != nil:
		addresses, err = d.lookupAddresses(ctx, d.server.Fqdn)
	case d.dialer == N.SystemDialer:
		addresses, err = net.DefaultResolver.LookupNetIP(ctx, "ip", d.server.Fqdn)
	default:
		return []M.Socksaddr{d.server}, nil
	}
	if err != nil {
		return nil, E.Cause(err, "resolve IKEv2 server ", d.server.Fqdn)
	}
	var destinations []M.Socksaddr
	for _, address := range addresses {
		address = address.Unmap()
		if !address.IsValid() {
			continue
		}
		destination := M.SocksaddrFrom(address, d.server.Port)
		if !slices.Contains(destinations, destination) {
			destinations = append(destinations, destination)
		}
	}
	if len(destinations) == 0 {
		return nil, E.New("IKEv2 server ", d.server.Fqdn, " resolved to no addresses")
	}
	return destinations, nil
}

func (d *clientPathDialer) dial(ctx context.Context, destination M.Socksaddr, transport Transport) (clientPath, error) {
	switch transport {
	case d.transport:
		destination.Port = d.server.Port
	case TransportUDPEncapsulation:
		destination.Port = d.natTraversalPort
	case TransportTCP:
		destination.Port = d.tcpFallbackPort
	}
	network := N.NetworkUDP
	if transport == TransportTCP {
		network = N.NetworkTCP
	}
	connCtx, cancelConn := context.WithCancel(context.WithoutCancel(ctx))
	stopAbort := context.AfterFunc(ctx, cancelConn)
	conn, err := d.dialer.DialContext(connCtx, network, destination)
	if !stopAbort() {
		if err == nil {
			_ = conn.Close()
		}
		cancelConn()
		return nil, E.Cause(ctx.Err(), "dial IKEv2 ", network, " to ", destination)
	}
	if err != nil {
		cancelConn()
		return nil, E.Cause(err, "dial IKEv2 ", network, " to ", destination)
	}
	if transport == TransportTCP {
		path := newTCPPath(conn, destination, false)
		path.cancelConn = cancelConn
		err = path.writeStreamPrefix()
		if err != nil {
			_ = path.close()
			return nil, err
		}
		return path, nil
	}
	path := newClientUDPPath(conn, destination, transport == TransportUDPEncapsulation)
	path.cancelConn = cancelConn
	return path, nil
}

func (d *clientPathDialer) float(ctx context.Context, path clientPath) (clientPath, error) {
	destination := path.destination()
	if peer := path.traits().peer.Addr(); peer.IsValid() {
		destination = M.SocksaddrFrom(peer, 0)
	}
	return d.dial(ctx, destination, TransportUDPEncapsulation)
}
