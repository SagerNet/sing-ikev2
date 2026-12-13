package ikev2

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/netip"
	"time"

	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const (
	IKEPort  uint16 = 500
	NATTPort uint16 = 4500
	TCPPort  uint16 = 4500
)

const (
	dataPacketFrontHeadroom = espHeaderLength + espMaximumIVLength
	dataPacketRearHeadroom  = espMaximumPadding + 2 + espMaximumICVLength
)

var (
	ErrClientNotReady             = E.New("IKEv2 client tunnel is not ready")
	ErrClientClosed               = E.New("IKEv2 client is closed")
	ErrClientAuthenticationFailed = E.New("IKEv2 client authentication failed")
	ErrServerClosed               = E.New("IKEv2 server is closed")
)

type Transport string

const (
	TransportUDP              Transport = "udp"
	TransportUDPEncapsulation Transport = "udp_encapsulation"
	TransportTCP              Transport = "tcp"
)

type PostQuantumKeyExchangeMode string

const (
	PostQuantumKeyExchangeDisabled  PostQuantumKeyExchangeMode = ""
	PostQuantumKeyExchangePreferred PostQuantumKeyExchangeMode = "preferred"
	PostQuantumKeyExchangeRequired  PostQuantumKeyExchangeMode = "required"
)

type LifetimeOptions struct {
	Soft      time.Duration
	Hard      time.Duration
	MaxJitter time.Duration
}

type TimingOptions struct {
	DPDInterval          time.Duration
	RetransmissionDelays []time.Duration
	ChildSALifetime      LifetimeOptions
	IKESALifetime        LifetimeOptions
}

type User struct {
	Username string
	Password string
}

type ClientAuthenticationOptions struct {
	PresharedKey []byte
	Certificate  []byte
	Key          []byte
	Username     string
	Password     string
	EAPTLS       *ClientEAPTLSOptions
}

type ClientEAPTLSOptions struct {
	Identity             string
	Certificate          []byte
	Key                  []byte
	CertificateAuthority []byte
	ServerName           string
}

type ServerAuthenticationOptions struct {
	PresharedKey               []byte
	ClientCertificateAuthority []byte
	Users                      []User
	EAPTLS                     *ServerEAPTLSOptions
}

type ServerEAPTLSOptions struct {
	ClientCertificateAuthority []byte
}

type TunnelConfiguration struct {
	MTU             uint32
	Addresses       []netip.Prefix
	Routes          []netip.Prefix
	DNS             []netip.Addr
	SplitDNSDomains []string
	RemoteAddress   netip.Addr
}

type TunnelConfigurationEventReason string

const (
	TunnelConfigurationEventInitial         TunnelConfigurationEventReason = "initial"
	TunnelConfigurationEventReestablishment TunnelConfigurationEventReason = "reestablishment"
	TunnelConfigurationEventMobility        TunnelConfigurationEventReason = "mobility"
	TunnelConfigurationEventPathMTU         TunnelConfigurationEventReason = "path_mtu"
)

type TunnelConfigurationEvent struct {
	Reason        TunnelConfigurationEventReason
	Configuration TunnelConfiguration
}

type PacketRejectReason uint8

const (
	PacketRejectNoRoute PacketRejectReason = iota + 1
	PacketRejectTooBig
)

type RejectedPacket struct {
	Reason PacketRejectReason
	MTU    uint32
	Packet []byte
}

type ClientStatus struct {
	Ready         bool
	Suspended     bool
	Configuration TunnelConfiguration
	Transport     Transport
	LocalAddress  netip.AddrPort
	RemoteAddress netip.AddrPort
	EstablishedAt time.Time
	TerminalError error
	LastError     error
}

type ClientOptions struct {
	Context                context.Context
	Logger                 logger.ContextLogger
	Time                   func() time.Time
	Server                 M.Socksaddr
	Transport              Transport
	NATTraversalPort       uint16
	TCPFallback            bool
	TCPFallbackPort        uint16
	Dialer                 N.Dialer
	LookupAddresses        func(ctx context.Context, domain string) ([]netip.Addr, error)
	LocalID                string
	RemoteID               string
	RootCAs                *x509.CertPool
	CertificateAuthority   []byte
	Authentication         ClientAuthenticationOptions
	IKEProposals           []string
	ESPProposals           []string
	PostQuantum            PostQuantumKeyExchangeMode
	MTU                    uint32
	Timing                 TimingOptions
	IncomingPacketHeadroom func() int
	OnTunnelConfiguration  func(event TunnelConfigurationEvent) error
}

func (o ClientOptions) DataPacketHeadroom() (front int, rear int) {
	front = dataPacketFrontHeadroom
	if o.Transport == TransportTCP || o.TCPFallback {
		front += ikeTCPLengthSize
	}
	return front, dataPacketRearHeadroom
}

func (o ClientOptions) TunnelMTU() uint32 {
	if o.MTU != 0 {
		return o.MTU
	}
	return maximumTunnelMTU()
}

type OutboundQueue interface {
	WriteBuffers(buffers []*buf.Buffer)
	Close() error
}

type ServerPacketConn struct {
	Conn         net.PacketConn
	NATTraversal bool
}

type ServerTransportOptions struct {
	PacketConns []ServerPacketConn
	TCPListener net.Listener
}

type ServerOptions struct {
	Context                context.Context
	Logger                 logger.ContextLogger
	Time                   func() time.Time
	LocalID                string
	Certificate            []byte
	Key                    []byte
	GetCertificate         func(hello *tls.ClientHelloInfo) (*tls.Certificate, error)
	Authentication         ServerAuthenticationOptions
	IKEProposals           []string
	ESPProposals           []string
	PostQuantum            PostQuantumKeyExchangeMode
	MTU                    uint32
	AddressPools           []netip.Prefix
	UserAddressPools       map[string][]netip.Prefix
	LocalAddress           []netip.Prefix
	Routes                 []netip.Prefix
	DNS                    []netip.Addr
	SplitDNSDomains        []string
	Timing                 TimingOptions
	NewOutboundQueue       func(write func(buffers []*buf.Buffer)) OutboundQueue
	IncomingPacketHeadroom func() int
	OnRejectedPackets      func(packets []RejectedPacket)
}

func (o ServerOptions) DataPacketHeadroom() (front int, rear int) {
	return dataPacketFrontHeadroom + ikeTCPLengthSize, dataPacketRearHeadroom
}

func (o ServerOptions) TunnelMTU() uint32 {
	if o.MTU != 0 {
		return o.MTU
	}
	return maximumTunnelMTU()
}

func maximumTunnelMTU() uint32 {
	const (
		espAEADAlignment = 4
		espAEADICVLength = 16
	)
	return uint32(espInnerMTU(outerMTU, encapsulationOverhead(netip.IPv4Unspecified(), false), espMinimumIVLength, espAEADICVLength, espAEADAlignment))
}
