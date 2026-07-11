package ikev2

import (
	"context"
	"crypto/x509"
	"net"
	"net/netip"
	"time"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const (
	IKEPort  uint16 = 500
	NATTPort uint16 = 4500
	TCPPort  uint16 = 4500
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
	Username             string
	Password             string
	PresharedKey         []byte
	CertificateAuthority []byte
	Certificate          []byte
	Key                  []byte
	EAPTLS               bool
}

type TunnelConfiguration struct {
	MTU           uint32
	FrontHeadroom int
	RearHeadroom  int
	Addresses     []netip.Prefix
	Routes        []netip.Prefix
	DNS           []netip.Addr
	SearchDomains []string
}

type ClientOptions struct {
	Context                context.Context
	Server                 M.Socksaddr
	NATTraversalPort       uint16
	TCPEncapsulation       bool
	TCPPort                uint16
	MTU                    uint32
	LocalID                string
	RemoteID               string
	RootCAs                *x509.CertPool
	Authentication         ClientAuthenticationOptions
	PostQuantum            PostQuantumKeyExchangeMode
	Timing                 TimingOptions
	Dialer                 N.Dialer
	LookupAddresses        func(ctx context.Context, domain string) ([]netip.Addr, error)
	Time                   func() time.Time
	Logger                 logger.ContextLogger
	IncomingPacketHeadroom func() int
	OnTunnelConfiguration  func(configuration TunnelConfiguration) error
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
	LocalID                string
	Certificate            []byte
	Key                    []byte
	ClientCA               []byte
	Users                  []User
	EAPTLS                 bool
	PresharedKey           []byte
	PostQuantum            PostQuantumKeyExchangeMode
	MTU                    uint32
	AddressPools           []netip.Prefix
	LocalAddress           []netip.Prefix
	DNS                    []netip.Addr
	SearchDomains          []string
	Routes                 []netip.Prefix
	Timing                 TimingOptions
	Time                   func() time.Time
	Logger                 logger.ContextLogger
	NewOutboundQueue       func(write func(buffers []*buf.Buffer)) OutboundQueue
	IncomingPacketHeadroom func() int
}
