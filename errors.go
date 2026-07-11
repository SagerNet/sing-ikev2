package ikev2

import E "github.com/sagernet/sing/common/exceptions"

var (
	ErrClientNotReady             = E.New("IKEv2 client tunnel is not ready")
	ErrClientAuthenticationFailed = E.New("IKEv2 client authentication failed")
	ErrServerClosed               = E.New("IKEv2 server is closed")

	errClientClosed              = E.New("IKEv2 client is closed")
	errClientNotStarted          = E.New("IKEv2 client is not started")
	errServerNotStarted          = E.New("IKEv2 server is not started")
	errNetworkChanged            = E.New("IKEv2 client network changed")
	errNegotiationFailed         = E.New("IKEv2 negotiation failed")
	errTunnelConfigurationFailed = E.New("apply IKEv2 tunnel configuration")
	errPeerClosed                = E.New("IKEv2 peer closed the IKE SA")
	errSessionDisplaced          = E.New("IKEv2 session replaced by a new session of the same identity")
	errESPSequenceExhausted      = E.New("ESP outbound sequence exhausted")
	errRetransmissionExhausted   = E.New("IKEv2 request retransmission limit exceeded")
)
