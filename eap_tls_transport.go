package ikev2

import (
	"crypto/tls"
	"io"
	"net"
	"reflect"
	"sync"
	"time"
	"unsafe"

	E "github.com/sagernet/sing/common/exceptions"
)

const (
	eapTLSExporterLabel        = "client EAP encryption"
	eapTLSExporterLabelTLS13   = "EXPORTER_EAP_TLS_Key_Material"
	eapTLSKeyMaterialLength    = 128
	eapTLSMasterSessionKeySize = 64
)

var errEAPTLSSessionClosed = E.New("EAP-TLS session is closed")

type eapTLSEvent uint8

const (
	eapTLSEventNeedInput eapTLSEvent = iota + 1
	eapTLSEventFinished
)

type eapTLSStatus uint8

const (
	eapTLSStatusNeedInput eapTLSStatus = iota + 1
	eapTLSStatusComplete
)

type eapTLSAddress struct{}

func (eapTLSAddress) Network() string {
	return "eap-tls"
}

func (eapTLSAddress) String() string {
	return "eap-tls"
}

type eapTLSPipe struct {
	access    sync.Mutex
	outbound  []byte
	pending   []byte
	inbound   chan []byte
	events    chan eapTLSEvent
	closed    chan struct{}
	closeOnce sync.Once
}

func (p *eapTLSPipe) Read(data []byte) (int, error) {
	for len(p.pending) == 0 {
		select {
		case p.events <- eapTLSEventNeedInput:
		case <-p.closed:
			return 0, io.ErrClosedPipe
		}
		select {
		case chunk := <-p.inbound:
			p.pending = chunk
		case <-p.closed:
			return 0, io.ErrClosedPipe
		}
	}
	n := copy(data, p.pending)
	p.pending = p.pending[n:]
	return n, nil
}

func (p *eapTLSPipe) Write(data []byte) (int, error) {
	select {
	case <-p.closed:
		return 0, io.ErrClosedPipe
	default:
	}
	p.access.Lock()
	p.outbound = append(p.outbound, data...)
	p.access.Unlock()
	return len(data), nil
}

func (p *eapTLSPipe) takeOutbound() []byte {
	p.access.Lock()
	outbound := p.outbound
	p.outbound = nil
	p.access.Unlock()
	return outbound
}

func (p *eapTLSPipe) Close() error {
	p.closeOnce.Do(func() {
		close(p.closed)
	})
	return nil
}

func (p *eapTLSPipe) LocalAddr() net.Addr {
	return eapTLSAddress{}
}

func (p *eapTLSPipe) RemoteAddr() net.Addr {
	return eapTLSAddress{}
}

func (p *eapTLSPipe) SetDeadline(_ time.Time) error {
	return nil
}

func (p *eapTLSPipe) SetReadDeadline(_ time.Time) error {
	return nil
}

func (p *eapTLSPipe) SetWriteDeadline(_ time.Time) error {
	return nil
}

type eapTLSSession struct {
	pipe    *eapTLSPipe
	conn    *tls.Conn
	client  bool
	access  sync.Mutex
	failure error
	key     [eapTLSMasterSessionKeySize]byte
}

func newEAPTLSSession(configuration *tls.Config, client bool) *eapTLSSession {
	pipe := &eapTLSPipe{
		inbound: make(chan []byte),
		events:  make(chan eapTLSEvent),
		closed:  make(chan struct{}),
	}
	session := &eapTLSSession{pipe: pipe, client: client}
	if client {
		session.conn = tls.Client(pipe, configuration)
	} else {
		session.conn = tls.Server(pipe, configuration)
	}
	go session.run()
	return session
}

func (s *eapTLSSession) run() {
	err := s.conn.Handshake()
	if err == nil {
		err = s.completeHandshake()
	}
	s.access.Lock()
	s.failure = err
	s.access.Unlock()
	select {
	case s.pipe.events <- eapTLSEventFinished:
	case <-s.pipe.closed:
	}
}

func (s *eapTLSSession) completeHandshake() error {
	state := s.conn.ConnectionState()
	keyMaterial, err := exportEAPTLSKeyMaterial(s.conn, state)
	if err != nil {
		return err
	}
	s.access.Lock()
	copy(s.key[:], keyMaterial[:eapTLSMasterSessionKeySize])
	s.access.Unlock()
	if state.Version < tls.VersionTLS13 {
		return nil
	}
	if s.client {
		var commitment [1]byte
		_, err = io.ReadFull(s.conn, commitment[:])
		if err != nil {
			return E.Cause(err, "read EAP-TLS commitment message")
		}
		return nil
	}
	_, err = s.conn.Write([]byte{0})
	if err != nil {
		return E.Cause(err, "write EAP-TLS commitment message")
	}
	return nil
}

// crypto/tls refuses to export keys from TLS 1.2 connections without the extended master secret extension, which RFC 5216 does not require.
var tlsConnExporter, tlsConnExporterLoaded = reflect.TypeFor[tls.Conn]().FieldByName("ekm")

func exportEAPTLSKeyMaterial(conn *tls.Conn, state tls.ConnectionState) ([]byte, error) {
	if state.Version >= tls.VersionTLS13 {
		keyMaterial, err := state.ExportKeyingMaterial(eapTLSExporterLabelTLS13, []byte{byte(eapTypeTLS)}, eapTLSKeyMaterialLength)
		if err != nil {
			return nil, E.Cause(err, "export EAP-TLS 1.3 key material")
		}
		return keyMaterial, nil
	}
	keyMaterial, err := state.ExportKeyingMaterial(eapTLSExporterLabel, nil, eapTLSKeyMaterialLength)
	if err != nil && tlsConnExporterLoaded {
		exporter := *(*func(label string, context []byte, length int) ([]byte, error))(unsafe.Add(unsafe.Pointer(conn), tlsConnExporter.Offset))
		keyMaterial, err = exporter(eapTLSExporterLabel, nil, eapTLSKeyMaterialLength)
	}
	if err != nil {
		return nil, E.Cause(err, "export EAP-TLS key material")
	}
	return keyMaterial, nil
}

func (s *eapTLSSession) advance(input []byte) (eapTLSStatus, []byte, error) {
	select {
	case s.pipe.inbound <- input:
	case <-s.pipe.closed:
		return 0, nil, errEAPTLSSessionClosed
	}
	return s.wait()
}

func (s *eapTLSSession) wait() (eapTLSStatus, []byte, error) {
	select {
	case event := <-s.pipe.events:
		outbound := s.pipe.takeOutbound()
		if event == eapTLSEventNeedInput {
			return eapTLSStatusNeedInput, outbound, nil
		}
		s.access.Lock()
		failure := s.failure
		s.access.Unlock()
		if failure != nil {
			return 0, nil, failure
		}
		return eapTLSStatusComplete, outbound, nil
	case <-s.pipe.closed:
		return 0, nil, errEAPTLSSessionClosed
	}
}

func (s *eapTLSSession) masterSessionKey() []byte {
	s.access.Lock()
	defer s.access.Unlock()
	return append([]byte(nil), s.key[:]...)
}
