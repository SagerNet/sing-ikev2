package test

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	ikev2 "github.com/sagernet/sing-ikev2"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

type fragmentationCaptureNotification struct {
	protocolID uint8
	spi        []byte
	kind       uint16
	data       []byte
}

type fragmentationMessageKey struct {
	initiatorSPI uint64
	responderSPI uint64
	exchangeType uint8
	flags        uint8
	messageID    uint32
}

type fragmentationPacketGroup struct {
	key     fragmentationMessageKey
	total   uint16
	packets []fragmentationCaptureIKEPacket
}

type fragmentationRecordedDatagram struct {
	packet     []byte
	ikePacket  fragmentationCaptureIKEPacket
	parsedIKE  bool
	dropped    bool
	parseError error
}

type fragmentationPacketRecorder struct {
	access    sync.Mutex
	datagrams []fragmentationRecordedDatagram
	dropped   bool
}

type fragmentationPacketConn struct {
	net.PacketConn
	recorder     *fragmentationPacketRecorder
	natTraversal bool
}

func (p fragmentationCaptureIKEPacket) response() bool {
	return p.flags&0x20 != 0
}

func (p fragmentationCaptureIKEPacket) fromInitiator() bool {
	return p.flags&0x08 != 0
}

func (p fragmentationCaptureIKEPacket) key() fragmentationMessageKey {
	return fragmentationMessageKey{
		initiatorSPI: p.initiatorSPI,
		responderSPI: p.responderSPI,
		exchangeType: p.exchangeType,
		flags:        p.flags,
		messageID:    p.messageID,
	}
}

func (c *fragmentationPacketConn) WriteTo(packet []byte, destination net.Addr) (int, error) {
	ikePacket, parsedIKE, parseError := parseFragmentationDatagram(packet, c.natTraversal)
	ikePacket.sourcePort = ikev2.IKEPort
	if c.natTraversal {
		ikePacket.sourcePort = ikev2.NATTPort
	}
	ikePacket.destinationPort = containerCapturePort(M.SocksaddrFromNet(destination).Port, hostServerPorts{})
	recorded := fragmentationRecordedDatagram{
		packet:     append([]byte(nil), packet...),
		ikePacket:  ikePacket,
		parsedIKE:  parsedIKE,
		parseError: parseError,
	}
	c.recorder.access.Lock()
	if !c.recorder.dropped && parsedIKE && ikePacket.fragment != nil &&
		ikePacket.exchangeType == fragmentationExchangeIKEAuth && ikePacket.response() &&
		ikePacket.fragment.total > 1 && ikePacket.fragment.number == 2 {
		c.recorder.dropped = true
		recorded.dropped = true
	}
	c.recorder.datagrams = append(c.recorder.datagrams, recorded)
	c.recorder.access.Unlock()
	if recorded.dropped {
		return len(packet), nil
	}
	return c.PacketConn.WriteTo(packet, destination)
}

func (c *fragmentationPacketConn) Upstream() any {
	return c.PacketConn
}

func (r *fragmentationPacketRecorder) snapshot() []fragmentationRecordedDatagram {
	r.access.Lock()
	defer r.access.Unlock()
	result := make([]fragmentationRecordedDatagram, len(r.datagrams))
	copy(result, r.datagrams)
	for datagramIndex := range result {
		result[datagramIndex].packet = append([]byte(nil), result[datagramIndex].packet...)
		result[datagramIndex].ikePacket.raw = append([]byte(nil), result[datagramIndex].ikePacket.raw...)
	}
	return result
}

func TestStrongSwanEAPMSCHAPv2RFC7383CBCToServer(t *testing.T) {
	t.Parallel()
	requireStrongSwanInterop(t)
	testPKI := generateStrongSwanTestPKI(t, strongSwanTestPKISpec{})
	exerciseStrongSwanFragmentedTunnel(t,
		ikev2.ServerTransportOptions{},
		ikev2.ServerOptions{
			Certificate:    testPKI.serverCertificateChainPEM,
			Key:            testPKI.serverPrivateKeyPEM,
			Authentication: ikev2.ServerAuthenticationOptions{Users: []ikev2.User{{Username: strongSwanEAPUsername, Password: strongSwanEAPPassword}}},
		},
		strongSwanContainerOptions{
			NameSuffix:   "fragmentation-eap-cbc",
			TemplateName: "fragmentation-eap-client.conf.tmpl",
			TemplateData: strongSwanTemplateData{
				RemoteAddress:         "host.docker.internal",
				RemoteTrafficSelector: "10.86.0.1/32",
				EAPUsername:           strongSwanEAPUsername,
				EAPPassword:           strongSwanEAPPassword,
			},
			PKI: &testPKI,
		},
		netip.MustParseAddr("10.86.0.2"),
		netip.MustParseAddr("10.86.0.1"),
		fragmentationEncryptionAESCBC,
		false,
		nil,
	)
}

func TestStrongSwanRFC7383CachedResponseRetransmission(t *testing.T) {
	t.Parallel()
	requireStrongSwanInterop(t)
	testPKI := generateStrongSwanTestPKI(t, strongSwanTestPKISpec{})
	recorder := &fragmentationPacketRecorder{}
	transport := listenFragmentationServerTransport(t, recorder)
	exerciseStrongSwanFragmentedTunnel(t,
		transport,
		ikev2.ServerOptions{
			Certificate:    testPKI.serverCertificateChainPEM,
			Key:            testPKI.serverPrivateKeyPEM,
			Authentication: ikev2.ServerAuthenticationOptions{ClientCertificateAuthority: testPKI.rootCertificatePEM},
		},
		strongSwanContainerOptions{
			NameSuffix:   "fragmentation-cached-response",
			TemplateName: "fragmentation-certificate-client.conf.tmpl",
			TemplateData: strongSwanTemplateData{
				RemoteAddress:         "host.docker.internal",
				RemoteTrafficSelector: "10.87.0.1/32",
			},
			PKI:               &testPKI,
			RetransmitTimeout: time.Second,
		},
		netip.MustParseAddr("10.87.0.2"),
		netip.MustParseAddr("10.87.0.1"),
		fragmentationEncryptionAESGCM16,
		true,
		recorder,
	)
}

func listenFragmentationServerTransport(t *testing.T, recorder *fragmentationPacketRecorder) ikev2.ServerTransportOptions {
	t.Helper()
	ikePacketConn, nattPacketConn := listenHostServer(t)
	return ikev2.ServerTransportOptions{
		PacketConns: []ikev2.ServerPacketConn{
			{
				Conn: &fragmentationPacketConn{
					PacketConn:   ikePacketConn,
					recorder:     recorder,
					natTraversal: false,
				},
			},
			{
				Conn: &fragmentationPacketConn{
					PacketConn:   nattPacketConn,
					recorder:     recorder,
					natTraversal: true,
				},
				NATTraversal: true,
			},
		},
	}
}

func exerciseStrongSwanFragmentedTunnel(
	t *testing.T,
	transport ikev2.ServerTransportOptions,
	serverOptions ikev2.ServerOptions,
	containerOptions strongSwanContainerOptions,
	clientAddress netip.Addr,
	serverAddress netip.Addr,
	expectedEncryption uint16,
	requireFragmentedRequest bool,
	recorder *fragmentationPacketRecorder,
) {
	t.Helper()
	serverContext, cancelServer := context.WithTimeout(context.Background(), 90*time.Second)
	t.Cleanup(cancelServer)
	serverOptions.Context = serverContext
	if len(transport.PacketConns) == 0 {
		transport = listenServerTransport(t)
	}
	serverOptions.LocalID = "server.test"
	serverOptions.AddressPools = []netip.Prefix{netip.PrefixFrom(clientAddress, 32)}
	serverOptions.Routes = []netip.Prefix{netip.PrefixFrom(serverAddress, 32)}
	serverOptions.Logger = newTestLogger(t, "server")
	serverOptions.NewOutboundQueue = newTestOutboundQueue
	server, serverError := ikev2.NewServer(serverOptions)
	if serverError != nil {
		t.Fatalf("create fragmented IKEv2 server: %v", serverError)
	}
	t.Cleanup(func() {
		closeError := server.Close()
		if closeError != nil {
			t.Errorf("close fragmented IKEv2 server: %v", closeError)
		}
	})
	startError := server.Start(transport)
	if startError != nil {
		t.Fatalf("start fragmented IKEv2 server: %v", startError)
	}
	strongSwanClient := startStrongSwanContainer(t, containerOptions)
	strongSwanClient.initiate(t)
	exerciseFragmentationInnerTraffic(t, serverContext, server, strongSwanClient, clientAddress, serverAddress)
	capturePath := strongSwanClient.stopCapture(t)
	capture, captureError := readFragmentationCapture(capturePath)
	if captureError != nil {
		t.Fatalf("read fragmentation capture: %v", captureError)
	}
	allowDroppedResponseSet := recorder != nil
	assertFragmentationCapture(t, capture, expectedEncryption, requireFragmentedRequest, allowDroppedResponseSet)
	if recorder != nil {
		assertCachedFragmentResponse(t, recorder.snapshot(), capture)
	}
}

func assertFragmentationCapture(
	t *testing.T,
	capture fragmentationCapture,
	expectedEncryption uint16,
	requireFragmentedRequest bool,
	allowDroppedResponseSet bool,
) {
	t.Helper()
	if capture.udp500Packets == 0 || capture.ike4500Packets == 0 || capture.esp4500Packets == 0 {
		t.Fatalf("RFC 7383 capture did not traverse IKE, NAT-T, and ESP: UDP500=%d IKE4500=%d ESP4500=%d",
			capture.udp500Packets, capture.ike4500Packets, capture.esp4500Packets)
	}
	if capture.rawESPPackets != 0 {
		t.Fatalf("RFC 7383 capture observed %d raw ESP packets", capture.rawESPPackets)
	}
	if capture.ipv4Fragments != 0 {
		t.Fatalf("RFC 7383 capture observed %d IPv4 fragments", capture.ipv4Fragments)
	}
	negotiationError := validateFragmentationNegotiation(capture.ikePackets, expectedEncryption)
	if negotiationError != nil {
		t.Fatalf("validate RFC 7383 negotiation: %v", negotiationError)
	}
	groups, groupError := buildFragmentationPacketGroups(capture.ikePackets)
	if groupError != nil {
		t.Fatalf("build RFC 7383 packet groups: %v", groupError)
	}
	if len(groups) == 0 || capture.fragmentedPacket == 0 {
		t.Fatal("RFC 7383 capture did not contain an SKF packet")
	}
	incompleteGroups := 0
	completeGroups := 0
	ikeAuthGroups := 0
	ikeAuthRequestGroups := 0
	ikeAuthResponseGroups := 0
	responseGroupCounts := make(map[fragmentationMessageKey]int)
	for groupIndex := range groups {
		group := groups[groupIndex]
		if group.key.exchangeType == fragmentationExchangeIKEAuth {
			ikeAuthGroups++
		}
		groupIsResponse := group.key.flags&0x20 != 0 && group.key.flags&0x08 == 0
		groupIsRequest := group.key.flags&0x20 == 0 && group.key.flags&0x08 != 0
		if !groupIsResponse && !groupIsRequest {
			t.Fatalf("RFC 7383 packet group %d has invalid initiator/response flags: %d", groupIndex, group.key.flags)
		}
		if groupIsResponse {
			responseGroupCounts[group.key]++
			if group.key.exchangeType == fragmentationExchangeIKEAuth {
				ikeAuthResponseGroups++
			}
		} else if group.key.exchangeType == fragmentationExchangeIKEAuth {
			ikeAuthRequestGroups++
		}
		missing, validationError := validateFragmentationPacketGroup(group)
		if validationError != nil {
			t.Fatalf("validate RFC 7383 packet group %d: %v", groupIndex, validationError)
		}
		if len(missing) == 0 {
			completeGroups++
			continue
		}
		allowedMissingFragment := allowDroppedResponseSet && incompleteGroups == 0 &&
			group.key.exchangeType == fragmentationExchangeIKEAuth && groupIsResponse &&
			responseGroupCounts[group.key] == 1 && len(missing) == 1 && missing[0] == 2
		if !allowedMissingFragment {
			t.Fatalf("RFC 7383 packet group %d is incomplete; missing=%v key=%+v", groupIndex, missing, group.key)
		}
		incompleteGroups++
	}
	if completeGroups == 0 || ikeAuthGroups == 0 {
		t.Fatalf("RFC 7383 capture has no complete fragmented IKE_AUTH group: complete=%d IKE_AUTH=%d", completeGroups, ikeAuthGroups)
	}
	if ikeAuthResponseGroups == 0 {
		t.Fatal("RFC 7383 capture did not fragment the full-chain server IKE_AUTH response")
	}
	if requireFragmentedRequest && ikeAuthRequestGroups == 0 {
		t.Fatal("RFC 7383 certificate capture did not fragment the full-chain client IKE_AUTH request")
	}
	if allowDroppedResponseSet && incompleteGroups != 1 {
		t.Fatalf("RFC 7383 loss capture has %d incomplete response groups, expected 1", incompleteGroups)
	}
	if !allowDroppedResponseSet && incompleteGroups != 0 {
		t.Fatalf("RFC 7383 capture has %d incomplete groups", incompleteGroups)
	}
}

func validateFragmentationNegotiation(packets []fragmentationCaptureIKEPacket, expectedEncryption uint16) error {
	requestCount := 0
	responseCount := 0
	requestSPIs := make(map[uint64]struct{})
	responseSPIs := make(map[uint64]struct{})
	for packetIndex := range packets {
		packet := packets[packetIndex]
		if packet.exchangeType != fragmentationExchangeIKESAInit || packet.messageID != 0 ||
			!fragmentationCaptureHasPayload(packet, fragmentationPayloadSecurityAssociation) ||
			!fragmentationCaptureHasPayload(packet, fragmentationPayloadKeyExchange) ||
			!fragmentationCaptureHasPayload(packet, fragmentationPayloadNonce) {
			continue
		}
		notifications, notificationError := fragmentationCaptureNotifications(packet)
		if notificationError != nil {
			return notificationError
		}
		supportError := validateFragmentationSupportNotification(notifications)
		if supportError != nil {
			return supportError
		}
		encryptionTransforms, transformError := fragmentationCaptureEncryptionTransforms(packet)
		if transformError != nil {
			return transformError
		}
		if packet.response() {
			if packet.fromInitiator() || packet.responderSPI == 0 {
				return E.New("invalid RFC 7383 IKE_SA_INIT response role or SPI")
			}
			if len(encryptionTransforms) != 1 || encryptionTransforms[0] != expectedEncryption {
				return E.New("unexpected RFC 7383 selected encryption transforms: ", encryptionTransforms)
			}
			responseCount++
			responseSPIs[packet.initiatorSPI] = struct{}{}
		} else {
			if !packet.fromInitiator() || packet.responderSPI != 0 {
				return E.New("invalid RFC 7383 IKE_SA_INIT request role or SPI")
			}
			if !slices.Contains(encryptionTransforms, expectedEncryption) {
				return E.New("RFC 7383 IKE_SA_INIT request did not offer expected encryption transform: ", expectedEncryption)
			}
			requestCount++
			requestSPIs[packet.initiatorSPI] = struct{}{}
		}
	}
	if requestCount == 0 || responseCount == 0 {
		return E.New("RFC 7383 capture has no successful request/response negotiation pair")
	}
	for initiatorSPI := range responseSPIs {
		_, requestFound := requestSPIs[initiatorSPI]
		if !requestFound {
			return E.New("RFC 7383 IKE_SA_INIT response has no captured matching request")
		}
	}
	return nil
}

func fragmentationCaptureHasPayload(packet fragmentationCaptureIKEPacket, kind uint8) bool {
	return slices.ContainsFunc(packet.payloads, func(payload fragmentationCapturePayload) bool {
		return payload.kind == kind
	})
}

func fragmentationCaptureNotifications(packet fragmentationCaptureIKEPacket) ([]fragmentationCaptureNotification, error) {
	notifications := make([]fragmentationCaptureNotification, 0, 4)
	for payloadIndex := range packet.payloads {
		payload := packet.payloads[payloadIndex]
		if payload.kind != fragmentationPayloadNotify {
			continue
		}
		if len(payload.body) < 4 {
			return nil, E.New("truncated RFC 7383 capture notification")
		}
		spiSize := int(payload.body[1])
		if spiSize > len(payload.body)-4 {
			return nil, E.New("RFC 7383 capture notification SPI exceeds payload")
		}
		notifications = append(notifications, fragmentationCaptureNotification{
			protocolID: payload.body[0],
			spi:        append([]byte(nil), payload.body[4:4+spiSize]...),
			kind:       binary.BigEndian.Uint16(payload.body[2:4]),
			data:       append([]byte(nil), payload.body[4+spiSize:]...),
		})
	}
	return notifications, nil
}

func validateFragmentationSupportNotification(notifications []fragmentationCaptureNotification) error {
	count := 0
	for notificationIndex := range notifications {
		notification := notifications[notificationIndex]
		if notification.kind != fragmentationNotifySupported {
			continue
		}
		count++
		if notification.protocolID != 0 || len(notification.spi) != 0 || len(notification.data) != 0 {
			return E.New("invalid IKEV2_FRAGMENTATION_SUPPORTED notification semantics")
		}
	}
	if count != 1 {
		return E.New("IKE_SA_INIT contains ", count, " IKEV2_FRAGMENTATION_SUPPORTED notifications")
	}
	return nil
}

func fragmentationCaptureEncryptionTransforms(packet fragmentationCaptureIKEPacket) ([]uint16, error) {
	transforms := make([]uint16, 0, 4)
	securityAssociationCount := 0
	for payloadIndex := range packet.payloads {
		payload := packet.payloads[payloadIndex]
		if payload.kind != fragmentationPayloadSecurityAssociation {
			continue
		}
		securityAssociationCount++
		parsedTransforms, parseError := parseFragmentationSecurityAssociation(payload.body)
		if parseError != nil {
			return nil, parseError
		}
		transforms = append(transforms, parsedTransforms...)
	}
	if securityAssociationCount != 1 || len(transforms) == 0 {
		return nil, E.New("RFC 7383 IKE_SA_INIT has invalid SA payload count or no encryption transform")
	}
	return transforms, nil
}

func parseFragmentationSecurityAssociation(payload []byte) ([]uint16, error) {
	transforms := make([]uint16, 0, 4)
	proposalOffset := 0
	for proposalOffset < len(payload) {
		if len(payload)-proposalOffset < 8 {
			return nil, E.New("truncated RFC 7383 capture proposal")
		}
		proposalLength := int(binary.BigEndian.Uint16(payload[proposalOffset+2 : proposalOffset+4]))
		spiSize := int(payload[proposalOffset+6])
		if proposalLength < 8+spiSize || proposalLength > len(payload)-proposalOffset {
			return nil, E.New("invalid RFC 7383 capture proposal length")
		}
		transformOffset := proposalOffset + 8 + spiSize
		proposalEnd := proposalOffset + proposalLength
		for transformOffset < proposalEnd {
			if proposalEnd-transformOffset < 8 {
				return nil, E.New("truncated RFC 7383 capture transform")
			}
			transformLength := int(binary.BigEndian.Uint16(payload[transformOffset+2 : transformOffset+4]))
			if transformLength < 8 || transformLength > proposalEnd-transformOffset {
				return nil, E.New("invalid RFC 7383 capture transform length")
			}
			if payload[transformOffset+4] == fragmentationTransformEncryption {
				transforms = append(transforms, binary.BigEndian.Uint16(payload[transformOffset+6:transformOffset+8]))
			}
			transformOffset += transformLength
		}
		proposalOffset = proposalEnd
	}
	if proposalOffset != len(payload) {
		return nil, E.New("RFC 7383 capture proposal chain has trailing data")
	}
	return transforms, nil
}

func buildFragmentationPacketGroups(packets []fragmentationCaptureIKEPacket) ([]fragmentationPacketGroup, error) {
	groups := make([]fragmentationPacketGroup, 0, 8)
	activeGroups := make(map[fragmentationMessageKey]int)
	totals := make(map[fragmentationMessageKey]uint16)
	for packetIndex := range packets {
		packet := packets[packetIndex]
		if packet.fragment == nil {
			continue
		}
		key := packet.key()
		knownTotal, totalKnown := totals[key]
		if totalKnown && knownTotal != packet.fragment.total {
			return nil, E.New("RFC 7383 total fragment count changed for one logical message")
		}
		totals[key] = packet.fragment.total
		if packet.fragment.number == 1 {
			groups = append(groups, fragmentationPacketGroup{key: key, total: packet.fragment.total})
			activeGroups[key] = len(groups) - 1
		}
		groupIndex, groupFound := activeGroups[key]
		if !groupFound {
			return nil, E.New("RFC 7383 capture fragment set does not start at number 1")
		}
		groups[groupIndex].packets = append(groups[groupIndex].packets, packet)
	}
	return groups, nil
}

func validateFragmentationPacketGroup(group fragmentationPacketGroup) ([]uint16, error) {
	if group.total < 2 {
		return nil, E.New("RFC 7383 packet group is not actually fragmented: ", group.total)
	}
	received := make([]bool, group.total)
	for packetIndex := range group.packets {
		packet := group.packets[packetIndex]
		if packet.fragment == nil || packet.fragment.total != group.total || packet.key() != group.key {
			return nil, E.New("RFC 7383 packet changed logical message key or total within group")
		}
		fragmentIndex := int(packet.fragment.number - 1)
		if received[fragmentIndex] {
			return nil, E.New("RFC 7383 packet group contains duplicate fragment ", packet.fragment.number)
		}
		received[fragmentIndex] = true
		if !packet.natTraversal || packet.sourcePort != 4500 && packet.destinationPort != 4500 {
			return nil, E.New("RFC 7383 SKF packet was not sent over UDP 4500")
		}
		if len(packet.raw) > fragmentationIKEPacketLimit {
			return nil, E.New("RFC 7383 IKE fragment exceeds 1248 bytes: ", len(packet.raw))
		}
		if packet.ipv4PacketSize > fragmentationIPv4PacketLimit {
			return nil, E.New("RFC 7383 IPv4 fragment carrier exceeds 1280 bytes: ", packet.ipv4PacketSize)
		}
	}
	missing := make([]uint16, 0, group.total)
	for fragmentIndex := range received {
		if !received[fragmentIndex] {
			missing = append(missing, uint16(fragmentIndex+1))
		}
	}
	return missing, nil
}

func assertCachedFragmentResponse(
	t *testing.T,
	datagrams []fragmentationRecordedDatagram,
	capture fragmentationCapture,
) {
	t.Helper()
	var droppedDatagram *fragmentationRecordedDatagram
	droppedCount := 0
	for datagramIndex := range datagrams {
		datagram := &datagrams[datagramIndex]
		if datagram.parseError != nil {
			t.Fatalf("parse injected PacketConn datagram: %v", datagram.parseError)
		}
		if datagram.dropped {
			droppedDatagram = datagram
			droppedCount++
		}
	}
	if droppedCount != 1 || droppedDatagram == nil || !droppedDatagram.parsedIKE || droppedDatagram.ikePacket.fragment == nil {
		t.Fatalf("injected PacketConn dropped %d RFC 7383 fragments, expected exactly 1", droppedCount)
	}
	if droppedDatagram.ikePacket.fragment.number != 2 {
		t.Fatalf("injected PacketConn dropped fragment %d instead of 2", droppedDatagram.ikePacket.fragment.number)
	}
	responseKey := droppedDatagram.ikePacket.key()
	groups := make([][]fragmentationRecordedDatagram, 0, 4)
	for datagramIndex := range datagrams {
		datagram := datagrams[datagramIndex]
		if !datagram.parsedIKE || datagram.ikePacket.fragment == nil || datagram.ikePacket.key() != responseKey {
			continue
		}
		if datagram.ikePacket.fragment.number == 1 {
			groups = append(groups, nil)
		}
		if len(groups) == 0 {
			t.Fatal("recorded RFC 7383 response group does not start at fragment 1")
		}
		groups[len(groups)-1] = append(groups[len(groups)-1], datagram)
	}
	if len(groups) < 2 {
		t.Fatalf("recorded RFC 7383 response has %d packet sets, expected an original and retransmission", len(groups))
	}
	for groupIndex := range groups {
		packets := common.Map(groups[groupIndex], func(datagram fragmentationRecordedDatagram) fragmentationCaptureIKEPacket {
			return datagram.ikePacket
		})
		group := fragmentationPacketGroup{
			key:     responseKey,
			total:   droppedDatagram.ikePacket.fragment.total,
			packets: packets,
		}
		missing, validationError := validateFragmentationPacketGroup(group)
		if validationError != nil {
			t.Fatalf("validate recorded RFC 7383 response group %d: %v", groupIndex, validationError)
		}
		if len(missing) != 0 {
			t.Fatalf("recorded RFC 7383 response group %d is incomplete: %v", groupIndex, missing)
		}
	}
	if !recordedFragmentGroupDroppedNumber(groups[0], 2) {
		t.Fatal("first recorded RFC 7383 response group did not mark fragment 2 as dropped")
	}
	for groupIndex := 1; groupIndex < len(groups); groupIndex++ {
		if slices.ContainsFunc(groups[groupIndex], func(packet fragmentationRecordedDatagram) bool {
			return packet.dropped
		}) {
			t.Fatalf("retransmitted RFC 7383 response group %d contains a dropped packet", groupIndex)
		}
	}
	firstPackets := recordedFragmentPacketsByNumber(groups[0])
	secondPackets := recordedFragmentPacketsByNumber(groups[1])
	if len(firstPackets) != len(secondPackets) {
		t.Fatalf("cached RFC 7383 response group size changed: %d != %d", len(firstPackets), len(secondPackets))
	}
	for fragmentNumber, firstPacket := range firstPackets {
		secondPacket, secondFound := secondPackets[fragmentNumber]
		if !secondFound || !bytes.Equal(firstPacket.packet, secondPacket.packet) {
			t.Fatalf("cached RFC 7383 response fragment %d changed across retransmission", fragmentNumber)
		}
	}
	requestTransmissions := countFragmentationRequestTransmissions(capture.ikePackets, responseKey)
	if requestTransmissions < 2 {
		t.Fatalf("strongSwan request was observed %d times, expected retransmission after fragment loss", requestTransmissions)
	}
}

func recordedFragmentGroupDroppedNumber(group []fragmentationRecordedDatagram, number uint16) bool {
	return slices.ContainsFunc(group, func(packet fragmentationRecordedDatagram) bool {
		return packet.ikePacket.fragment != nil && packet.ikePacket.fragment.number == number && packet.dropped
	})
}

func recordedFragmentPacketsByNumber(group []fragmentationRecordedDatagram) map[uint16]fragmentationRecordedDatagram {
	packets := make(map[uint16]fragmentationRecordedDatagram, len(group))
	for packetIndex := range group {
		packet := group[packetIndex]
		if packet.ikePacket.fragment != nil {
			packets[packet.ikePacket.fragment.number] = packet
		}
	}
	return packets
}

func countFragmentationRequestTransmissions(packets []fragmentationCaptureIKEPacket, responseKey fragmentationMessageKey) int {
	count := 0
	for packetIndex := range packets {
		packet := packets[packetIndex]
		if packet.initiatorSPI != responseKey.initiatorSPI || packet.responderSPI != responseKey.responderSPI ||
			packet.exchangeType != responseKey.exchangeType || packet.messageID != responseKey.messageID ||
			packet.response() || !packet.fromInitiator() {
			continue
		}
		if packet.fragment != nil {
			if packet.fragment.number == 1 {
				count++
			}
			continue
		}
		if packet.nextPayload == fragmentationPayloadEncrypted {
			count++
		}
	}
	return count
}

func exerciseFragmentationInnerTraffic(
	t *testing.T,
	serverContext context.Context,
	server *ikev2.Server,
	strongSwanClient *strongSwanContainer,
	clientAddress netip.Addr,
	serverAddress netip.Addr,
) {
	t.Helper()
	clientPing := strongSwanClient.startPing(t, clientAddress.String(), serverAddress.String())
	readContext, cancelRead := context.WithTimeout(serverContext, 15*time.Second)
	dataPacket, readError := readServerDataPacket(readContext, server)
	cancelRead()
	if readError != nil {
		t.Fatalf("read fragmented tunnel echo request: %v", readError)
	}
	request, _, _, parseError := parseICMPEchoPacket(dataPacket)
	if parseError != nil {
		t.Fatalf("parse fragmented tunnel echo request: %v", parseError)
	}
	if request.reply || request.sourceAddress != clientAddress || request.destinationAddress != serverAddress {
		t.Fatalf("unexpected fragmented tunnel echo request: %+v", request)
	}
	reply := buildICMPEchoReply(t, dataPacket)
	writeError := writeServerDataPacket(server, reply)
	if writeError != nil {
		t.Fatalf("write fragmented tunnel echo reply: %v", writeError)
	}
	clientPing.wait(t)
	serverRequest := buildICMPEchoRequest(t,
		serverAddress,
		clientAddress,
		0x7383,
		1,
		[]byte("sing-ikev2-rfc7383-server-request"),
	)
	writeError = writeServerDataPacket(server, serverRequest)
	if writeError != nil {
		t.Fatalf("write fragmented tunnel server request: %v", writeError)
	}
	readContext, cancelRead = context.WithTimeout(serverContext, 15*time.Second)
	serverReply, readError := readServerDataPacket(readContext, server)
	cancelRead()
	if readError != nil {
		t.Fatalf("read fragmented tunnel server reply: %v", readError)
	}
	validationError := validateICMPEchoReply(serverRequest, serverReply)
	if validationError != nil {
		t.Fatalf("validate fragmented tunnel server reply: %v", validationError)
	}
}
