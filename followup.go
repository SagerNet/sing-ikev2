package ikev2

import (
	"bytes"
	"crypto/rand"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

const (
	followupKELinkLength = 16
	followupKELifetime   = 15 * time.Second
)

type additionalKeyExchange struct {
	transformType transformType
	method        transformID
}

type followupKEInitiator struct {
	remaining     []additionalKeyExchange
	link          []byte
	keyExchange   *ikeKeyEncapsulation
	sharedSecrets [][]byte
}

type followupKEResponder struct {
	remaining     []additionalKeyExchange
	link          []byte
	sharedSecrets [][]byte
	deadline      time.Time
}

func newFollowupKELinkNotification() *notifyPayload {
	link := make([]byte, followupKELinkLength)
	rand.Read(link)
	return &notifyPayload{notificationType: notificationTypeAdditionalKeyExchange, data: link}
}

func extractFollowupKEPayloads(payloads []payloadBody, method transformID) (*keyExchangePayload, *notifyPayload, error) {
	var peerKeyExchange *keyExchangePayload
	var link *notifyPayload
	for _, payload := range payloads {
		switch body := payload.(type) {
		case *keyExchangePayload:
			if peerKeyExchange != nil {
				return nil, nil, E.New("multiple KE payloads in IKE_FOLLOWUP_KE message")
			}
			peerKeyExchange = body
		case *notifyPayload:
			if body.notificationType != notificationTypeAdditionalKeyExchange {
				continue
			}
			if link != nil {
				return nil, nil, E.New("multiple ADDITIONAL_KEY_EXCHANGE notifications")
			}
			if body.protocolID != protocolIDNone || len(body.spi) != 0 || len(body.data) == 0 {
				return nil, nil, E.New("invalid ADDITIONAL_KEY_EXCHANGE notification")
			}
			link = body
		}
	}
	if peerKeyExchange == nil {
		return nil, link, E.New("IKE_FOLLOWUP_KE message is missing the KE payload")
	}
	if transformID(peerKeyExchange.diffieHellmanGroup) != method {
		return nil, link, E.New("IKE_FOLLOWUP_KE KE method does not match the negotiated method: ", peerKeyExchange.diffieHellmanGroup, " != ", uint16(method))
	}
	return peerKeyExchange, link, nil
}

func (i *followupKEInitiator) requestPayloads() ([]payloadBody, error) {
	keyExchange, err := newIKEKeyEncapsulationInitiator(i.remaining[0].method)
	if err != nil {
		return nil, err
	}
	i.keyExchange = keyExchange
	return []payloadBody{
		&keyExchangePayload{diffieHellmanGroup: uint16(i.remaining[0].method), keyExchangeData: keyExchange.keyExchangeData},
		&notifyPayload{notificationType: notificationTypeAdditionalKeyExchange, data: i.link},
	}, nil
}

func (i *followupKEInitiator) acceptResponse(payloads []payloadBody) (bool, error) {
	peerKeyExchange, link, err := extractFollowupKEPayloads(payloads, i.remaining[0].method)
	if err != nil {
		return false, err
	}
	sharedSecret, err := i.keyExchange.decapsulate(peerKeyExchange.keyExchangeData)
	if err != nil {
		return false, err
	}
	i.keyExchange = nil
	i.sharedSecrets = append(i.sharedSecrets, sharedSecret)
	i.remaining = i.remaining[1:]
	if len(i.remaining) == 0 {
		if link != nil {
			return false, E.New("IKE_FOLLOWUP_KE response links a further exchange after the last one")
		}
		return true, nil
	}
	if link == nil {
		return false, E.New("IKE_FOLLOWUP_KE response is missing the ADDITIONAL_KEY_EXCHANGE notification")
	}
	i.link = link.data
	return false, nil
}

func newFollowupKEResponder(selections []additionalKeyExchange) (*followupKEResponder, *notifyPayload) {
	link := newFollowupKELinkNotification()
	return &followupKEResponder{
		remaining: selections,
		link:      link.data,
		deadline:  time.Now().Add(followupKELifetime),
	}, link
}

func (r *followupKEResponder) matches(link *notifyPayload, now time.Time) bool {
	return link != nil && !now.After(r.deadline) && bytes.Equal(link.data, r.link)
}

func (r *followupKEResponder) handleRequest(payloads []payloadBody) ([]payloadBody, bool, error) {
	peerKeyExchange, _, err := extractFollowupKEPayloads(payloads, r.remaining[0].method)
	if err != nil {
		return nil, false, err
	}
	keyExchange, err := newIKEKeyEncapsulationResponder(r.remaining[0].method, peerKeyExchange.keyExchangeData)
	if err != nil {
		return nil, false, err
	}
	responsePayloads := []payloadBody{&keyExchangePayload{
		diffieHellmanGroup: uint16(r.remaining[0].method),
		keyExchangeData:    keyExchange.keyExchangeData,
	}}
	r.sharedSecrets = append(r.sharedSecrets, keyExchange.sharedSecret)
	r.remaining = r.remaining[1:]
	if len(r.remaining) == 0 {
		return responsePayloads, true, nil
	}
	link := newFollowupKELinkNotification()
	r.link = link.data
	r.deadline = time.Now().Add(followupKELifetime)
	return append(responsePayloads, link), false, nil
}
