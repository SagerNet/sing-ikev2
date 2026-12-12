package ikev2

import (
	"bytes"
	"crypto/rand"
	"slices"

	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
)

const kemChainLinkLength = 16

type keyExchangeMethods struct {
	primary    transformID
	additional [transformTypeAdditionalKeyExchange7 - transformTypeAdditionalKeyExchange1 + 1]transformID
}

func (m keyExchangeMethods) hasAdditional() bool {
	return slices.ContainsFunc(m.additional[:], func(method transformID) bool {
		return method != transformIDKeyExchangeNone
	})
}

func (m keyExchangeMethods) additionalRounds() []transformID {
	return common.Filter(m.additional[:], func(method transformID) bool {
		return method != transformIDKeyExchangeNone
	})
}

type keyExchangeInitiator interface {
	publicData() []byte
	sharedSecret(responderData []byte) ([]byte, error)
}

func newKeyExchangeInitiator(method transformID) (keyExchangeInitiator, error) {
	if keyEncapsulationSupported(method) {
		return newIKEKeyEncapsulation(method)
	}
	return newIKEDHKeyExchange(method)
}

func respondKeyExchange(method transformID, initiatorData []byte) (responderData []byte, sharedSecret []byte, err error) {
	if keyEncapsulationSupported(method) {
		return encapsulateIKEKey(method, initiatorData)
	}
	keyExchange, err := newIKEDHKeyExchange(method)
	if err != nil {
		return nil, nil, err
	}
	sharedSecret, err = keyExchange.sharedSecret(initiatorData)
	if err != nil {
		return nil, nil, err
	}
	return keyExchange.publicData(), sharedSecret, nil
}

type kemChain struct {
	followup bool
	primary  transformID
	local    keyExchangeInitiator
	rounds   []transformID
	secrets  [][]byte
	link     []byte
}

func newKEMChainInitiator(primary transformID, followup bool) (*kemChain, error) {
	chain := &kemChain{followup: followup, primary: primary}
	if primary != transformIDKeyExchangeNone {
		local, err := newKeyExchangeInitiator(primary)
		if err != nil {
			return nil, err
		}
		chain.local = local
	}
	return chain, nil
}

func (c *kemChain) keyExchangePayload() *keyExchangePayload {
	if c.local == nil {
		return nil
	}
	return &keyExchangePayload{diffieHellmanGroup: uint16(c.primary), keyExchangeData: c.local.publicData()}
}

func (c *kemChain) acceptPrimary(methods keyExchangeMethods, peerKeyExchange *keyExchangePayload, link *notifyPayload) error {
	if methods.primary != c.primary && methods.primary != transformIDKeyExchangeNone {
		return E.New("selected key exchange method does not match the sent KE payload: ", uint16(methods.primary), " != ", uint16(c.primary))
	}
	var sharedSecret []byte
	if methods.primary != transformIDKeyExchangeNone {
		if peerKeyExchange == nil {
			return E.New("response is missing the KE payload")
		}
		if transformID(peerKeyExchange.diffieHellmanGroup) != methods.primary {
			return E.New("response KE payload does not match the selected key exchange method: ", peerKeyExchange.diffieHellmanGroup, " != ", uint16(methods.primary))
		}
		var err error
		sharedSecret, err = c.local.sharedSecret(peerKeyExchange.keyExchangeData)
		if err != nil {
			return err
		}
	} else if peerKeyExchange != nil {
		return E.New("response contains a KE payload although no key exchange was selected")
	}
	c.primary = methods.primary
	c.local = nil
	c.secrets = [][]byte{sharedSecret}
	c.rounds = methods.additionalRounds()
	return c.acceptLink(link)
}

func newKEMChainResponder(methods keyExchangeMethods, peerKeyExchange *keyExchangePayload, followup bool) (*kemChain, *keyExchangePayload, error) {
	chain := &kemChain{
		followup: followup,
		primary:  methods.primary,
		rounds:   methods.additionalRounds(),
	}
	var sharedSecret []byte
	var response *keyExchangePayload
	if methods.primary != transformIDKeyExchangeNone {
		if peerKeyExchange == nil || transformID(peerKeyExchange.diffieHellmanGroup) != methods.primary {
			return nil, nil, E.New("KE payload does not match the selected key exchange method: ", uint16(methods.primary))
		}
		responderData, secret, err := respondKeyExchange(methods.primary, peerKeyExchange.keyExchangeData)
		if err != nil {
			return nil, nil, err
		}
		sharedSecret = secret
		response = &keyExchangePayload{diffieHellmanGroup: uint16(methods.primary), keyExchangeData: responderData}
	}
	chain.secrets = [][]byte{sharedSecret}
	chain.renewLink()
	return chain, response, nil
}

func (c *kemChain) done() bool {
	return len(c.rounds) == 0
}

func (c *kemChain) primarySecret() []byte {
	return c.secrets[0]
}

func (c *kemChain) keyMaterial(initiatorNonce []byte, responderNonce []byte) []byte {
	return slices.Concat(append([][]byte{c.secrets[0], initiatorNonce, responderNonce}, c.secrets[1:]...)...)
}

func (c *kemChain) linkNotification() *notifyPayload {
	if c.link == nil {
		return nil
	}
	return &notifyPayload{notificationType: notificationTypeAdditionalKeyExchange, data: c.link}
}

func (c *kemChain) matchesFollowup(payloads []payloadBody) bool {
	if c.link == nil {
		return false
	}
	notification := findNotification(payloads, notificationTypeAdditionalKeyExchange)
	return notification != nil && bytes.Equal(notification.data, c.link)
}

func (c *kemChain) requestPayloads() ([]payloadBody, error) {
	local, err := newKeyExchangeInitiator(c.rounds[0])
	if err != nil {
		return nil, err
	}
	c.local = local
	payloads := []payloadBody{&keyExchangePayload{diffieHellmanGroup: uint16(c.rounds[0]), keyExchangeData: local.publicData()}}
	if c.followup {
		payloads = append(payloads, c.linkNotification())
	}
	return payloads, nil
}

func (c *kemChain) acceptResponse(payloads []payloadBody) ([]byte, error) {
	peerKeyExchange, link, err := extractKEMChainPayloads(payloads, c.rounds[0])
	if err != nil {
		return nil, err
	}
	sharedSecret, err := c.local.sharedSecret(peerKeyExchange.keyExchangeData)
	if err != nil {
		return nil, err
	}
	c.local = nil
	c.secrets = append(c.secrets, sharedSecret)
	c.rounds = c.rounds[1:]
	err = c.acceptLink(link)
	if err != nil {
		return nil, err
	}
	return sharedSecret, nil
}

func (c *kemChain) handleRequest(payloads []payloadBody) ([]payloadBody, []byte, error) {
	peerKeyExchange, _, err := extractKEMChainPayloads(payloads, c.rounds[0])
	if err != nil {
		return nil, nil, err
	}
	responderData, sharedSecret, err := respondKeyExchange(c.rounds[0], peerKeyExchange.keyExchangeData)
	if err != nil {
		return nil, nil, err
	}
	response := []payloadBody{&keyExchangePayload{diffieHellmanGroup: uint16(c.rounds[0]), keyExchangeData: responderData}}
	c.secrets = append(c.secrets, sharedSecret)
	c.rounds = c.rounds[1:]
	c.renewLink()
	if link := c.linkNotification(); link != nil {
		response = append(response, link)
	}
	return response, sharedSecret, nil
}

func (c *kemChain) acceptLink(link *notifyPayload) error {
	if !c.followup {
		return nil
	}
	if c.done() {
		if link != nil {
			return E.New("unexpected ADDITIONAL_KEY_EXCHANGE notification after the last key exchange")
		}
		c.link = nil
		return nil
	}
	if link == nil {
		return E.New("missing ADDITIONAL_KEY_EXCHANGE notification")
	}
	c.link = link.data
	return nil
}

func (c *kemChain) renewLink() {
	if !c.followup || c.done() {
		c.link = nil
		return
	}
	c.link = make([]byte, kemChainLinkLength)
	rand.Read(c.link)
}

func extractKEMChainPayloads(payloads []payloadBody, method transformID) (*keyExchangePayload, *notifyPayload, error) {
	var peerKeyExchange *keyExchangePayload
	var link *notifyPayload
	for _, payload := range payloads {
		switch body := payload.(type) {
		case *keyExchangePayload:
			if peerKeyExchange != nil {
				return nil, nil, E.New("multiple KE payloads in additional key exchange")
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
		return nil, nil, E.New("additional key exchange is missing the KE payload")
	}
	if transformID(peerKeyExchange.diffieHellmanGroup) != method {
		return nil, nil, E.New("additional key exchange KE payload does not match the negotiated method: ", peerKeyExchange.diffieHellmanGroup, " != ", uint16(method))
	}
	return peerKeyExchange, link, nil
}
