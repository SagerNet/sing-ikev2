package ikev2

import (
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	maximumDNSDomainLength = 253
	maximumDNSLabelLength  = 63
)

type requestedConfiguration struct {
	ipv4AddressCount int
	ipv6AddressCount int
	ipv4Netmask      bool
	ipv4DNS          bool
	ipv6DNS          bool
	dnsDomain        bool
}

type configurationValues struct {
	addresses     []netip.Prefix
	routes        []netip.Prefix
	dns           []netip.Addr
	searchDomains []string
}

func buildConfigurationRequest() *configurationPayload {
	return &configurationPayload{configurationType: configurationTypeRequest, attributes: []configurationAttribute{
		{attributeType: configurationAttributeTypeInternalIPv4Address},
		{attributeType: configurationAttributeTypeInternalIPv4Netmask},
		{attributeType: configurationAttributeTypeInternalIPv4DNS},
		{attributeType: configurationAttributeTypeInternalIPv4Subnet},
		{attributeType: configurationAttributeTypeInternalIPv6Address},
		{attributeType: configurationAttributeTypeInternalIPv6DNS},
		{attributeType: configurationAttributeTypeInternalIPv6Subnet},
		{attributeType: configurationAttributeTypeInternalDNSDomain},
	}}
}

func inspectConfigurationRequest(payload *configurationPayload) (requestedConfiguration, error) {
	if payload.configurationType != configurationTypeRequest {
		return requestedConfiguration{}, E.New("configuration payload is not a request")
	}
	validationError := validateConfigurationSemantics(payload)
	if validationError != nil {
		return requestedConfiguration{}, validationError
	}
	requested := requestedConfiguration{}
	for attributeIndex := range payload.attributes {
		attribute := payload.attributes[attributeIndex]
		switch attribute.attributeType {
		case configurationAttributeTypeInternalIPv4Address:
			requested.ipv4AddressCount++
		case configurationAttributeTypeInternalIPv6Address:
			requested.ipv6AddressCount++
		case configurationAttributeTypeInternalIPv4Netmask:
			requested.ipv4Netmask = true
		case configurationAttributeTypeInternalIPv4DNS:
			requested.ipv4DNS = true
		case configurationAttributeTypeInternalIPv6DNS:
			requested.ipv6DNS = true
		case configurationAttributeTypeInternalDNSDomain:
			requested.dnsDomain = true
		}
	}
	return requested, nil
}

func buildConfigurationReply(
	requested requestedConfiguration,
	addresses []netip.Prefix,
	dnsServers []netip.Addr,
	routes []netip.Prefix,
	searchDomains []string,
) *configurationPayload {
	var attributes []configurationAttribute
	ipv4NetmaskAdded := false
	for _, prefix := range addresses {
		address := prefix.Addr()
		if address.Is4() {
			addressData := address.As4()
			attributes = append(attributes, configurationAttribute{
				attributeType: configurationAttributeTypeInternalIPv4Address,
				value:         addressData[:],
			})
			if requested.ipv4Netmask && !ipv4NetmaskAdded {
				ipv4NetmaskAdded = true
				attributes = append(attributes, configurationAttribute{
					attributeType: configurationAttributeTypeInternalIPv4Netmask,
					value:         net.CIDRMask(prefix.Bits(), 32),
				})
			}
		} else {
			addressData := address.As16()
			attributes = append(attributes, configurationAttribute{
				attributeType: configurationAttributeTypeInternalIPv6Address,
				value:         append(addressData[:], byte(prefix.Bits())),
			})
		}
	}
	assignedDNSServer := false
	for _, dnsAddress := range dnsServers {
		if dnsAddress.Is4() {
			if !requested.ipv4DNS {
				continue
			}
			addressData := dnsAddress.As4()
			attributes = append(attributes, configurationAttribute{
				attributeType: configurationAttributeTypeInternalIPv4DNS,
				value:         addressData[:],
			})
		} else {
			if !requested.ipv6DNS {
				continue
			}
			addressData := dnsAddress.As16()
			attributes = append(attributes, configurationAttribute{
				attributeType: configurationAttributeTypeInternalIPv6DNS,
				value:         addressData[:],
			})
		}
		assignedDNSServer = true
	}
	if requested.dnsDomain && assignedDNSServer {
		for _, domain := range searchDomains {
			attributes = append(attributes, configurationAttribute{
				attributeType: configurationAttributeTypeInternalDNSDomain,
				value:         []byte(domain),
			})
		}
	}
	for _, route := range routes {
		if route.Addr().Is4() {
			addressData := route.Addr().As4()
			attributes = append(attributes, configurationAttribute{
				attributeType: configurationAttributeTypeInternalIPv4Subnet,
				value:         append(addressData[:], net.CIDRMask(route.Bits(), 32)...),
			})
		} else {
			addressData := route.Addr().As16()
			attributes = append(attributes, configurationAttribute{
				attributeType: configurationAttributeTypeInternalIPv6Subnet,
				value:         append(addressData[:], byte(route.Bits())),
			})
		}
	}
	return &configurationPayload{configurationType: configurationTypeReply, attributes: attributes}
}

func parseConfigurationReply(request *configurationPayload, reply *configurationPayload) (configurationValues, error) {
	requested, requestError := inspectConfigurationRequest(request)
	if requestError != nil {
		return configurationValues{}, E.Cause(requestError, "inspect configuration request")
	}
	if reply.configurationType != configurationTypeReply {
		return configurationValues{}, E.New("missing configuration reply")
	}
	replyError := validateConfigurationSemantics(reply)
	if replyError != nil {
		return configurationValues{}, replyError
	}
	values := configurationValues{}
	ipv4Addresses := make([]netip.Addr, 0, 1)
	ipv6AddressCount := 0
	ipv4PrefixBits := 32
	for attributeIndex := range reply.attributes {
		attribute := reply.attributes[attributeIndex]
		if len(attribute.value) == 0 {
			continue
		}
		switch attribute.attributeType {
		case configurationAttributeTypeInternalIPv4Address:
			address, validAddress := netip.AddrFromSlice(attribute.value)
			if !validAddress || !address.Is4() {
				return configurationValues{}, E.New("invalid IPv4 address in configuration reply")
			}
			ipv4Addresses = append(ipv4Addresses, address)
		case configurationAttributeTypeInternalIPv4Netmask:
			prefixBits, maskError := ipv4NetmaskBits(attribute.value)
			if maskError != nil {
				return configurationValues{}, maskError
			}
			ipv4PrefixBits = prefixBits
		case configurationAttributeTypeInternalIPv6Address:
			address, validAddress := netip.AddrFromSlice(attribute.value[:16])
			if !validAddress || !address.Is6() || attribute.value[16] > 128 {
				return configurationValues{}, E.New("invalid IPv6 address in configuration reply")
			}
			ipv6AddressCount++
			values.addresses = append(values.addresses, netip.PrefixFrom(address, int(attribute.value[16])))
		case configurationAttributeTypeInternalIPv4DNS, configurationAttributeTypeInternalIPv6DNS:
			address, validAddress := netip.AddrFromSlice(attribute.value)
			if !validAddress {
				return configurationValues{}, E.New("invalid DNS address in configuration reply")
			}
			values.dns = append(values.dns, address.Unmap())
		case configurationAttributeTypeInternalIPv4Subnet:
			address, validAddress := netip.AddrFromSlice(attribute.value[:4])
			if !validAddress || !address.Is4() {
				return configurationValues{}, E.New("invalid IPv4 subnet address in configuration reply")
			}
			prefixBits, maskError := ipv4NetmaskBits(attribute.value[4:8])
			if maskError != nil {
				return configurationValues{}, maskError
			}
			values.routes = append(values.routes, netip.PrefixFrom(address, prefixBits).Masked())
		case configurationAttributeTypeInternalIPv6Subnet:
			address, validAddress := netip.AddrFromSlice(attribute.value[:16])
			if !validAddress || !address.Is6() || attribute.value[16] > 128 {
				return configurationValues{}, E.New("invalid IPv6 subnet in configuration reply")
			}
			values.routes = append(values.routes, netip.PrefixFrom(address, int(attribute.value[16])).Masked())
		case configurationAttributeTypeInternalDNSDomain:
			domain, domainError := normalizeDNSDomain(attribute.value)
			if domainError != nil {
				continue
			}
			if !slices.Contains(values.searchDomains, domain) {
				values.searchDomains = append(values.searchDomains, domain)
			}
		}
	}
	if len(values.dns) == 0 {
		values.searchDomains = nil
	}
	if requested.ipv4AddressCount == 0 && len(ipv4Addresses) > 0 || requested.ipv6AddressCount == 0 && ipv6AddressCount > 0 {
		return configurationValues{}, E.New("configuration reply returned an unrequested address family")
	}
	for _, address := range ipv4Addresses {
		values.addresses = append(values.addresses, netip.PrefixFrom(address, ipv4PrefixBits))
	}
	values.addresses = common.Uniq(values.addresses)
	values.dns = common.Uniq(values.dns)
	values.routes = common.Uniq(values.routes)
	if requested.ipv4AddressCount+requested.ipv6AddressCount > 0 && len(values.addresses) == 0 {
		return configurationValues{}, E.New("configuration reply did not assign a requested address")
	}
	return values, nil
}

func validateConfigurationSemantics(payload *configurationPayload) error {
	if payload.configurationType < configurationTypeRequest || payload.configurationType > configurationTypeAck {
		return E.New("invalid configuration payload type: ", uint8(payload.configurationType))
	}
	seenIPv4Netmask := false
	seenIPv4Address := false
	for attributeIndex := range payload.attributes {
		attribute := payload.attributes[attributeIndex]
		attributeError := validateConfigurationAttribute(attribute)
		if attributeError != nil {
			return E.Cause(attributeError, "validate configuration attribute ", attributeIndex)
		}
		if payload.configurationType == configurationTypeAck && len(attribute.value) != 0 {
			return E.New("configuration acknowledgement attribute has a value")
		}
		if payload.configurationType == configurationTypeRequest {
			if attribute.attributeType == configurationAttributeTypeInternalIPv4Netmask && len(attribute.value) != 0 {
				return E.New("configuration request contains a non-empty IPv4 netmask")
			}
			if attribute.attributeType == configurationAttributeTypeSupportedAttributes && len(attribute.value) != 0 {
				return E.New("configuration request contains a non-empty supported-attributes query")
			}
		}
		switch attribute.attributeType {
		case configurationAttributeTypeInternalIPv4Netmask:
			if payload.configurationType == configurationTypeReply && len(attribute.value) == 0 {
				continue
			}
			if seenIPv4Netmask {
				return E.New("configuration payload contains multiple IPv4 netmasks")
			}
			seenIPv4Netmask = true
			if len(attribute.value) != 0 {
				_, maskError := ipv4NetmaskBits(attribute.value)
				if maskError != nil {
					return maskError
				}
			}
		case configurationAttributeTypeInternalIPv4Address:
			seenIPv4Address = true
		}
	}
	if seenIPv4Netmask && !seenIPv4Address {
		return E.New("configuration IPv4 netmask has no IPv4 address")
	}
	return nil
}

func ipv4NetmaskBits(mask []byte) (int, error) {
	if len(mask) != net.IPv4len {
		return 0, E.New("invalid IPv4 netmask length: ", len(mask))
	}
	prefixBits, addressBits := net.IPMask(mask).Size()
	if addressBits != 32 {
		return 0, E.New("non-contiguous IPv4 netmask")
	}
	return prefixBits, nil
}

func normalizeDNSDomain(value []byte) (string, error) {
	domain := strings.ToLower(strings.TrimSuffix(string(value), "."))
	if domain == "" {
		return "", E.New("empty DNS domain")
	}
	if len(domain) > maximumDNSDomainLength {
		return "", E.New("DNS domain is too long: ", len(domain))
	}
	for label := range strings.SplitSeq(domain, ".") {
		if label == "" || len(label) > maximumDNSLabelLength {
			return "", E.New("invalid DNS label length in domain: ", domain)
		}
		for _, character := range label {
			validCharacter := character >= 'a' && character <= 'z' ||
				character >= '0' && character <= '9' ||
				character == '-' || character == '_'
			if !validCharacter {
				return "", E.New("invalid character in DNS domain: ", domain)
			}
		}
	}
	return domain, nil
}
