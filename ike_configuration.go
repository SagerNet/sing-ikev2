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
	ipv4Address bool
	ipv6Address bool
	ipv4Netmask bool
	ipv4DNS     bool
	ipv6DNS     bool
	dnsDomain   bool
}

type serverConfiguration struct {
	routes          []netip.Prefix
	dns             []netip.Addr
	splitDNSDomains []string
}

func newServerConfiguration(options ServerOptions) (*serverConfiguration, error) {
	configuration := &serverConfiguration{
		routes:          make([]netip.Prefix, 0, len(options.Routes)),
		dns:             make([]netip.Addr, 0, len(options.DNS)),
		splitDNSDomains: make([]string, 0, len(options.SplitDNSDomains)),
	}
	for _, configured := range options.Routes {
		route, err := normalizeIPPrefix(configured)
		if err != nil {
			return nil, E.Cause(err, "parse route ", configured)
		}
		if route != route.Masked() {
			return nil, E.New("route ", configured, " is not a masked prefix")
		}
		if !slices.Contains(configuration.routes, route) {
			configuration.routes = append(configuration.routes, route)
		}
	}
	for _, configured := range options.DNS {
		address := configured.Unmap()
		if !address.IsValid() || address.IsUnspecified() {
			return nil, E.New("invalid DNS server ", configured)
		}
		if !slices.Contains(configuration.dns, address) {
			configuration.dns = append(configuration.dns, address)
		}
	}
	for _, configured := range options.SplitDNSDomains {
		domain, err := normalizeDNSDomain([]byte(configured))
		if err != nil {
			return nil, E.Cause(err, "parse split DNS domain ", configured)
		}
		if !slices.Contains(configuration.splitDNSDomains, domain) {
			configuration.splitDNSDomains = append(configuration.splitDNSDomains, domain)
		}
	}
	if len(configuration.splitDNSDomains) > 0 && len(configuration.dns) == 0 {
		return nil, E.New("split DNS domains require DNS servers")
	}
	return configuration, nil
}

func (c *serverConfiguration) routesFor(addresses []netip.Prefix) []netip.Prefix {
	hasIPv4, hasIPv6 := addressFamilies(addresses)
	routes := c.routes
	if len(routes) == 0 {
		routes = []netip.Prefix{netip.PrefixFrom(netip.IPv4Unspecified(), 0), netip.PrefixFrom(netip.IPv6Unspecified(), 0)}
	}
	return common.Filter(routes, func(route netip.Prefix) bool {
		return route.Addr().Is4() && hasIPv4 || route.Addr().Is6() && hasIPv6
	})
}

func (c *serverConfiguration) buildReply(requested requestedConfiguration, addresses []netip.Prefix) *configurationPayload {
	hasIPv4, hasIPv6 := addressFamilies(addresses)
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
	for _, dnsAddress := range c.dns {
		if dnsAddress.Is4() {
			if !requested.ipv4DNS || !hasIPv4 {
				continue
			}
			addressData := dnsAddress.As4()
			attributes = append(attributes, configurationAttribute{
				attributeType: configurationAttributeTypeInternalIPv4DNS,
				value:         addressData[:],
			})
		} else {
			if !requested.ipv6DNS || !hasIPv6 {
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
		for _, domain := range c.splitDNSDomains {
			attributes = append(attributes, configurationAttribute{
				attributeType: configurationAttributeTypeInternalDNSDomain,
				value:         []byte(domain),
			})
		}
	}
	for _, route := range c.routesFor(addresses) {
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

func inspectConfigurationRequest(payload *configurationPayload) (requestedConfiguration, error) {
	if payload.configurationType != configurationTypeRequest {
		return requestedConfiguration{}, E.New("configuration payload is not a request")
	}
	var requested requestedConfiguration
	for _, attribute := range payload.attributes {
		switch attribute.attributeType {
		case configurationAttributeTypeInternalIPv4Address:
			requested.ipv4Address = true
		case configurationAttributeTypeInternalIPv6Address:
			requested.ipv6Address = true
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

func parseConfigurationReply(reply *configurationPayload, responderSelectors []trafficSelector) (TunnelConfiguration, error) {
	if reply.configurationType != configurationTypeReply {
		return TunnelConfiguration{}, E.New("configuration payload is not a reply")
	}
	var (
		configuration  TunnelConfiguration
		ipv4Addresses  []netip.Addr
		ipv4PrefixBits = 32
		ipv4Netmask    bool
		routes         []netip.Prefix
	)
	for _, attribute := range reply.attributes {
		value := attribute.value
		switch attribute.attributeType {
		case configurationAttributeTypeInternalIPv4Address:
			if len(value) != 4 {
				continue
			}
			address := netip.AddrFrom4([4]byte(value))
			if address.IsUnspecified() || slices.Contains(ipv4Addresses, address) {
				continue
			}
			ipv4Addresses = append(ipv4Addresses, address)
		case configurationAttributeTypeInternalIPv4Netmask:
			if ipv4Netmask {
				continue
			}
			prefixBits, valid := ipv4NetmaskBits(value)
			if valid && prefixBits > 0 {
				ipv4Netmask = true
				ipv4PrefixBits = prefixBits
			}
		case configurationAttributeTypeInternalIPv6Address:
			if len(value) != 17 {
				continue
			}
			address := netip.AddrFrom16([16]byte(value[:16]))
			if address.IsUnspecified() || address.Is4In6() {
				continue
			}
			prefixBits := int(value[16])
			if prefixBits == 0 || prefixBits > 128 {
				prefixBits = 128
			}
			configuration.Addresses = append(configuration.Addresses, netip.PrefixFrom(address, prefixBits))
		case configurationAttributeTypeInternalIPv4DNS:
			if len(value) != 4 {
				continue
			}
			configuration.DNS = append(configuration.DNS, netip.AddrFrom4([4]byte(value)))
		case configurationAttributeTypeInternalIPv6DNS:
			if len(value) != 16 {
				continue
			}
			configuration.DNS = append(configuration.DNS, netip.AddrFrom16([16]byte(value)).Unmap())
		case configurationAttributeTypeInternalIPv4Subnet:
			if len(value) != 8 {
				continue
			}
			prefixBits, valid := ipv4NetmaskBits(value[4:8])
			if !valid {
				continue
			}
			routes = append(routes, netip.PrefixFrom(netip.AddrFrom4([4]byte(value[:4])), prefixBits).Masked())
		case configurationAttributeTypeInternalIPv6Subnet:
			if len(value) != 17 || value[16] > 128 {
				continue
			}
			address := netip.AddrFrom16([16]byte(value[:16]))
			if address.Is4In6() {
				continue
			}
			routes = append(routes, netip.PrefixFrom(address, int(value[16])).Masked())
		case configurationAttributeTypeInternalDNSDomain:
			domain, err := normalizeDNSDomain(value)
			if err != nil || slices.Contains(configuration.SplitDNSDomains, domain) {
				continue
			}
			configuration.SplitDNSDomains = append(configuration.SplitDNSDomains, domain)
		}
	}
	for _, address := range ipv4Addresses {
		configuration.Addresses = append(configuration.Addresses, netip.PrefixFrom(address, ipv4PrefixBits))
	}
	configuration.Addresses = common.Uniq(configuration.Addresses)
	if len(configuration.Addresses) == 0 {
		return TunnelConfiguration{}, E.New("configuration reply did not assign an address")
	}
	hasIPv4, hasIPv6 := addressFamilies(configuration.Addresses)
	inFamily := func(address netip.Addr) bool {
		return address.Is4() && hasIPv4 || address.Is6() && hasIPv6
	}
	routes = common.Filter(common.Uniq(routes), func(route netip.Prefix) bool {
		routeSelector := trafficSelectorForPrefix(route)
		return inFamily(route.Addr()) && slices.ContainsFunc(responderSelectors, func(selector trafficSelector) bool {
			return trafficSelectorContains(selector, routeSelector)
		})
	})
	if len(routes) == 0 {
		routes = common.Filter(common.Uniq(common.FlatMap(responderSelectors, trafficSelectorPrefixes)), func(route netip.Prefix) bool {
			return inFamily(route.Addr())
		})
	}
	configuration.Routes = routes
	responderRanges := compileTrafficSelectors(responderSelectors)
	configuration.DNS = common.Filter(common.Uniq(configuration.DNS), func(address netip.Addr) bool {
		return !address.IsUnspecified() && inFamily(address) && addressRangesContain(responderRanges, address)
	})
	if len(configuration.DNS) == 0 {
		configuration.SplitDNSDomains = nil
	}
	return configuration, nil
}

func addressFamilies(addresses []netip.Prefix) (hasIPv4 bool, hasIPv6 bool) {
	for _, address := range addresses {
		if address.Addr().Is4() {
			hasIPv4 = true
		} else {
			hasIPv6 = true
		}
	}
	return hasIPv4, hasIPv6
}

func ipv4NetmaskBits(mask []byte) (int, bool) {
	if len(mask) != net.IPv4len {
		return 0, false
	}
	prefixBits, addressBits := net.IPMask(mask).Size()
	return prefixBits, addressBits == 32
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
