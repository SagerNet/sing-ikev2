package ikev2

import (
	"bytes"
	"net/netip"
	"slices"

	E "github.com/sagernet/sing/common/exceptions"
)

func trafficSelectorForPrefix(prefix netip.Prefix) trafficSelector {
	maskedPrefix := prefix.Masked()
	selectorType := trafficSelectorTypeIPv6Range
	if maskedPrefix.Addr().Is4() {
		selectorType = trafficSelectorTypeIPv4Range
	}
	return trafficSelector{
		selectorType: selectorType,
		startPort:    0,
		endPort:      ^uint16(0),
		startAddress: maskedPrefix.Addr().AsSlice(),
		endAddress:   lastAddressInPrefix(maskedPrefix).AsSlice(),
	}
}

func narrowTrafficSelectors(offered *trafficSelectorPayload, policy []trafficSelector, responseKind payloadType) (*trafficSelectorPayload, error) {
	var selected []trafficSelector
	for _, offeredSelector := range offered.selectors {
		for _, policySelector := range policy {
			intersection, intersects := intersectTrafficSelectors(offeredSelector, policySelector)
			if !intersects || slices.ContainsFunc(selected, func(existing trafficSelector) bool {
				return trafficSelectorsEqual(existing, intersection)
			}) {
				continue
			}
			selected = append(selected, intersection)
		}
	}
	if len(selected) == 0 {
		return nil, E.New("traffic selectors do not intersect policy")
	}
	if len(selected) > int(^uint8(0)) {
		return nil, E.New("too many narrowed traffic selectors")
	}
	return &trafficSelectorPayload{kind: responseKind, selectors: selected}, nil
}

func validateTrafficSelectorSelection(offered *trafficSelectorPayload, selected *trafficSelectorPayload) error {
	for selectedIndex, selectedSelector := range selected.selectors {
		if !slices.ContainsFunc(offered.selectors, func(offeredSelector trafficSelector) bool {
			return trafficSelectorContains(offeredSelector, selectedSelector)
		}) {
			return E.New("selected traffic selector ", selectedIndex, " was not offered")
		}
	}
	return nil
}

func intersectTrafficSelectors(left trafficSelector, right trafficSelector) (trafficSelector, bool) {
	if left.selectorType != right.selectorType {
		return trafficSelector{}, false
	}
	protocol := left.ipProtocolID
	if protocol == 0 {
		protocol = right.ipProtocolID
	} else if right.ipProtocolID != 0 && protocol != right.ipProtocolID {
		return trafficSelector{}, false
	}
	startAddress := left.startAddress
	if bytes.Compare(right.startAddress, startAddress) > 0 {
		startAddress = right.startAddress
	}
	endAddress := left.endAddress
	if bytes.Compare(right.endAddress, endAddress) < 0 {
		endAddress = right.endAddress
	}
	if bytes.Compare(startAddress, endAddress) > 0 {
		return trafficSelector{}, false
	}
	startPort, endPort, portIntersection := intersectTrafficSelectorPorts(left, right)
	if !portIntersection {
		return trafficSelector{}, false
	}
	return trafficSelector{
		selectorType: left.selectorType,
		ipProtocolID: protocol,
		startPort:    startPort,
		endPort:      endPort,
		startAddress: startAddress,
		endAddress:   endAddress,
	}, true
}

func intersectTrafficSelectorPorts(left trafficSelector, right trafficSelector) (uint16, uint16, bool) {
	leftOpaque := left.startPort == ^uint16(0) && left.endPort == 0
	rightOpaque := right.startPort == ^uint16(0) && right.endPort == 0
	leftWildcard := left.startPort == 0 && left.endPort == ^uint16(0)
	rightWildcard := right.startPort == 0 && right.endPort == ^uint16(0)
	if leftOpaque || rightOpaque {
		if leftOpaque && (rightOpaque || rightWildcard) {
			return left.startPort, left.endPort, true
		}
		if rightOpaque && leftWildcard {
			return right.startPort, right.endPort, true
		}
		return 0, 0, false
	}
	startPort := max(left.startPort, right.startPort)
	endPort := min(left.endPort, right.endPort)
	return startPort, endPort, startPort <= endPort
}

func trafficSelectorContains(outer trafficSelector, inner trafficSelector) bool {
	if outer.selectorType != inner.selectorType {
		return false
	}
	if outer.ipProtocolID != 0 && outer.ipProtocolID != inner.ipProtocolID {
		return false
	}
	if bytes.Compare(outer.startAddress, inner.startAddress) > 0 || bytes.Compare(outer.endAddress, inner.endAddress) < 0 {
		return false
	}
	outerOpaque := outer.startPort == ^uint16(0) && outer.endPort == 0
	innerOpaque := inner.startPort == ^uint16(0) && inner.endPort == 0
	outerWildcard := outer.startPort == 0 && outer.endPort == ^uint16(0)
	if innerOpaque {
		return outerOpaque || outerWildcard
	}
	if outerOpaque {
		return false
	}
	return outer.startPort <= inner.startPort && outer.endPort >= inner.endPort
}

func trafficSelectorsEqual(left trafficSelector, right trafficSelector) bool {
	return left.selectorType == right.selectorType &&
		left.ipProtocolID == right.ipProtocolID &&
		left.startPort == right.startPort &&
		left.endPort == right.endPort &&
		bytes.Equal(left.startAddress, right.startAddress) &&
		bytes.Equal(left.endAddress, right.endAddress)
}

func trafficSelectorPrefixes(selector trafficSelector) []netip.Prefix {
	startAddress, _ := netip.AddrFromSlice(selector.startAddress)
	endAddress, _ := netip.AddrFromSlice(selector.endAddress)
	addressBits := startAddress.BitLen()
	var prefixes []netip.Prefix
	currentAddress := startAddress
	for {
		selectedPrefix := netip.PrefixFrom(currentAddress, addressBits)
		for prefixBits := 0; prefixBits <= addressBits; prefixBits++ {
			candidatePrefix := netip.PrefixFrom(currentAddress, prefixBits)
			if candidatePrefix.Masked().Addr() == currentAddress && lastAddressInPrefix(candidatePrefix).Compare(endAddress) <= 0 {
				selectedPrefix = candidatePrefix
				break
			}
		}
		prefixes = append(prefixes, selectedPrefix)
		selectedEnd := lastAddressInPrefix(selectedPrefix)
		if selectedEnd == endAddress {
			return prefixes
		}
		currentAddress = selectedEnd.Next()
	}
}

func normalizeIPPrefix(prefix netip.Prefix) (netip.Prefix, error) {
	if !prefix.IsValid() {
		return netip.Prefix{}, E.New("invalid IP prefix")
	}
	if prefix.Addr().Is4In6() {
		if prefix.Bits() < 96 {
			return netip.Prefix{}, E.New("IPv4-mapped prefix contains non-IPv4 addresses")
		}
		return netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96), nil
	}
	return prefix, nil
}

func lastAddressInPrefix(prefix netip.Prefix) netip.Addr {
	maskedPrefix := prefix.Masked()
	addressData := maskedPrefix.Addr().AsSlice()
	for bitIndex := maskedPrefix.Bits(); bitIndex < len(addressData)*8; bitIndex++ {
		addressData[bitIndex/8] |= 1 << uint(7-bitIndex%8)
	}
	address, _ := netip.AddrFromSlice(addressData)
	return address
}
