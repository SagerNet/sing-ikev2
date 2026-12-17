package ikev2

import (
	"net/netip"
	"slices"

	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
)

type addressRange struct {
	start netip.Addr
	end   netip.Addr
}

func outboundIPAddresses(packet []byte) (netip.Addr, netip.Addr) {
	if header.IPPacketLength(packet) != len(packet) {
		return netip.Addr{}, netip.Addr{}
	}
	return header.IPAddresses(packet)
}

func compileTrafficSelectors(selectors []trafficSelector) []addressRange {
	return common.Map(common.Filter(selectors, func(selector trafficSelector) bool {
		return selector.ipProtocolID == 0 && selector.startPort == 0 && selector.endPort == ^uint16(0)
	}), func(selector trafficSelector) addressRange {
		start, _ := netip.AddrFromSlice(selector.startAddress)
		end, _ := netip.AddrFromSlice(selector.endAddress)
		return addressRange{start: start, end: end}
	})
}

func addressRangesContain(ranges []addressRange, address netip.Addr) bool {
	return slices.ContainsFunc(ranges, func(candidate addressRange) bool {
		return candidate.start.BitLen() == address.BitLen() && candidate.start.Compare(address) <= 0 && address.Compare(candidate.end) <= 0
	})
}

func validateInnerIPPacket(packet []byte, sourceRanges []addressRange, destinationRanges []addressRange) error {
	source, destination := header.IPAddresses(packet)
	if !addressRangesContain(sourceRanges, source) {
		return E.New("inner packet source is outside negotiated traffic selectors: ", source)
	}
	if !addressRangesContain(destinationRanges, destination) {
		return E.New("inner packet destination is outside negotiated traffic selectors: ", destination)
	}
	return nil
}
