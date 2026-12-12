package ikev2

import (
	"encoding/binary"
	"net/netip"
	"slices"

	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
)

type addressRange struct {
	start netip.Addr
	end   netip.Addr
}

func innerIPPacketLength(packet []byte) (int, error) {
	if len(packet) == 0 {
		return 0, E.New("empty inner IP packet")
	}
	switch packet[0] >> 4 {
	case 4:
		if len(packet) < 20 {
			return 0, E.New("truncated inner IPv4 packet: ", len(packet), " bytes")
		}
		headerLength := int(packet[0]&0x0f) * 4
		if headerLength < 20 || headerLength > len(packet) {
			return 0, E.New("invalid inner IPv4 header length: ", headerLength)
		}
		packetLength := int(binary.BigEndian.Uint16(packet[2:4]))
		if packetLength < headerLength || packetLength > len(packet) {
			return 0, E.New("inner IPv4 packet length mismatch: declared ", packetLength, ", received ", len(packet))
		}
		return packetLength, nil
	case 6:
		if len(packet) < 40 {
			return 0, E.New("truncated inner IPv6 packet: ", len(packet), " bytes")
		}
		packetLength := 40 + int(binary.BigEndian.Uint16(packet[4:6]))
		if packetLength > len(packet) {
			return 0, E.New("inner IPv6 packet length mismatch: declared ", packetLength, ", received ", len(packet))
		}
		return packetLength, nil
	default:
		return 0, E.New("unknown inner IP version: ", packet[0]>>4)
	}
}

func ipPacketAddresses(packet []byte) (netip.Addr, netip.Addr) {
	if packet[0]>>4 == 4 {
		return netip.AddrFrom4([4]byte(packet[12:16])), netip.AddrFrom4([4]byte(packet[16:20]))
	}
	return netip.AddrFrom16([16]byte(packet[8:24])), netip.AddrFrom16([16]byte(packet[24:40]))
}

func sourceAndDestinationFromIPPacket(packet []byte) (netip.Addr, netip.Addr, error) {
	packetLength, err := innerIPPacketLength(packet)
	if err != nil {
		return netip.Addr{}, netip.Addr{}, err
	}
	if packetLength != len(packet) {
		return netip.Addr{}, netip.Addr{}, E.New("inner IP packet length mismatch: declared ", packetLength, ", received ", len(packet))
	}
	source, destination := ipPacketAddresses(packet)
	return source, destination, nil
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
	source, destination := ipPacketAddresses(packet)
	if !addressRangesContain(sourceRanges, source) {
		return E.New("inner packet source is outside negotiated traffic selectors: ", source)
	}
	if !addressRangesContain(destinationRanges, destination) {
		return E.New("inner packet destination is outside negotiated traffic selectors: ", destination)
	}
	return nil
}
