package ikev2

import (
	"net/netip"
	"sync"

	E "github.com/sagernet/sing/common/exceptions"
)

type serverPoolRange struct {
	start      netip.Addr
	end        netip.Addr
	next       netip.Addr
	prefixBits int
}

type serverAddressPool struct {
	access   sync.RWMutex
	ranges   []serverPoolRange
	reserved map[netip.Addr]struct{}
	routes   map[netip.Addr]OutboundQueue
}

func newServerAddressPool(prefixes []netip.Prefix, reservedAddresses []netip.Prefix) (*serverAddressPool, error) {
	if len(prefixes) == 0 {
		return nil, E.New("ServerOptions.AddressPools must not be empty")
	}
	pool := &serverAddressPool{
		reserved: make(map[netip.Addr]struct{}),
		routes:   make(map[netip.Addr]OutboundQueue),
	}
	for addressIndex, configured := range reservedAddresses {
		reserved, err := normalizeIPPrefix(configured)
		if err != nil {
			return nil, E.Cause(err, "validate ServerOptions.LocalAddress[", addressIndex, "]")
		}
		address := reserved.Addr()
		masked := reserved.Masked()
		if address.Is4() {
			if masked.Bits() <= 30 {
				if address == masked.Addr() {
					return nil, E.New("ServerOptions.LocalAddress[", addressIndex, "] cannot use the network address")
				}
				if address == lastAddressInPrefix(masked) {
					return nil, E.New("ServerOptions.LocalAddress[", addressIndex, "] cannot use the broadcast address")
				}
			}
		} else if masked.Bits() <= 126 && address == masked.Addr() {
			return nil, E.New("ServerOptions.LocalAddress[", addressIndex, "] cannot use the subnet-router anycast address")
		}
		pool.reserved[address] = struct{}{}
	}
	for prefixIndex, configured := range prefixes {
		prefix, err := normalizeIPPrefix(configured)
		if err != nil {
			return nil, E.Cause(err, "validate ServerOptions.AddressPools[", prefixIndex, "]")
		}
		if prefix != prefix.Masked() {
			return nil, E.New("ServerOptions.AddressPools[", prefixIndex, "] must be a masked prefix")
		}
		start := prefix.Addr()
		end := lastAddressInPrefix(prefix)
		prefixBits := 128
		if start.Is4() {
			prefixBits = 32
			if prefix.Bits() <= 30 {
				start = start.Next()
				end = end.Prev()
			}
		} else if prefix.Bits() <= 126 {
			start = start.Next()
		}
		hasUsable := false
		for candidate := start; candidate.Compare(end) <= 0; candidate = candidate.Next() {
			if _, reserved := pool.reserved[candidate]; !reserved {
				hasUsable = true
				break
			}
			if candidate == end {
				break
			}
		}
		if !hasUsable {
			return nil, E.New("ServerOptions.AddressPools[", prefixIndex, "] has no usable addresses")
		}
		pool.ranges = append(pool.ranges, serverPoolRange{start: start, end: end, next: start, prefixBits: prefixBits})
	}
	return pool, nil
}

func (p *serverAddressPool) acquire(requested requestedConfiguration) ([]netip.Prefix, error) {
	if requested.ipv4AddressCount == 0 && requested.ipv6AddressCount == 0 {
		return nil, E.New("configuration request contains no virtual address request")
	}
	p.access.Lock()
	defer p.access.Unlock()
	var addresses []netip.Prefix
	var allocationErrors []error
	for _, family := range []struct {
		ipv4      bool
		requested bool
	}{{true, requested.ipv4AddressCount > 0}, {false, requested.ipv6AddressCount > 0}} {
		if !family.requested {
			continue
		}
		prefix, err := p.allocateLocked(family.ipv4)
		if err != nil {
			allocationErrors = append(allocationErrors, err)
			continue
		}
		p.routes[prefix.Addr()] = nil
		addresses = append(addresses, prefix)
	}
	if len(addresses) == 0 {
		return nil, E.Errors(allocationErrors...)
	}
	return addresses, nil
}

func (p *serverAddressPool) allocateLocked(ipv4 bool) (netip.Prefix, error) {
	for rangeIndex := range p.ranges {
		poolRange := &p.ranges[rangeIndex]
		if poolRange.start.Is4() != ipv4 {
			continue
		}
		firstCandidate := poolRange.next
		for {
			candidate := poolRange.next
			if candidate == poolRange.end {
				poolRange.next = poolRange.start
			} else {
				poolRange.next = candidate.Next()
			}
			_, reserved := p.reserved[candidate]
			_, used := p.routes[candidate]
			if !reserved && !used {
				return netip.PrefixFrom(candidate, poolRange.prefixBits), nil
			}
			if poolRange.next == firstCandidate {
				break
			}
		}
	}
	family := "IPv6"
	if ipv4 {
		family = "IPv4"
	}
	return netip.Prefix{}, E.New("server ", family, " address pool is exhausted or unavailable")
}

func (p *serverAddressPool) activate(addresses []netip.Prefix, queue OutboundQueue) {
	p.access.Lock()
	defer p.access.Unlock()
	for _, address := range addresses {
		p.routes[address.Addr()] = queue
	}
}

func (p *serverAddressPool) release(addresses []netip.Prefix) OutboundQueue {
	p.access.Lock()
	defer p.access.Unlock()
	var queue OutboundQueue
	for _, address := range addresses {
		routeQueue := p.routes[address.Addr()]
		if routeQueue != nil {
			queue = routeQueue
		}
		delete(p.routes, address.Addr())
	}
	return queue
}

func (p *serverAddressPool) lookup(destination netip.Addr) OutboundQueue {
	p.access.RLock()
	defer p.access.RUnlock()
	return p.routes[destination.Unmap()]
}

func (p *serverAddressPool) contains(address netip.Addr) bool {
	address = address.Unmap()
	if !address.IsValid() {
		return false
	}
	if _, reserved := p.reserved[address]; reserved {
		return false
	}
	for _, poolRange := range p.ranges {
		if poolRange.start.BitLen() == address.BitLen() && poolRange.start.Compare(address) <= 0 && address.Compare(poolRange.end) <= 0 {
			return true
		}
	}
	return false
}
