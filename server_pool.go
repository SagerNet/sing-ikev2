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

type serverIPPool struct {
	access    sync.RWMutex
	ranges    []serverPoolRange
	reserved  map[netip.Addr]struct{}
	allocated map[netip.Addr]struct{}
}

func newServerIPPool(prefixes []netip.Prefix, reservedAddresses []netip.Prefix) (*serverIPPool, error) {
	if len(prefixes) == 0 {
		return nil, E.New("missing address pools")
	}
	pool := &serverIPPool{
		reserved:  make(map[netip.Addr]struct{}),
		allocated: make(map[netip.Addr]struct{}),
	}
	for _, configured := range reservedAddresses {
		reserved, err := normalizeIPPrefix(configured)
		if err != nil {
			return nil, E.Cause(err, "parse local address ", configured)
		}
		address := reserved.Addr()
		masked := reserved.Masked()
		if address.Is4() {
			if masked.Bits() <= 30 {
				if address == masked.Addr() {
					return nil, E.New("local address ", configured, " is the network address")
				}
				if address == lastAddressInPrefix(masked) {
					return nil, E.New("local address ", configured, " is the broadcast address")
				}
			}
		} else if masked.Bits() <= 126 && address == masked.Addr() {
			return nil, E.New("local address ", configured, " is the subnet-router anycast address")
		}
		pool.reserved[address] = struct{}{}
	}
	for _, configured := range prefixes {
		prefix, err := normalizeIPPrefix(configured)
		if err != nil {
			return nil, E.Cause(err, "parse address pool ", configured)
		}
		if prefix != prefix.Masked() {
			return nil, E.New("address pool ", configured, " is not a masked prefix")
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
		usable := false
		for candidate := start; ; candidate = candidate.Next() {
			if _, reserved := pool.reserved[candidate]; !reserved {
				usable = true
				break
			}
			if candidate == end {
				break
			}
		}
		if !usable {
			return nil, E.New("address pool ", configured, " has no usable addresses")
		}
		pool.ranges = append(pool.ranges, serverPoolRange{start: start, end: end, next: start, prefixBits: prefixBits})
	}
	return pool, nil
}

func (p *serverIPPool) acquire(requested requestedConfiguration) ([]netip.Prefix, error) {
	if !requested.ipv4Address && !requested.ipv6Address {
		return nil, E.New("configuration request contains no address request")
	}
	p.access.Lock()
	defer p.access.Unlock()
	var (
		addresses        []netip.Prefix
		allocationErrors []error
	)
	for _, family := range []struct {
		ipv4      bool
		requested bool
	}{{true, requested.ipv4Address}, {false, requested.ipv6Address}} {
		if !family.requested {
			continue
		}
		address, err := p.allocateLocked(family.ipv4)
		if err != nil {
			allocationErrors = append(allocationErrors, err)
			continue
		}
		p.allocated[address.Addr()] = struct{}{}
		addresses = append(addresses, address)
	}
	if len(addresses) == 0 {
		return nil, E.Errors(allocationErrors...)
	}
	return addresses, nil
}

func (p *serverIPPool) allocateLocked(ipv4 bool) (netip.Prefix, error) {
	for index := range p.ranges {
		poolRange := &p.ranges[index]
		if poolRange.start.Is4() != ipv4 {
			continue
		}
		first := poolRange.next
		for {
			candidate := poolRange.next
			if candidate == poolRange.end {
				poolRange.next = poolRange.start
			} else {
				poolRange.next = candidate.Next()
			}
			_, reserved := p.reserved[candidate]
			_, allocated := p.allocated[candidate]
			if !reserved && !allocated {
				return netip.PrefixFrom(candidate, poolRange.prefixBits), nil
			}
			if poolRange.next == first {
				break
			}
		}
	}
	if ipv4 {
		return netip.Prefix{}, E.New("IPv4 address pool is exhausted or unavailable")
	}
	return netip.Prefix{}, E.New("IPv6 address pool is exhausted or unavailable")
}

func (p *serverIPPool) release(addresses []netip.Prefix) {
	p.access.Lock()
	defer p.access.Unlock()
	for _, address := range addresses {
		delete(p.allocated, address.Addr())
	}
}

func (p *serverIPPool) contains(address netip.Addr) bool {
	p.access.RLock()
	defer p.access.RUnlock()
	_, allocated := p.allocated[address.Unmap()]
	return allocated
}
