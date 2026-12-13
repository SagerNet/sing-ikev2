package ikev2

import (
	"net/netip"
	"slices"
	"sync"

	E "github.com/sagernet/sing/common/exceptions"

	"go4.org/netipx"
)

type serverPoolKey struct {
	username string
	ipv4     bool
}

type serverPoolRange struct {
	start netip.Addr
	end   netip.Addr
	next  netip.Addr
}

type serverIPPool struct {
	access    sync.RWMutex
	ranges    map[serverPoolKey][]serverPoolRange
	reserved  map[netip.Addr]struct{}
	allocated map[netip.Addr]struct{}
}

func newServerIPPool(prefixes []netip.Prefix, reservedAddresses []netip.Prefix, userPools map[string][]netip.Prefix) (*serverIPPool, error) {
	if len(prefixes) == 0 {
		return nil, E.New("missing address pools")
	}
	pool := &serverIPPool{
		ranges:    make(map[serverPoolKey][]serverPoolRange),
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
	var available netipx.IPSetBuilder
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
		if start.Is4() {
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
		if len(userPools) == 0 {
			pool.addRange("", start, end)
		} else {
			available.AddRange(netipx.IPRangeFrom(start, end))
		}
	}
	if len(userPools) == 0 {
		return pool, nil
	}
	for address := range pool.reserved {
		available.Remove(address)
	}
	usable, err := available.IPSet()
	if err != nil {
		return nil, err
	}
	var userPrefixes []netip.Prefix
	for username, prefixes := range userPools {
		for _, configured := range prefixes {
			prefix, err := normalizeIPPrefix(configured)
			if err != nil {
				return nil, E.Cause(err, "parse address pool ", configured, " for user ", username)
			}
			var assigned netipx.IPSetBuilder
			assigned.AddPrefix(prefix)
			assigned.Intersect(usable)
			userSet, err := assigned.IPSet()
			if err != nil {
				return nil, E.Cause(err, "address pool for user ", username)
			}
			ranges := userSet.Ranges()
			if len(ranges) == 0 {
				return nil, E.New("address pool ", prefix, " for user ", username, " has no usable addresses")
			}
			for _, r := range ranges {
				pool.addRange(username, r.From(), r.To())
			}
			userPrefixes = append(userPrefixes, prefix)
		}
	}
	slices.SortFunc(userPrefixes, netip.Prefix.Compare)
	for index, prefix := range userPrefixes {
		if index > 0 && userPrefixes[index-1].Overlaps(prefix) {
			return nil, E.New("overlapping user address pools: ", userPrefixes[index-1], " and ", prefix)
		}
		available.RemovePrefix(prefix)
	}
	shared, err := available.IPSet()
	if err != nil {
		return nil, err
	}
	for _, r := range shared.Ranges() {
		pool.addRange("", r.From(), r.To())
	}
	return pool, nil
}

func (p *serverIPPool) addRange(username string, start netip.Addr, end netip.Addr) {
	key := serverPoolKey{username: username, ipv4: start.Is4()}
	p.ranges[key] = append(p.ranges[key], serverPoolRange{start: start, end: end, next: start})
}

func (p *serverIPPool) acquire(username string, requested requestedConfiguration) ([]netip.Prefix, error) {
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
		address, err := p.allocateLocked(username, family.ipv4)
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

func (p *serverIPPool) allocateLocked(username string, ipv4 bool) (netip.Prefix, error) {
	ranges := p.ranges[serverPoolKey{username: username, ipv4: ipv4}]
	if len(ranges) == 0 {
		ranges = p.ranges[serverPoolKey{ipv4: ipv4}]
	}
	for index := range ranges {
		poolRange := &ranges[index]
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
				return netip.PrefixFrom(candidate, candidate.BitLen()), nil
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
