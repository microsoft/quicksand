package netstack

import (
	"encoding/binary"
	"net/netip"
	"sync"
)

var fakeIPPrefix = netip.MustParsePrefix("198.18.0.0/15")

// FakeIPPool maps allowed domain names to synthetic IPv4 addresses in 198.18.0.0/15
// (RFC 2544 benchmarking range). This lets the egress forwarder identify the exact
// domain the guest resolved even across shared CDN IPs and IPv6-only upstreams.
type FakeIPPool struct {
	mu           sync.RWMutex
	domainToIP   map[string]netip.Addr
	ipToDomain   map[netip.Addr]string
	nextOffset   uint32
	baseIP       uint32
	maxOffsets   uint32
}

// NewFakeIPPool creates a pool allocating from 198.18.0.1 through 198.19.255.254.
func NewFakeIPPool() *FakeIPPool {
	base := binary.BigEndian.Uint32([]byte{198, 18, 0, 0})
	return &FakeIPPool{
		domainToIP: make(map[string]netip.Addr),
		ipToDomain: make(map[netip.Addr]string),
		nextOffset: 1,
		baseIP:     base,
		maxOffsets: (1 << 17) - 2, // exclude .0.0 and .255.255
	}
}

// IsFakeIP returns true if addr falls within the synthetic 198.18.0.0/15 range.
func IsFakeIP(addr netip.Addr) bool {
	return fakeIPPrefix.Contains(addr.Unmap())
}

// Allocate returns the existing synthetic IP for domain or assigns a fresh one.
func (p *FakeIPPool) Allocate(domain string) netip.Addr {
	norm := normalizeDomain(domain)

	p.mu.RLock()
	if ip, ok := p.domainToIP[norm]; ok {
		p.mu.RUnlock()
		return ip
	}
	p.mu.RUnlock()

	p.mu.Lock()
	defer p.mu.Unlock()

	if ip, ok := p.domainToIP[norm]; ok {
		return ip
	}

	var b [4]byte
	binary.BigEndian.PutUint32(b[:], p.baseIP+p.nextOffset)
	ip := netip.AddrFrom4(b)

	// If the ring wrapped around, evict the previous owner of this IP.
	if oldDomain, existed := p.ipToDomain[ip]; existed {
		delete(p.domainToIP, oldDomain)
	}

	p.nextOffset++
	if p.nextOffset > p.maxOffsets {
		p.nextOffset = 1
	}

	p.domainToIP[norm] = ip
	p.ipToDomain[ip] = norm
	return ip
}

// Lookup returns the domain associated with a synthetic IP, if any.
func (p *FakeIPPool) Lookup(ip netip.Addr) (string, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	d, ok := p.ipToDomain[ip.Unmap()]
	return d, ok
}
