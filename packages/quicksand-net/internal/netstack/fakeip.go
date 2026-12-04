package netstack

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"sync"
	"time"
)

const (
	// FakeIPDNSTTLSeconds is the DNS A-record TTL advertised to the guest.
	FakeIPDNSTTLSeconds = 60
	// defaultFakeIPLease adds a grace buffer beyond the DNS TTL before an unused
	// mapping may be recycled on pool wraparound.
	defaultFakeIPLease = 70 * time.Second
)

// ErrFakeIPPoolExhausted is returned when all synthetic IPs still have active
// flows or unexpired DNS leases and cannot be safely reassigned.
var ErrFakeIPPoolExhausted = errors.New("synthetic fake-IP pool exhausted (all leases active)")

var fakeIPPrefix = netip.MustParsePrefix("198.18.0.0/15")

type fakeIPEntry struct {
	domain     string
	expiresAt  time.Time
	activeRefs int
}

// FakeIPPool maps allowed domain names to synthetic IPv4 addresses in 198.18.0.0/15
// (RFC 2544 benchmarking range). Leases respect the advertised DNS TTL and active
// flow references so a live cached answer is never silently remapped to another host.
type FakeIPPool struct {
	mu         sync.Mutex
	domainToIP map[string]netip.Addr
	entries    map[netip.Addr]*fakeIPEntry
	nextOffset uint32
	baseIP     uint32
	maxOffsets uint32
	lease      time.Duration
	nowFn      func() time.Time
}

// NewFakeIPPool creates a pool allocating from 198.18.0.1 through 198.19.255.254.
func NewFakeIPPool() *FakeIPPool {
	return newFakeIPPoolWithOptions((1<<17)-2, defaultFakeIPLease, time.Now)
}

func newFakeIPPoolWithOptions(maxOffsets uint32, lease time.Duration, nowFn func() time.Time) *FakeIPPool {
	base := binary.BigEndian.Uint32([]byte{198, 18, 0, 0})
	return &FakeIPPool{
		domainToIP: make(map[string]netip.Addr),
		entries:    make(map[netip.Addr]*fakeIPEntry),
		nextOffset: 1,
		baseIP:     base,
		maxOffsets: maxOffsets,
		lease:      lease,
		nowFn:      nowFn,
	}
}

// IsFakeIP returns true if addr falls within the synthetic 198.18.0.0/15 range.
func IsFakeIP(addr netip.Addr) bool {
	return fakeIPPrefix.Contains(addr.Unmap())
}

// Allocate returns the existing synthetic IP for domain (extending its lease) or
// assigns a fresh/expired slot. Returns ErrFakeIPPoolExhausted if every slot is
// still pinned by an active flow or unexpired DNS lease.
func (p *FakeIPPool) Allocate(domain string) (netip.Addr, error) {
	norm := normalizeDomain(domain)

	p.mu.Lock()
	defer p.mu.Unlock()

	now := p.nowFn()
	if ip, ok := p.domainToIP[norm]; ok {
		if e, exists := p.entries[ip]; exists && e.domain == norm {
			e.expiresAt = now.Add(p.lease)
			return ip, nil
		}
		delete(p.domainToIP, norm)
	}

	for tried := uint32(0); tried < p.maxOffsets; tried++ {
		offset := p.nextOffset
		p.nextOffset++
		if p.nextOffset > p.maxOffsets {
			p.nextOffset = 1
		}

		var b [4]byte
		binary.BigEndian.PutUint32(b[:], p.baseIP+offset)
		ip := netip.AddrFrom4(b)

		existing, occupied := p.entries[ip]
		if occupied && (existing.activeRefs > 0 || now.Before(existing.expiresAt)) {
			continue
		}
		if occupied {
			delete(p.domainToIP, existing.domain)
		}

		p.domainToIP[norm] = ip
		p.entries[ip] = &fakeIPEntry{
			domain:    norm,
			expiresAt: now.Add(p.lease),
		}
		return ip, nil
	}

	return netip.Addr{}, ErrFakeIPPoolExhausted
}

// Lookup returns the domain associated with a synthetic IP, if any.
func (p *FakeIPPool) Lookup(ip netip.Addr) (string, bool) {
	domain, _, ok := p.LookupWithTTL(ip)
	return domain, ok
}

// LookupWithTTL returns the domain associated with a synthetic IP together with
// a DNS TTL capped at the mapping's remaining lease lifetime (and
// FakeIPDNSTTLSeconds), or 0 once the lease has elapsed, so cached PTR answers
// never outlive the mapping's protection against pool wraparound reuse.
func (p *FakeIPPool) LookupWithTTL(ip netip.Addr) (string, uint32, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	e, ok := p.entries[ip.Unmap()]
	if !ok {
		return "", 0, false
	}
	remaining := e.expiresAt.Sub(p.nowFn())
	if remaining <= 0 {
		return e.domain, 0, true
	}
	secs := uint64(remaining / time.Second)
	if secs > FakeIPDNSTTLSeconds {
		secs = FakeIPDNSTTLSeconds
	}
	return e.domain, uint32(secs), true
}

// Acquire pins a synthetic IP mapping for the duration of an active flow so it
// cannot be recycled while the flow is alive. Call release() when the flow ends.
func (p *FakeIPPool) Acquire(ip netip.Addr) (string, func(), bool) {
	key := ip.Unmap()
	p.mu.Lock()
	e, ok := p.entries[key]
	if !ok {
		p.mu.Unlock()
		return "", nil, false
	}
	e.activeRefs++
	domain := e.domain
	p.mu.Unlock()

	var once sync.Once
	release := func() {
		once.Do(func() {
			p.mu.Lock()
			if cur, exists := p.entries[key]; exists && cur == e {
				if cur.activeRefs > 0 {
					cur.activeRefs--
				}
				now := p.nowFn()
				if until := now.Add(p.lease); until.After(cur.expiresAt) {
					cur.expiresAt = until
				}
			}
			p.mu.Unlock()
		})
	}
	return domain, release, true
}
