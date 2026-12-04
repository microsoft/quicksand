package netstack

import (
	"errors"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestFakeIPPool(t *testing.T) {
	pool := NewFakeIPPool()

	ip1, err := pool.Allocate("Example.COM.")
	if err != nil {
		t.Fatalf("Allocate(Example.COM.): %v", err)
	}
	ip2, err := pool.Allocate("example.com")
	if err != nil {
		t.Fatalf("Allocate(example.com): %v", err)
	}
	ip3, err := pool.Allocate("other.org")
	if err != nil {
		t.Fatalf("Allocate(other.org): %v", err)
	}

	if !IsFakeIP(ip1) || !IsFakeIP(ip3) {
		t.Fatalf("allocated IPs %s, %s outside fake-IP range", ip1, ip3)
	}
	if ip1 != ip2 {
		t.Fatalf("expected deterministic allocation for same domain, got %s vs %s", ip1, ip2)
	}
	if ip1 == ip3 {
		t.Fatalf("expected distinct IPs for distinct domains, got %s", ip1)
	}
	if d, ok := pool.Lookup(ip1); !ok || d != "example.com" {
		t.Fatalf("Lookup(%s) = (%q, %v), want (example.com, true)", ip1, d, ok)
	}
	if IsFakeIP(netip.MustParseAddr("1.1.1.1")) {
		t.Fatal("1.1.1.1 should not be a fake IP")
	}
}

func TestFakeIPPoolLeaseAndActiveRefProtection(t *testing.T) {
	now := time.Unix(1000, 0)
	pool := newFakeIPPoolWithOptions(3, 70*time.Second, func() time.Time { return now })

	ip1, err := pool.Allocate("a.example")
	if err != nil {
		t.Fatalf("Allocate a: %v", err)
	}
	ip2, err := pool.Allocate("b.example")
	if err != nil {
		t.Fatalf("Allocate b: %v", err)
	}
	ip3, err := pool.Allocate("c.example")
	if err != nil {
		t.Fatalf("Allocate c: %v", err)
	}

	// All 3 leases are unexpired -> 4th domain must fail with ErrFakeIPPoolExhausted.
	if _, err := pool.Allocate("d.example"); !errors.Is(err, ErrFakeIPPoolExhausted) {
		t.Fatalf("expected ErrFakeIPPoolExhausted while leases fresh, got %v", err)
	}

	// Hold an active flow reference on ip1, then expire all leases.
	dom, release, ok := pool.Acquire(ip1)
	if !ok || dom != "a.example" {
		t.Fatalf("Acquire(ip1) = (%q, %v), want (a.example, true)", dom, ok)
	}
	now = now.Add(75 * time.Second)

	// ip1 has an active flow so it must NOT be recycled; ip2 or ip3 should be recycled instead.
	ip4, err := pool.Allocate("d.example")
	if err != nil {
		t.Fatalf("Allocate d after TTL: %v", err)
	}
	if ip4 == ip1 {
		t.Fatalf("recycled ip1 %s while it still had an active flow!", ip1)
	}
	if ip4 != ip2 && ip4 != ip3 {
		t.Fatalf("expected recycled slot ip2/ip3, got %s", ip4)
	}

	// Allocate e.example (takes the remaining idle expired slot).
	ip5, err := pool.Allocate("e.example")
	if err != nil {
		t.Fatalf("Allocate e: %v", err)
	}
	if ip5 == ip1 {
		t.Fatalf("recycled ip1 %s while active!", ip1)
	}

	// Now ip1 is active and ip4/ip5 are fresh -> f.example must fail.
	if _, err := pool.Allocate("f.example"); !errors.Is(err, ErrFakeIPPoolExhausted) {
		t.Fatalf("expected ErrFakeIPPoolExhausted, got %v", err)
	}

	// Release ip1; release refreshes the grace lease, so advancing past TTL lets it be safely recycled!
	release()
	if _, err := pool.Allocate("f.example"); !errors.Is(err, ErrFakeIPPoolExhausted) {
		t.Fatalf("expected grace lease after release to protect ip1 briefly, got %v", err)
	}
	now = now.Add(75 * time.Second)
	ip6, err := pool.Allocate("f.example")
	if err != nil {
		t.Fatalf("Allocate f after release+TTL: %v", err)
	}
	if ip6 != ip1 {
		t.Fatalf("expected ip1 (%s) to be recycled after release+TTL, got %s", ip1, ip6)
	}
	if got, ok := pool.Lookup(ip6); !ok || got != "f.example" {
		t.Fatalf("Lookup(ip6) = (%q, %v), want (f.example, true)", got, ok)
	}
	// Verify lookup for fresh mapping still works.
	for i := 0; i < 2; i++ {
		if _, err := pool.Allocate(fmt.Sprintf("%s.example", []string{"d", "e"}[i])); err != nil {
			t.Fatalf("re-allocate existing: %v", err)
		}
	}
}

func TestFakeIPPoolLookupWithTTLAndPTRBounding(t *testing.T) {
	now := time.Unix(2000, 0)
	pool := newFakeIPPoolWithOptions(2, 70*time.Second, func() time.Time { return now })

	ip1, err := pool.Allocate("a.example")
	if err != nil {
		t.Fatalf("Allocate a: %v", err)
	}
	if _, err := pool.Allocate("b.example"); err != nil {
		t.Fatalf("Allocate b: %v", err)
	}

	queryPTR := func(ip netip.Addr) (string, uint32) {
		t.Helper()
		b := ip.As4()
		ptrQName := fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa.", b[3], b[2], b[1], b[0])
		name, err := toDNSName(ptrQName)
		if err != nil {
			t.Fatalf("toDNSName(%q): %v", ptrQName, err)
		}
		q := dnsmessage.Question{Name: name, Type: dnsmessage.TypePTR, Class: dnsmessage.ClassINET}
		raw, err := buildFakeIPPTRResponse(dnsmessage.Header{ID: 7}, q, pool, ip)
		if err != nil {
			t.Fatalf("buildFakeIPPTRResponse: %v", err)
		}
		var p dnsmessage.Parser
		if _, err := p.Start(raw); err != nil {
			t.Fatalf("parse response: %v", err)
		}
		if err := p.SkipAllQuestions(); err != nil {
			t.Fatalf("skip questions: %v", err)
		}
		ans, err := p.AllAnswers()
		if err != nil || len(ans) != 1 {
			t.Fatalf("PTR answers = %d, err = %v; want 1", len(ans), err)
		}
		ptrBody, ok := ans[0].Body.(*dnsmessage.PTRResource)
		if !ok {
			t.Fatalf("expected PTRResource, got %T", ans[0].Body)
		}
		return ptrBody.PTR.String(), ans[0].Header.TTL
	}

	// Fresh allocation (remaining=70s) caps PTR TTL at FakeIPDNSTTLSeconds (60s).
	if dom, ttl := queryPTR(ip1); dom != "a.example." || ttl != FakeIPDNSTTLSeconds {
		t.Fatalf("fresh PTR = (%q, %d), want (a.example., %d)", dom, ttl, FakeIPDNSTTLSeconds)
	}

	// Near expiry (remaining=12s): PTR TTL must not exceed remaining lease.
	now = now.Add(58 * time.Second)
	if dom, ttl := queryPTR(ip1); dom != "a.example." || ttl != 12 {
		t.Fatalf("near-expiry PTR = (%q, %d), want (a.example., 12)", dom, ttl)
	}

	// Sub-second remaining (remaining=500ms): floor to TTL 0.
	now = now.Add(11*time.Second + 500*time.Millisecond)
	if dom, ttl := queryPTR(ip1); dom != "a.example." || ttl != 0 {
		t.Fatalf("sub-second PTR = (%q, %d), want (a.example., 0)", dom, ttl)
	}

	// Lease expired (remaining=-5s): PTR TTL is 0 so guest will not cache across reuse.
	now = now.Add(5*time.Second + 500*time.Millisecond)
	if dom, ttl := queryPTR(ip1); dom != "a.example." || ttl != 0 {
		t.Fatalf("expired PTR = (%q, %d), want (a.example., 0)", dom, ttl)
	}

	// Pool wraparound reassigns ip1 -> PTR immediately reflects the new domain with fresh TTL.
	ipReused, err := pool.Allocate("c.example")
	if err != nil {
		t.Fatalf("Allocate c after expiry: %v", err)
	}
	if ipReused != ip1 {
		// Depending on cursor, allocating one more wraps to ip1.
		ipReused, err = pool.Allocate("d.example")
		if err != nil {
			t.Fatalf("Allocate d after expiry: %v", err)
		}
		if ipReused != ip1 {
			t.Fatalf("expected ip1 (%s) to be reused, got %s", ip1, ipReused)
		}
		if dom, ttl := queryPTR(ip1); dom != "d.example." || ttl != FakeIPDNSTTLSeconds {
			t.Fatalf("reused PTR = (%q, %d), want (d.example., %d)", dom, ttl, FakeIPDNSTTLSeconds)
		}
	} else {
		if dom, ttl := queryPTR(ip1); dom != "c.example." || ttl != FakeIPDNSTTLSeconds {
			t.Fatalf("reused PTR = (%q, %d), want (c.example., %d)", dom, ttl, FakeIPDNSTTLSeconds)
		}
	}
}
