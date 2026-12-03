package netstack

import (
	"errors"
	"fmt"
	"net/netip"
	"testing"
	"time"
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

