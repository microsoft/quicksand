package netstack

import (
	"net/netip"
	"testing"
)

func TestFakeIPPool(t *testing.T) {
	pool := NewFakeIPPool()

	ip1 := pool.Allocate("Example.COM.")
	ip2 := pool.Allocate("example.com")
	ip3 := pool.Allocate("other.org")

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
