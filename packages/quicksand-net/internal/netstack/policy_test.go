package netstack

import (
	"net/netip"
	"testing"
)

func boolPtr(v bool) *bool { return &v }

func TestMatchDomain(t *testing.T) {
	cases := []struct {
		pattern string
		host    string
		want    bool
	}{
		{"example.com", "example.com", true},
		{"EXAMPLE.COM.", "example.com", true},
		{"example.com", "sub.example.com", false},
		{"*.example.com", "api.example.com", true},
		{"*.example.com", "a.b.example.com", true},
		{"*.example.com", "example.com", false},
		{"*.example.com", "notexample.com", false},
		{"*", "anything.org", true},
		{"", "example.com", false},
	}
	for _, tc := range cases {
		if got := MatchDomain(tc.pattern, tc.host); got != tc.want {
			t.Errorf("MatchDomain(%q, %q) = %v, want %v", tc.pattern, tc.host, got, tc.want)
		}
	}
}

func TestIsPrivateAddr(t *testing.T) {
	private := []string{
		"127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1",
		"169.254.169.254", "100.64.0.1", "198.18.0.1", "0.0.0.0",
		"::1", "fc00::1", "fe80::1", "::ffff:127.0.0.1", "::ffff:169.254.169.254",
	}
	for _, s := range private {
		addr := netip.MustParseAddr(s)
		if !IsPrivateAddr(addr) {
			t.Errorf("IsPrivateAddr(%s) = false, want true", s)
		}
	}

	public := []string{"1.1.1.1", "8.8.8.8", "93.184.216.34", "2606:4700:4700::1111"}
	for _, s := range public {
		addr := netip.MustParseAddr(s)
		if IsPrivateAddr(addr) {
			t.Errorf("IsPrivateAddr(%s) = true, want false", s)
		}
	}
}

func TestPolicyAllowlistAndPortScoping(t *testing.T) {
	pe, err := NewPolicyEngine(PolicyConfig{
		DefaultEgress: "deny",
		Egress: []EgressRule{
			{Domains: []string{"api.github.com", "*.pypi.org"}, Ports: []int{443}, Protocol: "tcp", Action: "allow"},
			{CIDRs: []string{"1.1.1.1"}, Ports: []int{443}, Protocol: "tcp", Action: "allow"},
		},
	})
	if err != nil {
		t.Fatalf("NewPolicyEngine: %v", err)
	}

	if !pe.EvaluateDNS("api.github.com").Allowed {
		t.Error("expected DNS allowed for api.github.com")
	}
	if !pe.EvaluateDNS("files.pypi.org").Allowed {
		t.Error("expected DNS allowed for files.pypi.org")
	}
	if pe.EvaluateDNS("evil.com").Allowed {
		t.Error("expected DNS denied for evil.com")
	}

	if !pe.EvaluateDomain("api.github.com", "tcp", 443).Allowed {
		t.Error("expected tcp/443 allowed for api.github.com")
	}
	if pe.EvaluateDomain("api.github.com", "tcp", 80).Allowed {
		t.Error("expected tcp/80 denied for api.github.com")
	}
	if pe.EvaluateDomain("api.github.com", "udp", 443).Allowed {
		t.Error("expected udp/443 denied for api.github.com")
	}

	if !pe.EvaluateIP(netip.MustParseAddr("1.1.1.1"), "tcp", 443).Allowed {
		t.Error("expected 1.1.1.1:443 allowed")
	}
	if pe.EvaluateIP(netip.MustParseAddr("8.8.8.8"), "tcp", 443).Allowed {
		t.Error("expected 8.8.8.8:443 denied")
	}
}

func TestPolicyBlockPrivateAndExplicitCIDR(t *testing.T) {
	pe, err := NewPolicyEngine(PolicyConfig{
		DefaultEgress: "allow",
		BlockPrivate:  boolPtr(true),
		Egress: []EgressRule{
			{Domains: []string{"*.evil.com"}, Action: "deny"},
			{CIDRs: []string{"10.20.30.40/32"}, Ports: []int{8443}, Action: "allow"},
		},
	})
	if err != nil {
		t.Fatalf("NewPolicyEngine: %v", err)
	}

	// Default allow permits public IPs, blocks IMDS/loopback.
	if !pe.EvaluateIP(netip.MustParseAddr("93.184.216.34"), "tcp", 443).Allowed {
		t.Error("expected public IP allowed in default-allow mode")
	}
	if pe.EvaluateIP(netip.MustParseAddr("169.254.169.254"), "tcp", 80).Allowed {
		t.Error("expected IMDS blocked when block_private=true")
	}
	if pe.EvaluateIP(netip.MustParseAddr("127.0.0.1"), "tcp", 8080).Allowed {
		t.Error("expected loopback blocked when block_private=true")
	}

	// Explicit private CIDR allow rule works for that exact endpoint.
	if !pe.EvaluateIP(netip.MustParseAddr("10.20.30.40"), "tcp", 8443).Allowed {
		t.Error("expected explicit private CIDR rule allowed")
	}
	if pe.EvaluateIP(netip.MustParseAddr("10.20.30.40"), "tcp", 80).Allowed {
		t.Error("expected non-matching port on private IP denied")
	}

	// Post-DNS resolution always blocks private/IMDS when block_private=true (defeats DNS rebinding).
	if pe.EvaluateResolvedIP(netip.MustParseAddr("127.0.0.1"), "tcp", 443).Allowed {
		t.Error("expected resolved loopback IP blocked")
	}
	if pe.EvaluateResolvedIP(netip.MustParseAddr("169.254.169.254"), "tcp", 80).Allowed {
		t.Error("expected resolved IMDS IP blocked")
	}

	// Domain deny rule blocks DNS and connections.
	if pe.EvaluateDNS("sub.evil.com").Allowed {
		t.Error("expected sub.evil.com denied at DNS")
	}
}

func TestPolicyHotUpdate(t *testing.T) {
	pe, err := NewPolicyEngine(PolicyConfig{DefaultEgress: "deny"})
	if err != nil {
		t.Fatalf("NewPolicyEngine: %v", err)
	}
	if pe.EvaluateDomain("example.com", "tcp", 443).Allowed {
		t.Fatal("expected initial deny")
	}
	err = pe.Update(PolicyConfig{
		DefaultEgress: "deny",
		Egress:        []EgressRule{{Domains: []string{"example.com"}, Action: "allow"}},
	})
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if !pe.EvaluateDomain("example.com", "tcp", 443).Allowed {
		t.Fatal("expected allow after hot update")
	}
}
