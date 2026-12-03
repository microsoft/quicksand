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
		"169.254.169.254", "168.63.129.16", // AWS/Azure IMDS + Azure WireServer
		"100.64.0.1", "198.18.0.1", "0.0.0.0",
		"192.0.2.1", "198.51.100.1", "203.0.113.1", "192.88.99.1",
		"224.0.0.1", "240.0.0.1", "255.255.255.255",
		"::1", "::", "fc00::1", "fe80::1", "fec0::1", "100::1", "2001:db8::1", "ff02::1",
		"::ffff:127.0.0.1", "::ffff:169.254.169.254", "::ffff:168.63.129.16",
		"64:ff9b::169.254.169.254", "64:ff9b::127.0.0.1", "64:ff9b:1::10.0.0.1",
		"2002:7f00:0001::1", "2001:0000:4136:e378:8000:63bf:3fff:fdd2",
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
	if pe.EvaluateResolvedIP(netip.MustParseAddr("127.0.0.1"), "tcp", 443, -1).Allowed {
		t.Error("expected resolved loopback IP blocked")
	}
	if pe.EvaluateResolvedIP(netip.MustParseAddr("169.254.169.254"), "tcp", 80, -1).Allowed {
		t.Error("expected resolved IMDS IP blocked")
	}

	// Domain deny rule blocks DNS and connections.
	if pe.EvaluateDNS("sub.evil.com").Allowed {
		t.Error("expected sub.evil.com denied at DNS")
	}
}

func TestPolicySelectorlessRuleAndBroadCIDRBlockPrivate(t *testing.T) {
	// Selectorless rules must fail closed instead of matching everything.
	if _, err := NewPolicyEngine(PolicyConfig{
		DefaultEgress: "deny",
		Egress:        []EgressRule{{Ports: []int{443}, Action: "allow"}},
	}); err == nil {
		t.Fatal("expected selectorless rule to be rejected")
	}

	// 0.0.0.0/0 and ::/0 must NOT bypass block_private=true.
	pe, err := NewPolicyEngine(PolicyConfig{
		DefaultEgress: "deny",
		BlockPrivate:  boolPtr(true),
		Egress: []EgressRule{
			{CIDRs: []string{"0.0.0.0/0", "::/0"}, Ports: []int{80, 443}, Action: "allow"},
			// IPv4-mapped IPv6 CIDR normalizes to IPv4 and specifically allows 10.20.30.40.
			{CIDRs: []string{"::ffff:10.20.30.40/128"}, Ports: []int{8443}, Action: "allow"},
		},
	})
	if err != nil {
		t.Fatalf("NewPolicyEngine: %v", err)
	}
	if !pe.EvaluateIP(netip.MustParseAddr("1.1.1.1"), "tcp", 443).Allowed {
		t.Error("expected public IP allowed by 0.0.0.0/0")
	}
	if pe.EvaluateIP(netip.MustParseAddr("169.254.169.254"), "tcp", 80).Allowed {
		t.Error("0.0.0.0/0 must NOT bypass block_private for IMDS")
	}
	if pe.EvaluateIP(netip.MustParseAddr("168.63.129.16"), "tcp", 80).Allowed {
		t.Error("0.0.0.0/0 must NOT bypass block_private for Azure WireServer")
	}
	if pe.EvaluateIP(netip.MustParseAddr("::1"), "tcp", 443).Allowed {
		t.Error("::/0 must NOT bypass block_private for ::1")
	}
	if !pe.EvaluateIP(netip.MustParseAddr("10.20.30.40"), "tcp", 8443).Allowed {
		t.Error("expected normalized IPv4-mapped IPv6 private CIDR allow to match 10.20.30.40:8443")
	}
}

func TestPolicyResolvedIPRulePrecedence(t *testing.T) {
	// Rule 0: deny 93.184.216.0/24
	// Rule 1: allow example.com
	// Rule 2: deny 1.2.3.4/32
	pe, err := NewPolicyEngine(PolicyConfig{
		DefaultEgress: "deny",
		Egress: []EgressRule{
			{CIDRs: []string{"93.184.216.0/24"}, Action: "deny"},
			{Domains: []string{"example.com"}, Ports: []int{443}, Action: "allow"},
			{CIDRs: []string{"1.2.3.4/32"}, Action: "deny"},
		},
	})
	if err != nil {
		t.Fatalf("NewPolicyEngine: %v", err)
	}
	domDec := pe.EvaluateDomain("example.com", "tcp", 443)
	if !domDec.Allowed || domDec.RuleIndex != 1 {
		t.Fatalf("EvaluateDomain = %+v, want Allowed with RuleIndex=1", domDec)
	}
	// Earlier CIDR deny (rule 0) must override later domain allow (rule 1).
	if pe.EvaluateResolvedIP(netip.MustParseAddr("93.184.216.34"), "tcp", 443, domDec.RuleIndex).Allowed {
		t.Error("earlier CIDR deny rule 0 must take precedence over domain allow rule 1")
	}
	// Earlier domain allow (rule 1) must win over later CIDR deny (rule 2).
	if !pe.EvaluateResolvedIP(netip.MustParseAddr("1.2.3.4"), "tcp", 443, domDec.RuleIndex).Allowed {
		t.Error("earlier domain allow rule 1 must take precedence over later CIDR deny rule 2")
	}
}

func TestPolicyAuditRingPreservesDenyUnderAllowFlood(t *testing.T) {
	pe, err := NewPolicyEngine(PolicyConfig{DefaultEgress: "deny"})
	if err != nil {
		t.Fatalf("NewPolicyEngine: %v", err)
	}
	pe.RecordEvent(NetworkEvent{Direction: "egress", Allowed: false, Target: "blocked.example", Reason: "default_deny"})
	for i := 0; i < 600; i++ {
		pe.RecordEvent(NetworkEvent{Direction: "egress", Allowed: true, Target: "allowed.example"})
	}
	events := pe.Events()
	foundDeny := false
	for _, ev := range events {
		if !ev.Allowed && ev.Target == "blocked.example" {
			foundDeny = true
			break
		}
	}
	if !foundDeny {
		t.Fatal("deny audit event was evicted by allow flood")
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

func TestPolicyCIDROrderInSingleRuleAndNonASCIIDomain(t *testing.T) {
	// CIDR order within a single allow rule must not change block_private outcomes.
	for _, cidrs := range [][]string{
		{"0.0.0.0/0", "10.20.30.40/32"},
		{"10.20.30.40/32", "0.0.0.0/0"},
	} {
		pe, err := NewPolicyEngine(PolicyConfig{
			DefaultEgress: "deny",
			BlockPrivate:  boolPtr(true),
			Egress:        []EgressRule{{CIDRs: cidrs, Ports: []int{443}, Action: "allow"}},
		})
		if err != nil {
			t.Fatalf("NewPolicyEngine(%v): %v", cidrs, err)
		}
		if !pe.EvaluateIP(netip.MustParseAddr("10.20.30.40"), "tcp", 443).Allowed {
			t.Errorf("cidrs=%v: expected 10.20.30.40:443 to be allowed", cidrs)
		}
		if pe.EvaluateIP(netip.MustParseAddr("10.20.30.41"), "tcp", 443).Allowed {
			t.Errorf("cidrs=%v: expected 10.20.30.41:443 to remain blocked", cidrs)
		}
		if !pe.EvaluateIP(netip.MustParseAddr("93.184.216.34"), "tcp", 443).Allowed {
			t.Errorf("cidrs=%v: expected public IP 93.184.216.34:443 to be allowed", cidrs)
		}
	}

	// Raw non-ASCII domain selectors must fail closed (must use IDNA A-labels).
	if _, err := NewPolicyEngine(PolicyConfig{
		DefaultEgress: "deny",
		Egress:        []EgressRule{{Domains: []string{"bücher.example"}, Action: "allow"}},
	}); err == nil {
		t.Fatal("expected non-ASCII domain selector to be rejected")
	}
	// Invalid ASCII domain labels must also fail closed.
	for _, bad := range []string{"a..b.example", "-bad.example", "bad-.example", "bad:80.example"} {
		if _, err := NewPolicyEngine(PolicyConfig{
			DefaultEgress: "deny",
			Egress:        []EgressRule{{Domains: []string{bad}, Action: "allow"}},
		}); err == nil {
			t.Errorf("expected invalid ASCII domain %q to be rejected", bad)
		}
	}
}

func TestPolicyEvaluateDNSEffectiveCoverageAndTransitionPrefixes(t *testing.T) {
	// 1. Completely shadowed allow rule must NOT authorize DNS lookup.
	peShadow, err := NewPolicyEngine(PolicyConfig{
		DefaultEgress: "deny",
		Egress: []EgressRule{
			{Domains: []string{"shadow.example"}, Ports: []int{443}, Protocol: "tcp", Action: "deny"},
			{Domains: []string{"shadow.example"}, Ports: []int{443}, Protocol: "tcp", Action: "allow"},
			// Split tcp + udp unconditional denies shadow a later wildcard-port allow.
			{Domains: []string{"split.example"}, Protocol: "tcp", Action: "deny"},
			{Domains: []string{"split.example"}, Protocol: "udp", Action: "deny"},
			{Domains: []string{"split.example"}, Action: "allow"},
			// Partial deny leaves port 80 open -> DNS must still be allowed.
			{Domains: []string{"partial.example"}, Ports: []int{443}, Protocol: "tcp", Action: "deny"},
			{Domains: []string{"partial.example"}, Ports: []int{80, 443}, Protocol: "tcp", Action: "allow"},
			// Protocol-distinct deny (tcp:443) leaves udp:443 open -> DNS allowed.
			{Domains: []string{"proto.example"}, Ports: []int{443}, Protocol: "tcp", Action: "deny"},
			{Domains: []string{"proto.example"}, Ports: []int{443}, Protocol: "udp", Action: "allow"},
		},
	})
	if err != nil {
		t.Fatalf("NewPolicyEngine shadow: %v", err)
	}
	if peShadow.EvaluateDNS("shadow.example").Allowed {
		t.Error("expected completely shadowed allow (tcp:443) to deny DNS")
	}
	if peShadow.EvaluateDNS("split.example").Allowed {
		t.Error("expected tcp+udp shadowed allow to deny DNS")
	}
	if !peShadow.EvaluateDNS("partial.example").Allowed {
		t.Error("expected partially surviving allow (tcp:80) to allow DNS")
	}
	if !peShadow.EvaluateDNS("proto.example").Allowed {
		t.Error("expected protocol-distinct allow (udp:443) to allow DNS")
	}

	// Under default_egress="allow", split tcp + udp denies must still deny DNS.
	peDefaultAllow, err := NewPolicyEngine(PolicyConfig{
		DefaultEgress: "allow",
		Egress: []EgressRule{
			{Domains: []string{"blocked-both.example"}, Protocol: "tcp", Action: "deny"},
			{Domains: []string{"blocked-both.example"}, Protocol: "udp", Action: "deny"},
		},
	})
	if err != nil {
		t.Fatalf("NewPolicyEngine default-allow: %v", err)
	}
	if peDefaultAllow.EvaluateDNS("blocked-both.example").Allowed {
		t.Error("expected split tcp+udp denies to block DNS even under default_egress=allow")
	}

	// 2. IPv6 transition prefixes classify by embedded IPv4 and never disable block_private
	// when broadly allowed (e.g. 64:ff9b::/96 on a DNS64/NAT64 host).
	if IsPrivateAddr(netip.MustParseAddr("64:ff9b::93.184.216.34")) {
		t.Error("NAT64 embedding public 93.184.216.34 should not be classified private")
	}
	if !IsPrivateAddr(netip.MustParseAddr("64:ff9b::169.254.169.254")) {
		t.Error("NAT64 embedding IMDS 169.254.169.254 must be classified private")
	}
	if IsPrivateAddr(netip.MustParseAddr("2002:0101:0101::1")) {
		t.Error("6to4 embedding public 1.1.1.1 should not be classified private")
	}
	if !IsPrivateAddr(netip.MustParseAddr("2002:a9fe:a9fe::1")) {
		t.Error("6to4 embedding IMDS 169.254.169.254 must be classified private")
	}

	peTrans, err := NewPolicyEngine(PolicyConfig{
		DefaultEgress: "deny",
		BlockPrivate:  boolPtr(true),
		Egress: []EgressRule{
			{CIDRs: []string{"64:ff9b::/96", "2002::/16", "2001::/32"}, Ports: []int{80, 443}, Action: "allow"},
			{CIDRs: []string{"64:ff9b::10.0.0.0/104"}, Ports: []int{8443}, Action: "allow"},
		},
	})
	if err != nil {
		t.Fatalf("NewPolicyEngine transition: %v", err)
	}
	if !peTrans.EvaluateIP(netip.MustParseAddr("64:ff9b::93.184.216.34"), "tcp", 443).Allowed {
		t.Error("expected NAT64 public IPv4 target to be allowed by 64:ff9b::/96")
	}
	if peTrans.EvaluateIP(netip.MustParseAddr("64:ff9b::169.254.169.254"), "tcp", 80).Allowed {
		t.Error("64:ff9b::/96 allow must NOT bypass block_private for embedded IMDS 169.254.169.254")
	}
	if peTrans.EvaluateIP(netip.MustParseAddr("64:ff9b::10.0.0.1"), "tcp", 443).Allowed {
		t.Error("64:ff9b::/96 allow must NOT bypass block_private for embedded RFC1918 10.0.0.1")
	}
	if peTrans.EvaluateIP(netip.MustParseAddr("2002:a9fe:a9fe::1"), "tcp", 80).Allowed {
		t.Error("2002::/16 allow must NOT bypass block_private for embedded IMDS")
	}
	if peTrans.EvaluateIP(netip.MustParseAddr("2001:0000:4136:e378:8000:63bf:3fff:fdd2"), "tcp", 443).Allowed {
		t.Error("2001::/32 allow must NOT bypass block_private for Teredo private/TEST-NET client")
	}
	if !peTrans.EvaluateIP(netip.MustParseAddr("64:ff9b::10.0.0.1"), "tcp", 8443).Allowed {
		t.Error("expected explicit private-scoped NAT64 sub-prefix 64:ff9b::10.0.0.0/104 to allow 64:ff9b::10.0.0.1:8443")
	}
}
