package netstack

import (
	"errors"
	"net"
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

func TestPolicyPublicTargetAndExplicitCIDR(t *testing.T) {
	pe, err := NewPolicyEngine(PolicyConfig{
		Egress: []EgressRule{
			{Domains: []string{"*.evil.com"}, Action: "deny"},
			{CIDRs: []string{"10.20.30.40/32"}, Ports: []int{8443}, Action: "allow"},
			{CIDRs: []string{"public"}, Action: "allow"},
		},
	})
	if err != nil {
		t.Fatalf("NewPolicyEngine: %v", err)
	}

	// PUBLIC target permits public IPs, blocks IMDS/LAN/loopback.
	if !pe.EvaluateIP(netip.MustParseAddr("93.184.216.34"), "tcp", 443).Allowed {
		t.Error("expected public IP allowed by PUBLIC target")
	}
	if pe.EvaluateIP(netip.MustParseAddr("169.254.169.254"), "tcp", 80).Allowed {
		t.Error("expected IMDS blocked under PUBLIC target")
	}
	if pe.EvaluateIP(netip.MustParseAddr("127.0.0.1"), "tcp", 8080).Allowed {
		t.Error("expected loopback blocked under PUBLIC target")
	}
	if pe.EvaluateIP(netip.MustParseAddr("10.0.0.1"), "tcp", 80).Allowed {
		t.Error("expected LAN IP blocked under PUBLIC-only target")
	}

	// Explicit private CIDR allow rule works for that exact endpoint.
	if !pe.EvaluateIP(netip.MustParseAddr("10.20.30.40"), "tcp", 8443).Allowed {
		t.Error("expected explicit private CIDR rule allowed")
	}
	if pe.EvaluateIP(netip.MustParseAddr("10.20.30.40"), "tcp", 80).Allowed {
		t.Error("expected non-matching port on private IP denied")
	}

	// Post-DNS resolution always blocks private/IMDS/loopback (defeats DNS rebinding).
	if pe.EvaluateDomainAndIP("example.com", netip.MustParseAddr("127.0.0.1"), "tcp", 443).Allowed {
		t.Error("expected resolved loopback IP blocked")
	}
	if pe.EvaluateDomainAndIP("example.com", netip.MustParseAddr("169.254.169.254"), "tcp", 80).Allowed {
		t.Error("expected resolved IMDS IP blocked")
	}

	// Domain deny rule blocks DNS and connections, and forces L7 inspection on later PUBLIC target.
	if pe.EvaluateDNS("sub.evil.com").Allowed {
		t.Error("expected sub.evil.com denied at DNS")
	}
	if pe.EvaluateIP(netip.MustParseAddr("93.184.216.34"), "tcp", 443).UninspectedCIDRAllow {
		t.Error("expected earlier domain deny to keep UninspectedCIDRAllow=false on later PUBLIC allow")
	}
}

func TestPolicySelectorlessRuleAndBroadCIDRBlockPrivate(t *testing.T) {
	// Selectorless rules must fail closed instead of matching everything.
	if _, err := NewPolicyEngine(PolicyConfig{
		Egress: []EgressRule{{Ports: []int{443}, Action: "allow"}},
	}); err == nil {
		t.Fatal("expected selectorless rule to be rejected")
	}

	// 0.0.0.0/0 and ::/0 must NOT bypass private/loopback protection.
	pe, err := NewPolicyEngine(PolicyConfig{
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
		t.Error("0.0.0.0/0 must NOT bypass private protection for IMDS")
	}
	if pe.EvaluateIP(netip.MustParseAddr("168.63.129.16"), "tcp", 80).Allowed {
		t.Error("0.0.0.0/0 must NOT bypass private protection for Azure WireServer")
	}
	if pe.EvaluateIP(netip.MustParseAddr("::1"), "tcp", 443).Allowed {
		t.Error("::/0 must NOT bypass loopback protection for ::1")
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
	if pe.EvaluateDomainAndIP("example.com", netip.MustParseAddr("93.184.216.34"), "tcp", 443).Allowed {
		t.Error("earlier CIDR deny rule 0 must take precedence over domain allow rule 1")
	}
	// Earlier domain allow (rule 1) must win over later CIDR deny (rule 2).
	if !pe.EvaluateDomainAndIP("example.com", netip.MustParseAddr("1.2.3.4"), "tcp", 443).Allowed {
		t.Error("earlier domain allow rule 1 must take precedence over later CIDR deny rule 2")
	}
}

func TestPolicyAuditRingPreservesDenyUnderAllowFlood(t *testing.T) {
	pe, err := NewPolicyEngine(PolicyConfig{})
	if err != nil {
		t.Fatalf("NewPolicyEngine: %v", err)
	}
	pe.RecordEvent(NetworkEvent{Direction: "egress", Allowed: false, Target: "blocked.example", Reason: "default_deny"})
	for i := 0; i < 600; i++ {
		pe.RecordEvent(NetworkEvent{Direction: "egress", Allowed: true, Target: "allowed.example"})
	}
	events := pe.Events(0)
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
	pe, err := NewPolicyEngine(PolicyConfig{})
	if err != nil {
		t.Fatalf("NewPolicyEngine: %v", err)
	}
	if pe.EvaluateDomain("example.com", "tcp", 443).Allowed {
		t.Fatal("expected initial deny")
	}
	err = pe.Update(PolicyConfig{
		Egress: []EgressRule{{Domains: []string{"example.com"}, Action: "allow"}},
	})
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if !pe.EvaluateDomain("example.com", "tcp", 443).Allowed {
		t.Fatal("expected allow after hot update")
	}
}

func TestPolicyCIDROrderInSingleRuleAndNonASCIIDomain(t *testing.T) {
	// CIDR order within a single allow rule must not change private-IP outcomes.
	for _, cidrs := range [][]string{
		{"0.0.0.0/0", "10.20.30.40/32"},
		{"10.20.30.40/32", "0.0.0.0/0"},
	} {
		pe, err := NewPolicyEngine(PolicyConfig{
			Egress: []EgressRule{{CIDRs: cidrs, Ports: []int{443}, Action: "allow"}},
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
		Egress: []EgressRule{{Domains: []string{"bücher.example"}, Action: "allow"}},
	}); err == nil {
		t.Fatal("expected non-ASCII domain selector to be rejected")
	}
	// Invalid ASCII domain labels must also fail closed.
	for _, bad := range []string{"a..b.example", "-bad.example", "bad-.example", "bad:80.example"} {
		if _, err := NewPolicyEngine(PolicyConfig{
			Egress: []EgressRule{{Domains: []string{bad}, Action: "allow"}},
		}); err == nil {
			t.Errorf("expected invalid ASCII domain %q to be rejected", bad)
		}
	}
}

func TestPolicyEvaluateDNSEffectiveCoverageAndTransitionPrefixes(t *testing.T) {
	// 1. Completely shadowed allow rule must NOT authorize DNS lookup.
	peShadow, err := NewPolicyEngine(PolicyConfig{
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

	// Under PUBLIC allow target, split tcp + udp denies must still deny DNS.
	pePublicAllow, err := NewPolicyEngine(PolicyConfig{
		Egress: []EgressRule{
			{Domains: []string{"blocked-both.example"}, Protocol: "tcp", Action: "deny"},
			{Domains: []string{"blocked-both.example"}, Protocol: "udp", Action: "deny"},
			{CIDRs: []string{"public"}, Action: "allow"},
		},
	})
	if err != nil {
		t.Fatalf("NewPolicyEngine public-allow: %v", err)
	}
	if pePublicAllow.EvaluateDNS("blocked-both.example").Allowed {
		t.Error("expected split tcp+udp denies to block DNS even ahead of PUBLIC target")
	}

	// 2. IPv6 transition prefixes classify by embedded IPv4 and never disable private protection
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
		t.Error("64:ff9b::/96 allow must NOT bypass private protection for embedded IMDS 169.254.169.254")
	}
	if peTrans.EvaluateIP(netip.MustParseAddr("64:ff9b::10.0.0.1"), "tcp", 443).Allowed {
		t.Error("64:ff9b::/96 allow must NOT bypass private protection for embedded RFC1918 10.0.0.1")
	}
	if peTrans.EvaluateIP(netip.MustParseAddr("2002:a9fe:a9fe::1"), "tcp", 80).Allowed {
		t.Error("2002::/16 allow must NOT bypass private protection for embedded IMDS")
	}
	if peTrans.EvaluateIP(netip.MustParseAddr("2001:0000:4136:e378:8000:63bf:3fff:fdd2"), "tcp", 443).Allowed {
		t.Error("2001::/32 allow must NOT bypass private protection for Teredo private/TEST-NET client")
	}
	if !peTrans.EvaluateIP(netip.MustParseAddr("64:ff9b::10.0.0.1"), "tcp", 8443).Allowed {
		t.Error("expected explicit private-scoped NAT64 sub-prefix 64:ff9b::10.0.0.0/104 to allow 64:ff9b::10.0.0.1:8443")
	}
}

func TestRound5PolicyPrecedenceGenerationSeqAndUnderscore(t *testing.T) {
	// 1. Finding #1: Earlier applicable domain deny prevents a later CIDR allow from
	// setting UninspectedCIDRAllow / HasUninspectedCIDRAllow, while a CIDR allow BEFORE
	// any domain deny still allows uninspected bypass.
	peDenyFirst, err := NewPolicyEngine(PolicyConfig{
		InspectSNI: boolPtr(true),
		Egress: []EgressRule{
			{Action: "deny", Domains: []string{"evil.example"}, Ports: []int{443}},
			{Action: "allow", CIDRs: []string{"93.184.216.34/32"}, Ports: []int{443}},
			{Action: "allow", Domains: []string{"good.example"}, Ports: []int{443}},
		},
	})
	if err != nil {
		t.Fatalf("NewPolicyEngine deny-first: %v", err)
	}
	domDec := peDenyFirst.EvaluateDomain("good.example", "tcp", 443)
	if !domDec.Allowed || !domDec.HasEarlierCIDRAllow || domDec.HasUninspectedCIDRAllow {
		t.Fatalf("deny-first EvaluateDomain(good.example) = %+v, want Allowed=true HasEarlierCIDRAllow=true HasUninspectedCIDRAllow=false", domDec)
	}
	ipDec := peDenyFirst.EvaluateIP(netip.MustParseAddr("93.184.216.34"), "tcp", 443)
	if !ipDec.Allowed || ipDec.UninspectedCIDRAllow {
		t.Fatalf("deny-first EvaluateIP = %+v, want Allowed=true UninspectedCIDRAllow=false", ipDec)
	}

	peCIDRFirst, err := NewPolicyEngine(PolicyConfig{
		InspectSNI: boolPtr(true),
		Egress: []EgressRule{
			{Action: "allow", CIDRs: []string{"93.184.216.34/32"}, Ports: []int{443}},
			{Action: "deny", Domains: []string{"evil.example"}, Ports: []int{443}},
			{Action: "allow", Domains: []string{"good.example"}, Ports: []int{443}},
		},
	})
	if err != nil {
		t.Fatalf("NewPolicyEngine cidr-first: %v", err)
	}
	domDec2 := peCIDRFirst.EvaluateDomain("good.example", "tcp", 443)
	if !domDec2.Allowed || !domDec2.HasEarlierCIDRAllow || !domDec2.HasUninspectedCIDRAllow {
		t.Fatalf("cidr-first EvaluateDomain(good.example) = %+v, want HasUninspectedCIDRAllow=true", domDec2)
	}
	ipDec2 := peCIDRFirst.EvaluateIP(netip.MustParseAddr("93.184.216.34"), "tcp", 443)
	if !ipDec2.Allowed || !ipDec2.UninspectedCIDRAllow {
		t.Fatalf("cidr-first EvaluateIP = %+v, want UninspectedCIDRAllow=true", ipDec2)
	}

	// 2. Pure-AND domain+CIDR allow rule keeps L7 inspection active (NOT an uninspected CIDR allow)
	// and never allows raw direct-IP dials without matching the domain.
	peMixed, err := NewPolicyEngine(PolicyConfig{
		InspectSNI: boolPtr(true),
		Egress: []EgressRule{
			{
				Action:  "allow",
				Domains: []string{"mixed.example"},
				CIDRs:   []string{"93.184.216.34/32"},
				Ports:   []int{443},
			},
		},
	})
	if err != nil {
		t.Fatalf("NewPolicyEngine mixed: %v", err)
	}
	for _, proto := range []string{"tcp", "udp"} {
		dec := peMixed.EvaluateDomain("mixed.example", proto, 443)
		if !dec.Allowed || dec.HasEarlierCIDRAllow || dec.HasUninspectedCIDRAllow {
			t.Fatalf("domain+cidr EvaluateDomain(%s/443) = %+v, want Allowed=true HasEarlierCIDRAllow=false HasUninspectedCIDRAllow=false", proto, dec)
		}
	}
	if peMixed.EvaluateIP(netip.MustParseAddr("93.184.216.34"), "tcp", 443).Allowed {
		t.Fatal("domain+cidr rule must NOT allow raw direct-IP dials")
	}

	// 3. Finding #5: Monotonic generation guard rejects stale updates.
	peGen, err := NewPolicyEngine(PolicyConfig{Generation: 1})
	if err != nil {
		t.Fatalf("NewPolicyEngine gen: %v", err)
	}
	if peGen.Generation() != 1 {
		t.Fatalf("initial generation = %d, want 1", peGen.Generation())
	}
	if err := peGen.Update(PolicyConfig{
		Egress:     []EgressRule{{CIDRs: []string{"public"}, Action: "allow"}},
		Generation: 3,
	}); err != nil {
		t.Fatalf("Update gen 3: %v", err)
	}
	if peGen.Generation() != 3 {
		t.Fatalf("generation after update = %d, want 3", peGen.Generation())
	}
	if err := peGen.Update(PolicyConfig{Generation: 2}); !errors.Is(err, ErrStalePolicyGeneration) {
		t.Fatalf("stale update gen 2 err = %v, want ErrStalePolicyGeneration", err)
	}
	if err := peGen.Update(PolicyConfig{Generation: 3}); !errors.Is(err, ErrStalePolicyGeneration) {
		t.Fatalf("duplicate update gen 3 err = %v, want ErrStalePolicyGeneration", err)
	}
	if !peGen.EvaluateDomain("any.example", "tcp", 443).Allowed {
		t.Fatal("stale generation update mutated active policy")
	}

	// 4. Finding #11: Underscore labels in DNS hostnames are accepted; invalid hyphen/underscore combos rejected.
	peUS, err := NewPolicyEngine(PolicyConfig{
		Egress: []EgressRule{
			{Action: "allow", Domains: []string{"_dmarc.example.com", "foo_bar.example.com", "*.svc_mesh.internal"}, Ports: []int{443}},
		},
	})
	if err != nil {
		t.Fatalf("NewPolicyEngine underscore domains: %v", err)
	}
	for _, host := range []string{"_dmarc.example.com", "foo_bar.example.com", "a.svc_mesh.internal"} {
		if !peUS.EvaluateDomain(host, "tcp", 443).Allowed {
			t.Errorf("expected underscore domain %q to match policy", host)
		}
	}
	for _, bad := range []string{"-_bad.example", "bad_-.example"} {
		if _, err := NewPolicyEngine(PolicyConfig{Egress: []EgressRule{{Action: "allow", Domains: []string{bad}}}}); err == nil {
			t.Errorf("expected invalid underscore domain %q to be rejected", bad)
		}
	}

	// 5. Finding #12: Event sequence numbers increase monotonically even across ring wrap.
	for i := 0; i < 300; i++ {
		peGen.RecordEvent(NetworkEvent{Direction: "egress", Protocol: "tcp", Target: "allow.example", Allowed: true, Reason: "ok"})
	}
	peGen.RecordEvent(NetworkEvent{Direction: "egress", Protocol: "tcp", Target: "deny.example", Allowed: false, Reason: "blocked"})
	evs := peGen.Events(0)
	if len(evs) == 0 {
		t.Fatal("expected events")
	}
	var prev uint64
	for _, ev := range evs {
		if ev.Seq == 0 || ev.Seq <= prev {
			t.Fatalf("expected strictly increasing non-zero event seq, got prev=%d cur=%d", prev, ev.Seq)
		}
		prev = ev.Seq
	}
	if prev != 301 {
		t.Fatalf("last event seq = %d, want 301", prev)
	}
	since := peGen.Events(300)
	if len(since) != 1 || since[0].Seq != 301 {
		t.Fatalf("Events(300) = %+v, want single event with seq=301", since)
	}
}

func TestRound6NAT64PrefixClassification(t *testing.T) {
	// Non-documentation global IPv6 prefix (2606:4700:: is globally routable,
	// unlike 2001:db8::/32 which is already blocked by privatePrefixes).
	cases := []struct {
		name        string
		prefix      string
		privIPv6    string // embeds 169.254.169.254 (a9 fe a9 fe)
		pubIPv6     string // embeds 93.184.216.34 (5d b8 d8 22)
		rfc7050IPv6 string // embeds 192.0.0.170 (c0 00 00 aa)
	}{
		{
			name:        "/96 NSP",
			prefix:      "2606:4700:6464::/96",
			privIPv6:    "2606:4700:6464::169.254.169.254",
			pubIPv6:     "2606:4700:6464::93.184.216.34",
			rfc7050IPv6: "2606:4700:6464::192.0.0.170",
		},
		{
			name:        "/64 NSP",
			prefix:      "2606:4700:6464:1::/64",
			privIPv6:    "2606:4700:6464:1:00a9:fea9:fe00:0",
			pubIPv6:     "2606:4700:6464:1:005d:b8d8:2200:0",
			rfc7050IPv6: "2606:4700:6464:1:00c0:0000:aa00:0",
		},
		{
			name:        "/56 NSP",
			prefix:      "2606:4700:6464:100::/56",
			privIPv6:    "2606:4700:6464:1a9:00fe:a9fe::",
			pubIPv6:     "2606:4700:6464:15d:00b8:d822::",
			rfc7050IPv6: "2606:4700:6464:1c0:0000:00aa::",
		},
		{
			name:        "/48 NSP",
			prefix:      "2606:4700:6464::/48",
			privIPv6:    "2606:4700:6464:a9fe:00a9:fe00::",
			pubIPv6:     "2606:4700:6464:5db8:00d8:2200::",
			rfc7050IPv6: "2606:4700:6464:c000:0000:aa00::",
		},
		{
			name:        "/40 NSP",
			prefix:      "2606:4700:6400::/40",
			privIPv6:    "2606:4700:64a9:fea9:00fe::",
			pubIPv6:     "2606:4700:645d:b8d8:0022::",
			rfc7050IPv6: "2606:4700:64c0:0000:00aa::",
		},
		{
			name:        "/32 NSP",
			prefix:      "2606:4700::/32",
			privIPv6:    "2606:4700:a9fe:a9fe::",
			pubIPv6:     "2606:4700:5db8:d822::",
			rfc7050IPv6: "2606:4700:c000:00aa::",
		},
	}

	for _, tc := range cases {
		// 1. Explicitly configured nat64_prefixes blocks embedded IMDS under PUBLIC target while allowing embedded public IPv4.
		pe, err := NewPolicyEngine(PolicyConfig{
			Egress:        []EgressRule{{CIDRs: []string{"public"}, Action: "allow"}},
			NAT64Prefixes: []string{tc.prefix},
		})
		if err != nil {
			t.Fatalf("%s: NewPolicyEngine: %v", tc.name, err)
		}
		privAddr := netip.MustParseAddr(tc.privIPv6)
		pubAddr := netip.MustParseAddr(tc.pubIPv6)
		pfx := netip.MustParsePrefix(tc.prefix).Masked()
		if !isPrivateWithNAT64(privAddr, []netip.Prefix{pfx}, nil) {
			t.Errorf("%s: expected %s (embedded IMDS) to be private under nat64_prefixes=[%s]", tc.name, tc.privIPv6, tc.prefix)
		}
		if pe.EvaluateIP(privAddr, "tcp", 80).Allowed {
			t.Errorf("%s: expected %s to be blocked under PUBLIC target", tc.name, tc.privIPv6)
		}
		if isPrivateWithNAT64(pubAddr, []netip.Prefix{pfx}, nil) {
			t.Errorf("%s: expected %s (embedded public IPv4) NOT to be private", tc.name, tc.pubIPv6)
		}
		if !pe.EvaluateIP(pubAddr, "tcp", 80).Allowed {
			t.Errorf("%s: expected %s to be allowed", tc.name, tc.pubIPv6)
		}

		// Allowing the whole NAT64 prefix via CIDR rule must STILL block embedded private IPv4!
		peAllowBroad, err := NewPolicyEngine(PolicyConfig{
			NAT64Prefixes: []string{tc.prefix},
			Egress:        []EgressRule{{Action: "allow", CIDRs: []string{tc.prefix}, Ports: []int{80}}},
		})
		if err != nil {
			t.Fatalf("%s: NewPolicyEngine broad: %v", tc.name, err)
		}
		if peAllowBroad.EvaluateIP(privAddr, "tcp", 80).Allowed {
			t.Errorf("%s: broad NAT64 prefix allow rule must not allow embedded IMDS %s", tc.name, tc.privIPv6)
		}

		// 2. RFC 7050 discovery extracts the exact prefix from ipv4only.arpa. AAAA synthesis.
		discovered := DiscoverRFC7050Prefixes([]net.IPAddr{{IP: net.ParseIP(tc.rfc7050IPv6)}})
		found := false
		for _, p := range discovered {
			if p == pfx {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: DiscoverRFC7050Prefixes(%s) = %v, want %s", tc.name, tc.rfc7050IPv6, discovered, pfx)
		}
		peDisc, err := NewPolicyEngine(PolicyConfig{
			Egress: []EgressRule{{CIDRs: []string{"public"}, Action: "allow"}},
		})
		if err != nil {
			t.Fatalf("%s: NewPolicyEngine disc: %v", tc.name, err)
		}
		peDisc.SetDiscoveredNAT64Prefixes(discovered)
		if peDisc.EvaluateIP(privAddr, "tcp", 80).Allowed {
			t.Errorf("%s: expected RFC 7050 discovered prefix %s to block %s under PUBLIC target", tc.name, pfx, tc.privIPv6)
		}
	}

	// Invalid NAT64 prefix lengths and IPv4 CIDRs must be rejected.
	for _, bad := range []string{"192.0.2.0/24", "2606:4700::/80", "2606:4700::/128", "not-a-cidr"} {
		if _, err := NewPolicyEngine(PolicyConfig{NAT64Prefixes: []string{bad}}); err == nil {
			t.Errorf("expected invalid NAT64 prefix %q to fail validation", bad)
		}
	}
}

func TestPolicyIngressEvaluation(t *testing.T) {
	// Explicit trailing catch-all deny enables strict ingress allowlisting.
	pe, err := NewPolicyEngine(PolicyConfig{
		Ingress: []IngressRule{
			{Action: "deny", CIDRs: []string{"10.0.0.5/32"}, Ports: []int{8080}, Protocol: "tcp"},
			{Action: "allow", CIDRs: []string{"10.0.0.0/24", "127.0.0.1/32"}, Ports: []int{8080}, Protocol: "tcp"},
			{Action: "allow", Ports: []int{5353}, Protocol: "udp"},
			{Action: "deny"},
		},
	})
	if err != nil {
		t.Fatalf("NewPolicyEngine: %v", err)
	}

	if pe.EvaluateIngress(netip.MustParseAddr("10.0.0.5"), 8080, "tcp").Allowed {
		t.Error("expected 10.0.0.5 denied by rule 0 before subnet allow")
	}
	if !pe.EvaluateIngress(netip.MustParseAddr("10.0.0.9"), 8080, "tcp").Allowed {
		t.Error("expected 10.0.0.9 allowed by rule 1")
	}
	if !pe.EvaluateIngress(netip.MustParseAddr("::ffff:127.0.0.1"), 8080, "tcp").Allowed {
		t.Error("expected IPv4-mapped loopback allowed by 127.0.0.1/32 rule")
	}
	if pe.EvaluateIngress(netip.MustParseAddr("127.0.0.1"), 9000, "tcp").Allowed {
		t.Error("expected non-matching port denied by trailing catch-all deny")
	}
	if !pe.EvaluateIngress(netip.MustParseAddr("203.0.113.7"), 5353, "udp").Allowed {
		t.Error("expected any-CIDR UDP rule to allow 203.0.113.7:5353")
	}
	if pe.EvaluateIngress(netip.MustParseAddr("203.0.113.7"), 5353, "tcp").Allowed {
		t.Error("expected TCP denied by UDP-only rule + trailing deny")
	}

	// With no trailing deny, unmatched ingress callers on declared forwards are allowed.
	peDefault, err := NewPolicyEngine(PolicyConfig{})
	if err != nil {
		t.Fatalf("NewPolicyEngine empty: %v", err)
	}
	if !peDefault.EvaluateIngress(netip.MustParseAddr("127.0.0.1"), 8080, "tcp").Allowed {
		t.Error("expected empty ingress rules to default-allow on declared forwards")
	}
}

func TestPolicyTargetsLANAndDomainCIDRs(t *testing.T) {
	// 1. LAN target allows RFC1918 + ULA ONLY; rejects public, IMDS, WireServer, CGNAT, loopback.
	peLAN, err := NewPolicyEngine(PolicyConfig{
		Egress: []EgressRule{{CIDRs: []string{"lan"}, Action: "allow"}},
	})
	if err != nil {
		t.Fatalf("NewPolicyEngine LAN: %v", err)
	}
	for _, okIP := range []string{"10.0.0.5", "172.16.4.2", "192.168.1.9", "fc00::1", "fd12:3456::1"} {
		if !peLAN.EvaluateIP(netip.MustParseAddr(okIP), "tcp", 443).Allowed {
			t.Errorf("expected LAN target to allow %s", okIP)
		}
	}
	for _, blockedIP := range []string{
		"1.1.1.1", "93.184.216.34",
		"127.0.0.1", "::1", "0.0.0.0", "::",
		"169.254.169.254", "fe80::1", "168.63.129.16",
		"100.64.0.1", "198.18.0.5", "224.0.0.1",
	} {
		if peLAN.EvaluateIP(netip.MustParseAddr(blockedIP), "tcp", 80).Allowed {
			t.Errorf("expected LAN target to reject %s", blockedIP)
		}
	}
	if !peLAN.EvaluateDNS("db.corp.local").Allowed {
		t.Error("expected LAN target to allow A/AAAA DNS resolution")
	}
	if peLAN.AllowNonAddressDNS() {
		t.Error("expected LAN-only policy NOT to enable non-address DNS")
	}
	if peLAN.EvaluateDomainAndIP("evil.com", netip.MustParseAddr("93.184.216.34"), "tcp", 443).Allowed {
		t.Error("expected LAN-only policy to reject domain resolving to public IP")
	}
	if !peLAN.EvaluateDomainAndIP("db.corp.local", netip.MustParseAddr("10.24.0.5"), "tcp", 5432).Allowed {
		t.Error("expected LAN-only policy to allow domain resolving to RFC1918 LAN IP")
	}

	// 2. PUBLIC + LAN combined still rejects IMDS, WireServer, and host loopback.
	pePubLAN, err := NewPolicyEngine(PolicyConfig{
		Egress: []EgressRule{{CIDRs: []string{"public", "lan"}, Action: "allow"}},
	})
	if err != nil {
		t.Fatalf("NewPolicyEngine PUBLIC+LAN: %v", err)
	}
	if !pePubLAN.EvaluateIP(netip.MustParseAddr("1.1.1.1"), "tcp", 443).Allowed {
		t.Error("expected PUBLIC+LAN to allow public IP")
	}
	if !pePubLAN.EvaluateIP(netip.MustParseAddr("10.0.0.5"), "tcp", 443).Allowed {
		t.Error("expected PUBLIC+LAN to allow LAN IP")
	}
	if pePubLAN.EvaluateIP(netip.MustParseAddr("169.254.169.254"), "tcp", 80).Allowed {
		t.Error("expected PUBLIC+LAN to block IMDS")
	}
	if pePubLAN.EvaluateIP(netip.MustParseAddr("168.63.129.16"), "tcp", 80).Allowed {
		t.Error("expected PUBLIC+LAN to block Azure WireServer")
	}
	if pePubLAN.EvaluateIP(netip.MustParseAddr("127.0.0.1"), "tcp", 80).Allowed {
		t.Error("expected PUBLIC+LAN to block host loopback")
	}
	if !pePubLAN.AllowNonAddressDNS() {
		t.Error("expected unrestricted PUBLIC+LAN to enable non-address DNS")
	}

	// 3. Target deny before target allow (e.g. deny LAN, allow PUBLIC) must NOT block DNS.
	peDenyLANAllowPub, err := NewPolicyEngine(PolicyConfig{
		Egress: []EgressRule{
			{CIDRs: []string{"lan"}, Action: "deny"},
			{CIDRs: []string{"public"}, Action: "allow"},
		},
	})
	if err != nil {
		t.Fatalf("NewPolicyEngine deny-LAN allow-PUBLIC: %v", err)
	}
	if !peDenyLANAllowPub.EvaluateDNS("example.com").Allowed {
		t.Error("expected deny(LAN) ahead of allow(PUBLIC) to permit DNS resolution")
	}
	if peDenyLANAllowPub.EvaluateIP(netip.MustParseAddr("10.0.0.5"), "tcp", 80).Allowed {
		t.Error("expected deny(LAN) to reject LAN IP")
	}
	if !peDenyLANAllowPub.EvaluateIP(netip.MustParseAddr("93.184.216.34"), "tcp", 443).Allowed {
		t.Error("expected allow(PUBLIC) to allow public IP")
	}

	// 4. Pure-AND domains + cidrs constrains where the domain may resolve (CIDR or target)
	//    and NEVER opens raw direct-IP access, unrelated domains, or global non-address DNS.
	pePinned, err := NewPolicyEngine(PolicyConfig{
		Egress: []EgressRule{
			{
				Action:  "allow",
				Domains: []string{"git.corp.local"},
				CIDRs:   []string{"10.24.0.0/16"},
				Ports:   []int{443},
			},
			{
				Action:  "allow",
				Domains: []string{"localhost"},
				CIDRs:   []string{"127.0.0.1/32"},
				Ports:   []int{8080},
			},
			{
				Action:  "allow",
				Domains: []string{"db.corp.local"},
				CIDRs:   []string{"lan"},
				Ports:   []int{5432},
			},
			{
				Action:  "allow",
				Domains: []string{"hybrid.corp.local"},
				CIDRs:   []string{"public", "lan"},
				Ports:   []int{443},
			},
			{
				Action:  "allow",
				Domains: []string{"api.example.com"},
				CIDRs:   []string{"public"},
			},
		},
	})
	if err != nil {
		t.Fatalf("NewPolicyEngine domain+cidrs: %v", err)
	}
	if pePinned.AllowNonAddressDNS() {
		t.Error("expected domain-scoped cidrs=public NOT to enable global non-address DNS")
	}
	if pePinned.EvaluateDNS("unlisted.example.com").Allowed {
		t.Error("expected domain-scoped cidrs=public/lan NOT to allow unrelated domain DNS")
	}
	if pePinned.EvaluateIP(netip.MustParseAddr("93.184.216.34"), "tcp", 443).Allowed {
		t.Error("expected domain-scoped cidrs=public NOT to allow direct public IP dial")
	}
	if pePinned.EvaluateIP(netip.MustParseAddr("10.0.0.5"), "tcp", 5432).Allowed {
		t.Error("expected domain-scoped cidrs=lan NOT to allow direct LAN IP dial")
	}
	if !pePinned.EvaluateDomainAndIP("git.corp.local", netip.MustParseAddr("10.24.1.12"), "tcp", 443).Allowed {
		t.Error("expected git.corp.local resolving inside 10.24.0.0/16 to be allowed")
	}
	if pePinned.EvaluateDomainAndIP("git.corp.local", netip.MustParseAddr("10.25.0.1"), "tcp", 443).Allowed {
		t.Error("expected git.corp.local resolving outside 10.24.0.0/16 to be denied")
	}
	if pePinned.EvaluateDomainAndIP("git.corp.local", netip.MustParseAddr("169.254.169.254"), "tcp", 443).Allowed {
		t.Error("expected git.corp.local resolving to IMDS to be denied")
	}
	if pePinned.EvaluateDomainAndIP("git.corp.local", netip.MustParseAddr("93.184.216.34"), "tcp", 443).Allowed {
		t.Error("expected git.corp.local with cidrs=10.24.0.0/16 to reject public IP outside pin")
	}
	if pePinned.EvaluateIP(netip.MustParseAddr("10.24.1.12"), "tcp", 443).Allowed {
		t.Error("expected domain+cidrs NOT to open raw direct-IP access")
	}
	if !pePinned.EvaluateDomainAndIP("localhost", netip.MustParseAddr("127.0.0.1"), "tcp", 8080).Allowed {
		t.Error("expected explicit localhost cidrs=127.0.0.1/32 to be allowed")
	}
	if pePinned.EvaluateIP(netip.MustParseAddr("127.0.0.1"), "tcp", 8080).Allowed {
		t.Error("expected localhost cidrs=127.0.0.1/32 NOT to allow raw direct IP")
	}
	if !pePinned.EvaluateDomainAndIP("db.corp.local", netip.MustParseAddr("192.168.1.10"), "tcp", 5432).Allowed {
		t.Error("expected db.corp.local with cidrs=lan to allow RFC1918 IP")
	}
	if pePinned.EvaluateDomainAndIP("db.corp.local", netip.MustParseAddr("93.184.216.34"), "tcp", 5432).Allowed {
		t.Error("expected db.corp.local with cidrs=lan to reject public IP")
	}
	if pePinned.EvaluateDomainAndIP("db.corp.local", netip.MustParseAddr("169.254.169.254"), "tcp", 5432).Allowed {
		t.Error("expected db.corp.local with cidrs=lan to reject IMDS")
	}
	if !pePinned.EvaluateDomainAndIP("hybrid.corp.local", netip.MustParseAddr("93.184.216.34"), "tcp", 443).Allowed {
		t.Error("expected hybrid.corp.local with cidrs=[public, lan] to allow public IP")
	}
	if !pePinned.EvaluateDomainAndIP("hybrid.corp.local", netip.MustParseAddr("10.0.0.5"), "tcp", 443).Allowed {
		t.Error("expected hybrid.corp.local with cidrs=[public, lan] to allow LAN IP")
	}
	if pePinned.EvaluateDomainAndIP("hybrid.corp.local", netip.MustParseAddr("127.0.0.1"), "tcp", 443).Allowed {
		t.Error("expected hybrid.corp.local with cidrs=[public, lan] to reject loopback")
	}
	if pePinned.EvaluateDirectIPWithHost(netip.MustParseAddr("10.0.0.5"), "other.corp.local", "tcp", 5432).Allowed {
		t.Error("expected db.corp.local with cidrs=lan to reject mismatched SNI/Host")
	}
	if !pePinned.EvaluateDirectIPWithHost(netip.MustParseAddr("10.0.0.5"), "db.corp.local", "tcp", 5432).Allowed {
		t.Error("expected db.corp.local with cidrs=lan to allow matching SNI/Host on LAN IP")
	}

	// 5. Validation errors for cidrs targets and deny combining domains + cidrs.
	badRules := []EgressRule{
		{Action: "allow", CIDRs: []string{"unknown"}},
		{Action: "deny", Domains: []string{"a.example"}, CIDRs: []string{"10.0.0.0/8"}},
		{Action: "deny", Domains: []string{"a.example"}, CIDRs: []string{"lan"}},
		{Action: "deny", Domains: []string{"a.example"}, CIDRs: []string{"public"}},
		{Action: "allow"},
	}
	for _, r := range badRules {
		if _, err := NewPolicyEngine(PolicyConfig{Egress: []EgressRule{r}}); err == nil {
			t.Errorf("expected invalid rule %+v to be rejected", r)
		}
	}
}

func TestULANAT64DoesNotBypassLANOrLoopbackOrIMDS(t *testing.T) {
	// ULA NAT64 Network-Specific Prefix (RFC 6052 §3.1) falls inside fc00::/7.
	// Egress.allow(LAN) and Egress.allow(PUBLIC, LAN) must classify NAT64 addresses
	// by their embedded IPv4 address rather than short-circuiting on fc00::/7.
	peLAN, err := NewPolicyEngine(PolicyConfig{
		NAT64Prefixes: []string{"fd00:64::/96"},
		Egress:        []EgressRule{{CIDRs: []string{"lan"}, Action: "allow"}},
	})
	if err != nil {
		t.Fatalf("NewPolicyEngine LAN + ULA NAT64: %v", err)
	}
	for _, blocked := range []string{
		"fd00:64::127.0.0.1",       // host loopback
		"fd00:64::0.0.0.0",         // unspecified
		"fd00:64::169.254.169.254", // cloud IMDS
		"fd00:64::168.63.129.16",   // Azure WireServer
		"fd00:64::100.64.0.1",      // CGNAT
		"fd00:64::1.1.1.1",         // public IP under LAN-only policy
	} {
		if peLAN.EvaluateIP(netip.MustParseAddr(blocked), "tcp", 80).Allowed {
			t.Errorf("expected ULA NAT64 address %s to be DENIED under LAN policy", blocked)
		}
		if peLAN.EvaluateDirectIPWithHost(netip.MustParseAddr(blocked), "example.com", "tcp", 80).Allowed {
			t.Errorf("expected EvaluateDirectIPWithHost(%s) to be DENIED under LAN policy", blocked)
		}
	}
	// Legitimate NAT64-encoded RFC1918 LAN and non-NAT64 ULA addresses are allowed.
	for _, allowed := range []string{"fd00:64::10.0.0.5", "fd00:64::192.168.1.9", "fd12:3456::1"} {
		if !peLAN.EvaluateIP(netip.MustParseAddr(allowed), "tcp", 443).Allowed {
			t.Errorf("expected %s to be ALLOWED under LAN policy", allowed)
		}
	}

	// Same check under PUBLIC + LAN combined: loopback, IMDS, WireServer must still be denied.
	pePubLAN, err := NewPolicyEngine(PolicyConfig{
		NAT64Prefixes: []string{"fd00:64::/96"},
		Egress:        []EgressRule{{CIDRs: []string{"public", "lan"}, Action: "allow"}},
	})
	if err != nil {
		t.Fatalf("NewPolicyEngine PUBLIC+LAN + ULA NAT64: %v", err)
	}
	for _, blocked := range []string{
		"fd00:64::127.0.0.1",
		"fd00:64::169.254.169.254",
		"fd00:64::168.63.129.16",
	} {
		if pePubLAN.EvaluateIP(netip.MustParseAddr(blocked), "tcp", 80).Allowed {
			t.Errorf("expected ULA NAT64 %s to be DENIED under PUBLIC+LAN policy", blocked)
		}
	}

	// Overlapping NAT64 prefixes: if ANY extracted NAT64 IPv4 is non-LAN, return false.
	// With fd00:64::/32 (bytes 4..7 = IPv4) and fd00:64:0a00:0001::a9fe:a9fe (/96 -> 169.254.169.254,
	// /32 -> 10.0.0.1), one extraction is LAN and the other is IMDS -> must be DENIED.
	peOverlap, err := NewPolicyEngine(PolicyConfig{
		NAT64Prefixes: []string{"fd00:64::/32", "fd00:64:0a00:0001::/96"},
		Egress:        []EgressRule{{CIDRs: []string{"lan"}, Action: "allow"}},
	})
	if err != nil {
		t.Fatalf("NewPolicyEngine overlapping NAT64: %v", err)
	}
	if peOverlap.EvaluateIP(netip.MustParseAddr("fd00:64:0a00:0001::169.254.169.254"), "tcp", 80).Allowed {
		t.Error("expected overlapping NAT64 prefix embedding IMDS + LAN to be DENIED")
	}
}

func TestTargetDenyShadowsDNSAndDomainAndNonAddressDNS(t *testing.T) {
	// 1. deny(PUBLIC) ahead of allow(PUBLIC) blocks DNS, EvaluateDomain, and AllowNonAddressDNS.
	peDenyPub, err := NewPolicyEngine(PolicyConfig{
		Egress: []EgressRule{
			{CIDRs: []string{"public"}, Action: "deny"},
			{CIDRs: []string{"public"}, Action: "allow"},
		},
	})
	if err != nil {
		t.Fatalf("NewPolicyEngine deny-PUBLIC: %v", err)
	}
	if peDenyPub.EvaluateDNS("exfil.attacker.com").Allowed {
		t.Error("expected deny(PUBLIC) ahead of allow(PUBLIC) to deny DNS")
	}
	domDec := peDenyPub.EvaluateDomain("exfil.attacker.com", "tcp", 443)
	if domDec.Allowed || domDec.HasUninspectedCIDRAllow {
		t.Errorf("expected EvaluateDomain denied without uninspected CIDR allow, got %+v", domDec)
	}
	if peDenyPub.AllowNonAddressDNS() {
		t.Error("expected AllowNonAddressDNS false when PUBLIC is denied")
	}

	// 2. Port-scoped deny(PUBLIC, ports=443) ahead of allow(PUBLIC): port 443 denied, port 80 & DNS allowed.
	peDeny443, err := NewPolicyEngine(PolicyConfig{
		Egress: []EgressRule{
			{CIDRs: []string{"public"}, Action: "deny", Ports: []int{443}},
			{CIDRs: []string{"public"}, Action: "allow"},
		},
	})
	if err != nil {
		t.Fatalf("NewPolicyEngine deny-PUBLIC-443: %v", err)
	}
	if !peDeny443.EvaluateDNS("example.com").Allowed {
		t.Error("expected DNS allowed when only port 443 is denied")
	}
	if peDeny443.EvaluateDomain("example.com", "tcp", 443).Allowed {
		t.Error("expected EvaluateDomain port 443 denied")
	}
	if !peDeny443.EvaluateDomain("example.com", "tcp", 80).Allowed {
		t.Error("expected EvaluateDomain port 80 allowed")
	}

	// 3. deny(PUBLIC) ahead of domain-only allow("example.com") blocks DNS & domain,
	//    but ahead of cidrs="10.0.0.0/8" or cidrs="lan" still allows it.
	peDenyPubDom, err := NewPolicyEngine(PolicyConfig{
		Egress: []EgressRule{
			{CIDRs: []string{"public"}, Action: "deny"},
			{Domains: []string{"example.com"}, Action: "allow", Ports: []int{443}},
			{Domains: []string{"api.internal"}, CIDRs: []string{"10.0.0.0/8"}, Action: "allow", Ports: []int{443}},
			{Domains: []string{"db.internal"}, CIDRs: []string{"lan"}, Action: "allow", Ports: []int{5432}},
		},
	})
	if err != nil {
		t.Fatalf("NewPolicyEngine deny-PUBLIC + domain: %v", err)
	}
	if peDenyPubDom.EvaluateDNS("example.com").Allowed {
		t.Error("expected domain-only rule shadowed by deny(PUBLIC) to fail DNS")
	}
	if peDenyPubDom.EvaluateDomain("example.com", "tcp", 443).Allowed {
		t.Error("expected domain-only rule shadowed by deny(PUBLIC) to fail EvaluateDomain")
	}
	if !peDenyPubDom.EvaluateDNS("api.internal").Allowed {
		t.Error("expected cidrs=10.0.0.0/8 rule to survive deny(PUBLIC) for DNS")
	}
	if !peDenyPubDom.EvaluateDomain("api.internal", "tcp", 443).Allowed {
		t.Error("expected cidrs=10.0.0.0/8 rule to survive deny(PUBLIC) for EvaluateDomain")
	}
	if !peDenyPubDom.EvaluateDNS("db.internal").Allowed {
		t.Error("expected cidrs=lan rule to survive deny(PUBLIC) for DNS")
	}
	if !peDenyPubDom.EvaluateDomain("db.internal", "tcp", 5432).Allowed {
		t.Error("expected cidrs=lan rule to survive deny(PUBLIC) for EvaluateDomain")
	}

	// 4. deny(LAN) ahead of cidrs="10.0.0.0/8" or cidrs="lan" denies DNS & domain,
	//    while cidrs=["public", "lan"] survives because "public" is unshadowed.
	peDenyLANPin, err := NewPolicyEngine(PolicyConfig{
		Egress: []EgressRule{
			{CIDRs: []string{"lan"}, Action: "deny"},
			{Domains: []string{"api.internal"}, CIDRs: []string{"10.0.0.0/8"}, Action: "allow", Ports: []int{443}},
			{Domains: []string{"db.internal"}, CIDRs: []string{"lan"}, Action: "allow", Ports: []int{5432}},
			{Domains: []string{"hybrid.corp"}, CIDRs: []string{"public", "lan"}, Action: "allow", Ports: []int{443}},
		},
	})
	if err != nil {
		t.Fatalf("NewPolicyEngine deny-LAN + domain cidrs: %v", err)
	}
	for _, shadowed := range []string{"api.internal", "db.internal"} {
		if peDenyLANPin.EvaluateDNS(shadowed).Allowed {
			t.Errorf("expected LAN-only %s rule shadowed by deny(LAN) to fail DNS", shadowed)
		}
	}
	if peDenyLANPin.EvaluateDomain("api.internal", "tcp", 443).Allowed {
		t.Error("expected LAN-only cidrs=10.0.0.0/8 rule shadowed by deny(LAN) to fail EvaluateDomain")
	}
	if peDenyLANPin.EvaluateDomain("db.internal", "tcp", 5432).Allowed {
		t.Error("expected LAN-only cidrs=lan rule shadowed by deny(LAN) to fail EvaluateDomain")
	}
	if !peDenyLANPin.EvaluateDNS("hybrid.corp").Allowed {
		t.Error("expected hybrid.corp with cidrs=[public, lan] to survive deny(LAN) in DNS")
	}
	if !peDenyLANPin.EvaluateDomain("hybrid.corp", "tcp", 443).Allowed {
		t.Error("expected hybrid.corp with cidrs=[public, lan] to survive deny(LAN) in EvaluateDomain")
	}

	// 5. Split-protocol deny (tcp + udp) and full-CIDR deny (0.0.0.0/0 + ::/0) shadow DNS & AllowNonAddressDNS.
	peSplitProto, err := NewPolicyEngine(PolicyConfig{
		Egress: []EgressRule{
			{CIDRs: []string{"public"}, Protocol: "tcp", Action: "deny"},
			{CIDRs: []string{"public"}, Protocol: "udp", Action: "deny"},
			{CIDRs: []string{"public"}, Action: "allow"},
		},
	})
	if err != nil {
		t.Fatalf("NewPolicyEngine split-proto: %v", err)
	}
	if peSplitProto.EvaluateDNS("exfil.attacker.com").Allowed {
		t.Error("expected split TCP+UDP deny(PUBLIC) to deny DNS")
	}
	if peSplitProto.AllowNonAddressDNS() {
		t.Error("expected split TCP+UDP deny(PUBLIC) to disable AllowNonAddressDNS")
	}

	peFullCIDR, err := NewPolicyEngine(PolicyConfig{
		Egress: []EgressRule{
			{CIDRs: []string{"0.0.0.0/0"}, Action: "deny"},
			{CIDRs: []string{"::/0"}, Action: "deny"},
			{CIDRs: []string{"public"}, Action: "allow"},
		},
	})
	if err != nil {
		t.Fatalf("NewPolicyEngine full-CIDR deny: %v", err)
	}
	if peFullCIDR.EvaluateDNS("exfil.attacker.com").Allowed {
		t.Error("expected 0.0.0.0/0 + ::/0 deny to block DNS")
	}
	if peFullCIDR.EvaluateDomain("exfil.attacker.com", "tcp", 443).Allowed {
		t.Error("expected 0.0.0.0/0 + ::/0 deny to block EvaluateDomain")
	}
	if peFullCIDR.AllowNonAddressDNS() {
		t.Error("expected 0.0.0.0/0 + ::/0 deny to disable AllowNonAddressDNS")
	}
}

func TestBroadIPv6PrivatePrefixDoesNotAuthorizeNAT64EmbeddedPrivateIPv4(t *testing.T) {
	// Broad IPv6 private containers (fc00::/7, fd00:64::/96, 64:ff9b:1::/48,
	// 64:ff9b:1::/96) must NOT authorize NAT64-embedded IMDS, Azure WireServer,
	// RFC1918, CGNAT, FakeIP, or loopback — either via CIDR allow or domain+cidrs.
	for _, tc := range []struct {
		name      string
		nat64     []string
		allowCIDR string
		blocked   []string
		allowed   []string
	}{
		{
			name:      "ULA fc00::/7 with ULA NAT64",
			nat64:     []string{"fd00:64::/96"},
			allowCIDR: "fc00::/7",
			blocked: []string{
				"fd00:64::169.254.169.254", // IMDS
				"fd00:64::168.63.129.16",   // Azure WireServer
				"fd00:64::10.0.0.1",        // RFC1918
				"fd00:64::100.64.0.1",      // CGNAT
				"fd00:64::198.18.0.1",      // FakeIP
				"fd00:64::127.0.0.1",       // Loopback
				"fd00:64::0.0.0.0",         // Unspecified
			},
			allowed: []string{
				"fd12:3456::1",           // Non-NAT64 ULA host
				"fd00:64::93.184.216.34", // Public IPv4 via ULA NAT64
			},
		},
		{
			name:      "ULA NAT64 /96 itself",
			nat64:     []string{"fd00:64::/96"},
			allowCIDR: "fd00:64::/96",
			blocked: []string{
				"fd00:64::169.254.169.254",
				"fd00:64::168.63.129.16",
				"fd00:64::10.0.0.1",
				"fd00:64::127.0.0.1",
			},
			allowed: []string{
				"fd00:64::93.184.216.34",
			},
		},
		{
			name:      "RFC8215 64:ff9b:1::/48 with 64:ff9b:1::/96 NAT64",
			nat64:     []string{"64:ff9b:1::/96"},
			allowCIDR: "64:ff9b:1::/48",
			blocked: []string{
				"64:ff9b:1::169.254.169.254",
				"64:ff9b:1::168.63.129.16",
				"64:ff9b:1::10.0.0.1",
				"64:ff9b:1::127.0.0.1",
			},
			allowed: []string{
				"64:ff9b:1::93.184.216.34",
			},
		},
		{
			name:      "RFC8215 64:ff9b:1::/96 itself",
			nat64:     []string{"64:ff9b:1::/96"},
			allowCIDR: "64:ff9b:1::/96",
			blocked: []string{
				"64:ff9b:1::169.254.169.254",
				"64:ff9b:1::10.0.0.1",
				"64:ff9b:1::127.0.0.1",
			},
			allowed: []string{
				"64:ff9b:1::93.184.216.34",
			},
		},
		{
			name:      "Explicit narrow NAT64 private CIDR still allowed",
			nat64:     []string{"fd00:64::/96"},
			allowCIDR: "fd00:64::a9fe:a9fe/128",
			blocked: []string{
				"fd00:64::10.0.0.1",
				"fd00:64::127.0.0.1",
			},
			allowed: []string{
				"fd00:64::169.254.169.254",
			},
		},
		{
			name:      "Explicit narrow IPv4 private CIDR still allowed via NAT64",
			nat64:     []string{"fd00:64::/96"},
			allowCIDR: "10.0.0.0/8",
			blocked: []string{
				"fd00:64::169.254.169.254",
				"fd00:64::127.0.0.1",
			},
			allowed: []string{
				"fd00:64::10.0.0.5",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			peCIDR, err := NewPolicyEngine(PolicyConfig{
				NAT64Prefixes: tc.nat64,
				Egress:        []EgressRule{{CIDRs: []string{tc.allowCIDR}, Action: "allow"}},
			})
			if err != nil {
				t.Fatalf("NewPolicyEngine CIDR: %v", err)
			}
			pePin, err := NewPolicyEngine(PolicyConfig{
				NAT64Prefixes: tc.nat64,
				Egress: []EgressRule{{
					Domains: []string{"svc.internal"},
					CIDRs:   []string{tc.allowCIDR},
					Action:  "allow",
					Ports:   []int{80},
				}},
			})
			if err != nil {
				t.Fatalf("NewPolicyEngine domain+cidrs: %v", err)
			}
			for _, ipStr := range tc.blocked {
				addr := netip.MustParseAddr(ipStr)
				if peCIDR.EvaluateIP(addr, "tcp", 80).Allowed {
					t.Errorf("CIDR EvaluateIP(%s) unexpectedly ALLOWED under %s", ipStr, tc.allowCIDR)
				}
				if peCIDR.EvaluateDirectIPWithHost(addr, "svc.internal", "tcp", 80).Allowed {
					t.Errorf("CIDR EvaluateDirectIPWithHost(%s) unexpectedly ALLOWED under %s", ipStr, tc.allowCIDR)
				}
				if pePin.EvaluateDirectIPWithHost(addr, "svc.internal", "tcp", 80).Allowed {
					t.Errorf("domain+cidrs EvaluateDirectIPWithHost(%s) unexpectedly ALLOWED under %s", ipStr, tc.allowCIDR)
				}
			}
			for _, ipStr := range tc.allowed {
				addr := netip.MustParseAddr(ipStr)
				if !peCIDR.EvaluateIP(addr, "tcp", 80).Allowed {
					t.Errorf("CIDR EvaluateIP(%s) unexpectedly DENIED under %s", ipStr, tc.allowCIDR)
				}
				if !pePin.EvaluateDirectIPWithHost(addr, "svc.internal", "tcp", 80).Allowed {
					t.Errorf("domain+cidrs EvaluateDirectIPWithHost(%s) unexpectedly DENIED under %s", ipStr, tc.allowCIDR)
				}
			}
		})
	}
}

func TestPrefixAndDomainCIDRShadowingInDNSAndDomain(t *testing.T) {
	// 1. deny(PUBLIC) shadows cidrs="93.184.216.0/24", cidrs="0.0.0.0/0",
	//    cidrs="64:ff9b::/96", and CIDR allow "93.184.216.0/24".
	peDenyPub, err := NewPolicyEngine(PolicyConfig{
		Egress: []EgressRule{
			{CIDRs: []string{"public"}, Action: "deny"},
			{CIDRs: []string{"93.184.216.0/24"}, Action: "allow"},
			{Domains: []string{"pub-cidr.example"}, CIDRs: []string{"93.184.216.0/24"}, Action: "allow", Ports: []int{443}},
			{Domains: []string{"any-v4.example"}, CIDRs: []string{"0.0.0.0/0"}, Action: "allow", Ports: []int{443}},
			{Domains: []string{"wk-nat64.example"}, CIDRs: []string{"64:ff9b::/96"}, Action: "allow", Ports: []int{443}},
			{Domains: []string{"imds.internal"}, CIDRs: []string{"169.254.169.254/32"}, Action: "allow", Ports: []int{80}},
		},
	})
	if err != nil {
		t.Fatalf("NewPolicyEngine deny-PUBLIC shadowing: %v", err)
	}
	for _, shadowed := range []string{"pub-cidr.example", "any-v4.example", "wk-nat64.example"} {
		if peDenyPub.EvaluateDNS(shadowed).Allowed {
			t.Errorf("expected EvaluateDNS(%s) DENIED when shadowed by deny(PUBLIC)", shadowed)
		}
		d := peDenyPub.EvaluateDomain(shadowed, "tcp", 443)
		if d.Allowed || d.HasEarlierCIDRAllow || d.HasUninspectedCIDRAllow {
			t.Errorf("expected EvaluateDomain(%s) denied without earlier CIDR allow, got %+v", shadowed, d)
		}
	}
	if !peDenyPub.EvaluateDNS("imds.internal").Allowed {
		t.Error("expected explicit non-public cidrs=169.254.169.254/32 to survive deny(PUBLIC)")
	}

	// 2. deny(PUBLIC) + deny(LAN) shadows mixed public + LAN domain+cidrs rules.
	peDenyBoth, err := NewPolicyEngine(PolicyConfig{
		Egress: []EgressRule{
			{CIDRs: []string{"public", "lan"}, Action: "deny"},
			{Domains: []string{"hybrid.example"}, CIDRs: []string{"93.184.216.0/24", "10.0.0.0/8"}, Action: "allow", Ports: []int{443}},
		},
	})
	if err != nil {
		t.Fatalf("NewPolicyEngine deny-PUBLIC+LAN: %v", err)
	}
	if peDenyBoth.EvaluateDNS("hybrid.example").Allowed {
		t.Error("expected mixed public+LAN domain+cidrs rule shadowed by deny(PUBLIC, LAN) to fail DNS")
	}
	if peDenyBoth.EvaluateDomain("hybrid.example", "tcp", 443).Allowed {
		t.Error("expected mixed public+LAN domain+cidrs rule shadowed by deny(PUBLIC, LAN) to fail EvaluateDomain")
	}

	// 3. Explicit CIDR deny (0.0.0.0/0 or 10.0.0.0/8) shadows matching IPv4 domain+cidrs & NAT64 IPv6 domain+cidrs.
	peCIDRDeny, err := NewPolicyEngine(PolicyConfig{
		Egress: []EgressRule{
			{CIDRs: []string{"10.0.0.0/8"}, Action: "deny"},
			{CIDRs: []string{"10.1.0.0/16"}, Action: "allow"},
			{Domains: []string{"db.internal"}, CIDRs: []string{"10.1.0.0/16"}, Action: "allow", Ports: []int{5432}},
			{Domains: []string{"db-nat64.internal"}, CIDRs: []string{"64:ff9b::10.1.0.0/112"}, Action: "allow", Ports: []int{5432}},
			{Domains: []string{"multi.internal"}, CIDRs: []string{"10.1.0.0/16", "172.16.0.0/12"}, Action: "allow", Ports: []int{5432}},
		},
	})
	if err != nil {
		t.Fatalf("NewPolicyEngine CIDR deny shadowing: %v", err)
	}
	for _, shadowed := range []string{"db.internal", "db-nat64.internal"} {
		dec := peCIDRDeny.EvaluateDNS(shadowed)
		if dec.Allowed {
			t.Errorf("expected EvaluateDNS(%s) DENIED when shadowed by deny(10.0.0.0/8)", shadowed)
		}
		if dec.RuleIndex != 0 {
			t.Errorf("expected EvaluateDNS(%s) RuleIndex=0, got %+v", shadowed, dec)
		}
		dom := peCIDRDeny.EvaluateDomain(shadowed, "tcp", 5432)
		if dom.Allowed || dom.HasEarlierCIDRAllow || dom.HasUninspectedCIDRAllow {
			t.Errorf("expected EvaluateDomain(%s) denied without earlier CIDR allow, got %+v", shadowed, dom)
		}
	}
	if !peCIDRDeny.EvaluateDNS("multi.internal").Allowed {
		t.Error("expected multi.internal with uncovered 172.16.0.0/12 to remain ALLOWED in EvaluateDNS")
	}
	if !peCIDRDeny.EvaluateDomain("multi.internal", "tcp", 5432).Allowed {
		t.Error("expected multi.internal with uncovered 172.16.0.0/12 to remain ALLOWED in EvaluateDomain")
	}

	// 4. Single-family 0.0.0.0/0 deny shadows IPv4-only domain+cidrs and NAT64 well-known domain+cidrs,
	//    but NOT IPv6 loopback (::1/128, ::/127, ::/104) or public IPv6 2606:2800::/32.
	peV4Only, err := NewPolicyEngine(PolicyConfig{
		Egress: []EgressRule{
			{CIDRs: []string{"0.0.0.0/0"}, Action: "deny"},
			{Domains: []string{"v4.example"}, CIDRs: []string{"93.184.216.0/24"}, Action: "allow", Ports: []int{443}},
			{Domains: []string{"nat64.example"}, CIDRs: []string{"64:ff9b::/96"}, Action: "allow", Ports: []int{443}},
			{Domains: []string{"v6.example"}, CIDRs: []string{"2606:2800::/32"}, Action: "allow", Ports: []int{443}},
			{Domains: []string{"v6loop.internal"}, CIDRs: []string{"::1/128"}, Action: "allow", Ports: []int{443}},
			{Domains: []string{"v6loop127.internal"}, CIDRs: []string{"::/127"}, Action: "allow", Ports: []int{443}},
			{Domains: []string{"v6loop104.internal"}, CIDRs: []string{"::/104"}, Action: "allow", Ports: []int{443}},
		},
	})
	if err != nil {
		t.Fatalf("NewPolicyEngine v4-only deny: %v", err)
	}
	for _, shadowed := range []string{"v4.example", "nat64.example"} {
		if peV4Only.EvaluateDNS(shadowed).Allowed {
			t.Errorf("expected EvaluateDNS(%s) DENIED by 0.0.0.0/0", shadowed)
		}
		if peV4Only.EvaluateDomain(shadowed, "tcp", 443).Allowed {
			t.Errorf("expected EvaluateDomain(%s) DENIED by 0.0.0.0/0", shadowed)
		}
	}
	for _, surviving := range []string{"v6.example", "v6loop.internal", "v6loop127.internal", "v6loop104.internal"} {
		if !peV4Only.EvaluateDNS(surviving).Allowed {
			t.Errorf("expected EvaluateDNS(%s) to survive 0.0.0.0/0 deny", surviving)
		}
		if !peV4Only.EvaluateDomain(surviving, "tcp", 443).Allowed {
			t.Errorf("expected EvaluateDomain(%s) to survive 0.0.0.0/0 deny", surviving)
		}
	}

	// 5. ::/127 CIDR allow after deny("0.0.0.0/0") preserves HasEarlierCIDRAllow / HasUninspectedCIDRAllow.
	peV6LoopCIDR, err := NewPolicyEngine(PolicyConfig{
		Egress: []EgressRule{
			{CIDRs: []string{"0.0.0.0/0"}, Action: "deny"},
			{CIDRs: []string{"::/127"}, Action: "allow"},
			{Domains: []string{"v6loop.internal"}, Action: "deny"},
		},
	})
	if err != nil {
		t.Fatalf("NewPolicyEngine v6loop CIDR: %v", err)
	}
	v6LoopDom := peV6LoopCIDR.EvaluateDomain("v6loop.internal", "tcp", 443)
	if v6LoopDom.Allowed || !v6LoopDom.HasEarlierCIDRAllow || !v6LoopDom.HasUninspectedCIDRAllow {
		t.Errorf("expected ::/127 CIDR allow to stay unshadowed in EvaluateDomain, got %+v", v6LoopDom)
	}

	// 6. Unmatched domains must return default egress deny (RuleIndex=-1), not unrelated target/CIDR deny rules,
	//    and shadowed rules must attribute the exact overlapping-port deny rule.
	peAttr, err := NewPolicyEngine(PolicyConfig{
		Egress: []EgressRule{
			{CIDRs: []string{"lan"}, Action: "deny"},
			{CIDRs: []string{"10.0.0.0/8"}, Action: "deny", Ports: []int{80}},
			{CIDRs: []string{"10.0.0.0/8"}, Action: "deny", Ports: []int{443}},
			{Domains: []string{"example.com"}, Action: "allow"},
			{Domains: []string{"svc.internal"}, CIDRs: []string{"10.0.0.0/8"}, Action: "allow", Ports: []int{443}},
		},
	})
	if err != nil {
		t.Fatalf("NewPolicyEngine attribution: %v", err)
	}
	if d := peAttr.EvaluateDNS("unlisted.example"); d.Allowed || d.RuleIndex != -1 || d.Reason != "default egress deny" {
		t.Errorf("expected default egress deny for unlisted.example DNS, got %+v", d)
	}
	if d := peAttr.EvaluateDomain("unlisted.example", "tcp", 443); d.Allowed || d.RuleIndex != -1 || d.Reason != "default egress deny" {
		t.Errorf("expected default egress deny for unlisted.example Domain, got %+v", d)
	}
	// svc.internal (port 443, cidrs=10.0.0.0/8) is shadowed by rule 0 (deny LAN) and rule 2 (port 443);
	// rule 1 (port 80) does NOT overlap port 443. Check pure CIDR port-disjoint attribution as well.
	pePortAttr, err := NewPolicyEngine(PolicyConfig{
		Egress: []EgressRule{
			{CIDRs: []string{"10.0.0.0/8"}, Action: "deny", Ports: []int{80}},
			{CIDRs: []string{"10.0.0.0/8"}, Action: "deny", Ports: []int{443}},
			{Domains: []string{"svc.internal"}, CIDRs: []string{"10.0.0.0/8"}, Action: "allow", Ports: []int{443}},
		},
	})
	if err != nil {
		t.Fatalf("NewPolicyEngine port attribution: %v", err)
	}
	if d := pePortAttr.EvaluateDNS("svc.internal"); d.Allowed || d.RuleIndex != 1 {
		t.Errorf("expected EvaluateDNS(svc.internal) attributed to rule 1 (port 443), got %+v", d)
	}
	if d := pePortAttr.EvaluateDomain("svc.internal", "tcp", 443); d.Allowed || d.RuleIndex != 1 {
		t.Errorf("expected EvaluateDomain(svc.internal) attributed to rule 1 (port 443), got %+v", d)
	}

	// 7. Wrong-family ::/0 before 0.0.0.0/0 must attribute IPv4-only domain+cidrs deny to rule 1 (0.0.0.0/0), not rule 0 (::/0).
	peFamAttr, err := NewPolicyEngine(PolicyConfig{
		Egress: []EgressRule{
			{CIDRs: []string{"::/0"}, Action: "deny"},
			{CIDRs: []string{"0.0.0.0/0"}, Action: "deny"},
			{Domains: []string{"svc.internal"}, CIDRs: []string{"10.0.0.0/8"}, Action: "allow"},
		},
	})
	if err != nil {
		t.Fatalf("NewPolicyEngine family attribution: %v", err)
	}
	if d := peFamAttr.EvaluateDNS("svc.internal"); d.Allowed || d.RuleIndex != 1 {
		t.Errorf("expected EvaluateDNS(svc.internal) attributed to rule 1 (0.0.0.0/0), got %+v", d)
	}
	if d := peFamAttr.EvaluateDomain("svc.internal", "tcp", 443); d.Allowed || d.RuleIndex != 1 {
		t.Errorf("expected EvaluateDomain(svc.internal) attributed to rule 1 (0.0.0.0/0), got %+v", d)
	}

	// 8. Shadowed domain allow rule ahead of reachable target/CIDR allow must NOT poison
	//    seenDomainAllow in EvaluateDirectIPWithHost (must agree with EvaluateDomain's HasUninspectedCIDRAllow).
	for _, tc := range []struct {
		name  string
		rules []EgressRule
		addr  string
	}{
		{
			name: "deny_lan_shadows_domain_lan_before_allow_public",
			rules: []EgressRule{
				{CIDRs: []string{"lan"}, Action: "deny", Ports: []int{443}},
				{Domains: []string{"api.corp"}, CIDRs: []string{"lan"}, Action: "allow", Ports: []int{443}},
				{CIDRs: []string{"public"}, Action: "allow", Ports: []int{443}},
			},
			addr: "93.184.216.34",
		},
		{
			name: "deny_cidr_shadows_domain_cidr_before_allow_public",
			rules: []EgressRule{
				{CIDRs: []string{"10.24.0.0/16"}, Action: "deny", Ports: []int{443}},
				{Domains: []string{"api.corp"}, CIDRs: []string{"10.24.0.0/16"}, Action: "allow", Ports: []int{443}},
				{CIDRs: []string{"public"}, Action: "allow", Ports: []int{443}},
			},
			addr: "93.184.216.34",
		},
		{
			name: "deny_public_shadows_domain_default_before_allow_lan",
			rules: []EgressRule{
				{CIDRs: []string{"public"}, Action: "deny", Ports: []int{443}},
				{Domains: []string{"api.corp"}, Action: "allow", Ports: []int{443}},
				{CIDRs: []string{"lan"}, Action: "allow", Ports: []int{443}},
			},
			addr: "10.0.0.5",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pe, err := NewPolicyEngine(PolicyConfig{Egress: tc.rules})
			if err != nil {
				t.Fatalf("NewPolicyEngine: %v", err)
			}
			domDec := pe.EvaluateDomain("api.corp", "tcp", 443)
			if !domDec.Allowed || !domDec.HasUninspectedCIDRAllow || domDec.RuleIndex != 2 {
				t.Fatalf("EvaluateDomain = %+v, want Allowed=true HasUninspectedCIDRAllow=true RuleIndex=2", domDec)
			}
			ipHostDec := pe.EvaluateDirectIPWithHost(netip.MustParseAddr(tc.addr), "api.corp", "tcp", 443)
			if !ipHostDec.Allowed || !ipHostDec.UninspectedCIDRAllow || ipHostDec.RuleIndex != 2 {
				t.Fatalf("EvaluateDirectIPWithHost = %+v, want Allowed=true UninspectedCIDRAllow=true RuleIndex=2", ipHostDec)
			}
		})
	}
}
