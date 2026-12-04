package netstack

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ErrStalePolicyGeneration is returned when a policy update carries a generation
// less than or equal to the already-committed generation.
var ErrStalePolicyGeneration = errors.New("stale policy generation")

// Decision is the result of evaluating an egress or ingress policy check.
type Decision struct {
	Allowed                 bool
	Reason                  string
	RuleIndex               int  // index of matched rule, or -1 if default_egress applied
	ExplicitCIDRAllow       bool // true when matched by an explicit CIDR allow rule
	UninspectedCIDRAllow    bool // true when ExplicitCIDRAllow and no applicable domain deny precedes RuleIndex
	HasEarlierCIDRAllow     bool // true when an applicable CIDR allow rule could match before (or on) the domain match
	HasUninspectedCIDRAllow bool // true when an applicable CIDR allow rule precedes any domain deny before (or on) the domain match
}

// NetworkEvent records an allow/deny decision for debugging and auditing.
type NetworkEvent struct {
	Seq       uint64 `json:"seq,omitempty"`
	Timestamp string `json:"timestamp"`
	Direction string `json:"direction"` // "egress", "dns", "ingress"
	Protocol  string `json:"protocol"`
	Target    string `json:"target"`
	Port      uint16 `json:"port,omitempty"`
	Source    string `json:"source,omitempty"`
	Allowed   bool   `json:"allowed"`
	Reason    string `json:"reason"`
}

type sequencedEvent struct {
	seq uint64
	ev  NetworkEvent
}

type eventRing struct {
	buf   []sequencedEvent
	next  int
	count int
}

func newEventRing(capacity int) eventRing {
	return eventRing{buf: make([]sequencedEvent, capacity)}
}

func (r *eventRing) push(ev sequencedEvent) {
	if len(r.buf) == 0 {
		return
	}
	r.buf[r.next] = ev
	r.next = (r.next + 1) % len(r.buf)
	if r.count < len(r.buf) {
		r.count++
	}
}

func (r *eventRing) snapshot() []sequencedEvent {
	out := make([]sequencedEvent, r.count)
	start := (r.next - r.count + len(r.buf)) % len(r.buf)
	for i := 0; i < r.count; i++ {
		out[i] = r.buf[(start+i)%len(r.buf)]
	}
	return out
}

type compiledRule struct {
	domains  []string
	prefixes []netip.Prefix
	ports    map[uint16]struct{}
	protocol string // "any", "tcp", "udp"
	allow    bool
}

// PolicyEngine evaluates egress rules and records recent audit events.
// Safe for concurrent reads and hot policy swaps via Update.
type PolicyEngine struct {
	mu            sync.RWMutex
	defaultAllow  bool
	blockPrivate  bool
	inspectSNI    bool
	hasDomainDeny bool
	rules         []compiledRule
	generation    uint64
	version       atomic.Uint64

	eventsMu    sync.Mutex
	eventSeq    uint64
	allowEvents eventRing
	denyEvents  eventRing
}

// privatePrefixes covers loopback, RFC1918, link-local (including cloud IMDS 169.254.169.254),
// Azure WireServer (168.63.129.16), CGNAT, benchmarking/fake-IP, IANA special-purpose/TEST-NET,
// multicast, unspecified, IPv6 ULA/link-local/loopback, local-use NAT64 (RFC 8215), deprecated
// site-local, discard, and documentation prefixes.
//
// IPv6 transition prefixes that embed arbitrary IPv4 addresses (well-known NAT64 64:ff9b::/96,
// 6to4 2002::/16, Teredo 2001::/32, and IPv4-compatible ::/96) are deliberately excluded from
// privatePrefixes and classified by their embedded IPv4 address so explicitly allowing a
// transition prefix (e.g. 64:ff9b::/96 on a DNS64 host) never disables block_private for
// embedded RFC1918 or cloud metadata (169.254.169.254) addresses.
var privatePrefixes = mustParsePrefixes([]string{
	"0.0.0.0/8",
	"10.0.0.0/8",
	"100.64.0.0/10",
	"127.0.0.0/8",
	"168.63.129.16/32", // Azure WireServer
	"169.254.0.0/16",   // Link-local / cloud IMDS
	"172.16.0.0/12",
	"192.0.0.0/24",     // IETF Protocol Assignments
	"192.0.2.0/24",     // TEST-NET-1
	"192.88.99.0/24",   // 6to4 Relay Anycast
	"192.168.0.0/16",
	"198.18.0.0/15",    // Benchmarking / synthetic FakeIP range
	"198.51.100.0/24",  // TEST-NET-2
	"203.0.113.0/24",   // TEST-NET-3
	"224.0.0.0/4",      // Multicast
	"240.0.0.0/4",      // Reserved / Broadcast
	"::/128",           // Unspecified
	"::1/128",          // IPv6 Loopback
	"64:ff9b:1::/48",   // Local-Use NAT64 (RFC 8215)
	"100::/64",         // Discard-Only (RFC 6666)
	"2001:db8::/32",    // Documentation
	"fc00::/7",         // IPv6 ULA
	"fe80::/10",        // IPv6 Link-Local
	"fec0::/10",        // Deprecated IPv6 Site-Local
	"ff00::/8",         // IPv6 Multicast
})

var (
	nat64WellKnown = netip.MustParsePrefix("64:ff9b::/96")
	sixToFour      = netip.MustParsePrefix("2002::/16")
	teredoPrefix   = netip.MustParsePrefix("2001::/32")
	ipv4Compat     = netip.MustParsePrefix("::/96")
)

func mustParsePrefixes(raw []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		out = append(out, netip.MustParsePrefix(s).Masked())
	}
	return out
}

// IsPrivateAddr returns true if addr falls in any loopback, private, link-local,
// cloud metadata (IMDS / Azure WireServer), multicast, non-global-unicast, or
// reserved range, or embeds a private/reserved IPv4 address via NAT64, 6to4,
// Teredo, or IPv4-compatible IPv6. Unmaps IPv4-mapped IPv6 first.
func IsPrivateAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() {
		return true
	}
	for _, p := range privatePrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	// Classify IPv6 transition addresses by their embedded IPv4 address(es).
	if addr.Is6() {
		b := addr.As16()
		switch {
		case nat64WellKnown.Contains(addr) || ipv4Compat.Contains(addr):
			v4 := netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
			return IsPrivateAddr(v4)
		case sixToFour.Contains(addr):
			v4 := netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]})
			return IsPrivateAddr(v4)
		case teredoPrefix.Contains(addr):
			clientV4 := netip.AddrFrom4([4]byte{^b[12], ^b[13], ^b[14], ^b[15]})
			serverV4 := netip.AddrFrom4([4]byte{b[4], b[5], b[6], b[7]})
			return IsPrivateAddr(clientV4) || IsPrivateAddr(serverV4)
		}
	}
	return false
}

// isPrivatePrefix returns true iff every address covered by p is strictly inside
// private/reserved space (e.g. 10.1.0.0/16, 169.254.169.254/32, or
// 64:ff9b::10.0.0.0/104, but NOT 0.0.0.0/0 or broad transition prefixes like
// 64:ff9b::/96, 2002::/16, or 2001::/32).
func isPrivatePrefix(p netip.Prefix) bool {
	if !p.IsValid() {
		return false
	}
	p = p.Masked()
	for _, priv := range privatePrefixes {
		if priv.Addr().Is4() == p.Addr().Is4() && priv.Contains(p.Addr()) && p.Bits() >= priv.Bits() {
			return true
		}
	}
	if p.Addr().Is6() {
		b := p.Addr().As16()
		switch {
		case (nat64WellKnown.Contains(p.Addr()) || ipv4Compat.Contains(p.Addr())) && p.Bits() > 96:
			v4 := netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
			return isPrivatePrefix(netip.PrefixFrom(v4, p.Bits()-96).Masked())
		case sixToFour.Contains(p.Addr()) && p.Bits() > 16:
			v4 := netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]})
			v4Bits := min(32, p.Bits()-16)
			return isPrivatePrefix(netip.PrefixFrom(v4, v4Bits).Masked())
		case teredoPrefix.Contains(p.Addr()) && p.Bits() == 128:
			return IsPrivateAddr(p.Addr())
		}
	}
	return false
}

// NewPolicyEngine compiles cfg into an active PolicyEngine.
func NewPolicyEngine(cfg PolicyConfig) (*PolicyEngine, error) {
	pe := &PolicyEngine{
		allowEvents: newEventRing(250),
		denyEvents:  newEventRing(250),
	}
	if err := pe.Update(cfg); err != nil {
		return nil, err
	}
	return pe, nil
}

// Update atomically replaces the compiled policy rules and increments Version().
func (pe *PolicyEngine) Update(cfg PolicyConfig) error {
	defaultAction := strings.ToLower(strings.TrimSpace(cfg.DefaultEgress))
	if defaultAction == "" {
		defaultAction = "deny"
	}
	if defaultAction != "allow" && defaultAction != "deny" {
		return fmt.Errorf("invalid default_egress %q: expected 'allow' or 'deny'", cfg.DefaultEgress)
	}

	compiled := make([]compiledRule, 0, len(cfg.Egress))
	hasDomainDeny := false
	for i, r := range cfg.Egress {
		cr, err := compileRule(r)
		if err != nil {
			return fmt.Errorf("egress[%d]: %w", i, err)
		}
		if !cr.allow && len(cr.domains) > 0 {
			hasDomainDeny = true
		}
		compiled = append(compiled, cr)
	}

	pe.mu.Lock()
	if (cfg.Generation > 0 || pe.generation > 0) && cfg.Generation <= pe.generation {
		curGen := pe.generation
		pe.mu.Unlock()
		return fmt.Errorf("%w: got %d, current is %d", ErrStalePolicyGeneration, cfg.Generation, curGen)
	}
	pe.defaultAllow = defaultAction == "allow"
	pe.blockPrivate = cfg.blockPrivate()
	pe.inspectSNI = cfg.inspectSNI()
	pe.hasDomainDeny = hasDomainDeny
	pe.rules = compiled
	if cfg.Generation > 0 {
		pe.generation = cfg.Generation
	}
	pe.version.Add(1)
	pe.mu.Unlock()
	return nil
}

// Generation returns the latest committed client policy generation.
func (pe *PolicyEngine) Generation() uint64 {
	pe.mu.RLock()
	defer pe.mu.RUnlock()
	return pe.generation
}

// Version returns a monotonically increasing counter bumped on every policy update.
func (pe *PolicyEngine) Version() uint64 {
	return pe.version.Load()
}

// HasDomainDeny reports whether any active rule denies traffic by domain name.
func (pe *PolicyEngine) HasDomainDeny() bool {
	pe.mu.RLock()
	defer pe.mu.RUnlock()
	return pe.hasDomainDeny
}

// HasPrecedingDomainDeny reports whether any domain-based deny rule applicable
// to (proto, port) precedes beforeRuleIdx (pass -1 to inspect all rules, e.g.
// when no explicit CIDR rule matched and default_egress applied).
func (pe *PolicyEngine) HasPrecedingDomainDeny(proto string, port uint16, beforeRuleIdx int) bool {
	proto = strings.ToLower(proto)
	pe.mu.RLock()
	defer pe.mu.RUnlock()

	limit := len(pe.rules)
	if beforeRuleIdx >= 0 && beforeRuleIdx < limit {
		limit = beforeRuleIdx
	}
	for i := 0; i < limit; i++ {
		r := pe.rules[i]
		if !r.allow && len(r.domains) > 0 && r.matchesProtoPort(proto, port) {
			return true
		}
	}
	return false
}

// EvaluateDomainAndIP evaluates an outbound flow targeting both a known domain
// and a resolved upstream IP against the ordered rule list (first match wins).
func (pe *PolicyEngine) EvaluateDomainAndIP(
	domain string,
	addr netip.Addr,
	proto string,
	port uint16,
) Decision {
	return pe.EvaluateDirectIPWithHost(addr, domain, proto, port)
}

func compileRule(r EgressRule) (compiledRule, error) {
	action := strings.ToLower(strings.TrimSpace(r.Action))
	if action == "" {
		action = "allow"
	}
	if action != "allow" && action != "deny" {
		return compiledRule{}, fmt.Errorf("invalid action %q", r.Action)
	}

	proto := strings.ToLower(strings.TrimSpace(r.Protocol))
	if proto == "" {
		proto = "any"
	}
	if proto != "any" && proto != "tcp" && proto != "udp" {
		return compiledRule{}, fmt.Errorf("invalid protocol %q", r.Protocol)
	}

	domains := make([]string, 0, len(r.Domains))
	for _, d := range r.Domains {
		norm := normalizeDomain(d)
		if norm == "" {
			return compiledRule{}, fmt.Errorf("empty domain pattern")
		}
		for i := 0; i < len(norm); i++ {
			if norm[i] >= 0x80 {
				return compiledRule{}, fmt.Errorf("non-ASCII domain pattern %q: encode internationalized domains as IDNA A-labels (punycode)", d)
			}
		}
		if norm != "*" {
			check := norm
			if strings.HasPrefix(check, "*.") {
				check = check[2:]
			}
			if !isValidASCIIHostname(check) {
				return compiledRule{}, fmt.Errorf("invalid domain pattern %q", d)
			}
		}
		domains = append(domains, norm)
	}

	prefixes := make([]netip.Prefix, 0, len(r.CIDRs))
	for _, c := range r.CIDRs {
		p, err := parseCIDROrIP(c)
		if err != nil {
			return compiledRule{}, err
		}
		prefixes = append(prefixes, p)
	}

	if len(domains) == 0 && len(prefixes) == 0 {
		return compiledRule{}, fmt.Errorf("egress rule must specify at least one domain or CIDR")
	}

	var ports map[uint16]struct{}
	if len(r.Ports) > 0 {
		ports = make(map[uint16]struct{}, len(r.Ports))
		for _, port := range r.Ports {
			if port < 1 || port > 65535 {
				return compiledRule{}, fmt.Errorf("invalid port %d", port)
			}
			ports[uint16(port)] = struct{}{}
		}
	}

	return compiledRule{
		domains:  domains,
		prefixes: prefixes,
		ports:    ports,
		protocol: proto,
		allow:    action == "allow",
	}, nil
}

// BlockPrivate reports whether private/IMDS IP protection is enabled.
func (pe *PolicyEngine) BlockPrivate() bool {
	pe.mu.RLock()
	defer pe.mu.RUnlock()
	return pe.blockPrivate
}

// InspectSNI reports whether TLS SNI / HTTP Host verification is enabled.
func (pe *PolicyEngine) InspectSNI() bool {
	pe.mu.RLock()
	defer pe.mu.RUnlock()
	return pe.inspectSNI
}

// MatchDomain checks if host matches pattern (exact, "*", or "*.example.com").
// Wildcard "*.example.com" matches subdomains ("a.example.com", "a.b.example.com")
// and does NOT match the bare apex "example.com".
func MatchDomain(pattern, host string) bool {
	pattern = normalizeDomain(pattern)
	host = normalizeDomain(host)
	if pattern == "" || host == "" {
		return false
	}
	if pattern == "*" {
		return true
	}
	if strings.HasPrefix(pattern, "*.") {
		suffix := pattern[1:] // ".example.com"
		return len(host) > len(suffix) && strings.HasSuffix(host, suffix)
	}
	return host == pattern
}

// EvaluateDNS decides whether the guest is permitted to resolve a domain name.
// A domain is allowed at DNS time iff at least one (protocol, port) tuple for
// that domain survives earlier domain deny rules and is permitted by either a
// matching domain allow rule or default_egress="allow". Completely shadowed
// allow rules therefore never trigger host DNS lookups.
func (pe *PolicyEngine) EvaluateDNS(domain string) Decision {
	host := normalizeDomain(domain)
	pe.mu.RLock()
	defer pe.mu.RUnlock()

	type protoCoverage struct {
		allDenied   bool
		deniedPorts map[uint16]struct{}
	}
	denies := [2]protoCoverage{} // 0: tcp, 1: udp
	protosFor := func(proto string) []int {
		switch proto {
		case "tcp":
			return []int{0}
		case "udp":
			return []int{1}
		default:
			return []int{0, 1}
		}
	}

	firstDenyIdx := -1
	for i, r := range pe.rules {
		if len(r.domains) == 0 || !matchesAnyDomain(r.domains, host) {
			continue
		}
		if r.allow {
			for _, pidx := range protosFor(r.protocol) {
				cov := &denies[pidx]
				if cov.allDenied {
					continue
				}
				if len(r.ports) == 0 {
					return Decision{Allowed: true, Reason: "matched egress allow rule", RuleIndex: i}
				}
				for p := range r.ports {
					if _, denied := cov.deniedPorts[p]; !denied {
						return Decision{Allowed: true, Reason: "matched egress allow rule", RuleIndex: i}
					}
				}
			}
			continue
		}

		if firstDenyIdx < 0 {
			firstDenyIdx = i
		}
		for _, pidx := range protosFor(r.protocol) {
			cov := &denies[pidx]
			if cov.allDenied {
				continue
			}
			if len(r.ports) == 0 {
				cov.allDenied = true
				cov.deniedPorts = nil
				continue
			}
			if cov.deniedPorts == nil {
				cov.deniedPorts = make(map[uint16]struct{}, len(r.ports))
			}
			for p := range r.ports {
				cov.deniedPorts[p] = struct{}{}
			}
			if len(cov.deniedPorts) == 65535 {
				cov.allDenied = true
				cov.deniedPorts = nil
			}
		}
		if denies[0].allDenied && denies[1].allDenied {
			return Decision{Allowed: false, Reason: "matched egress deny rule", RuleIndex: firstDenyIdx}
		}
	}

	if pe.defaultAllow {
		return Decision{Allowed: true, Reason: "default egress allow", RuleIndex: -1}
	}
	if firstDenyIdx >= 0 {
		return Decision{Allowed: false, Reason: "matched egress deny rule", RuleIndex: firstDenyIdx}
	}
	return Decision{Allowed: false, Reason: "default egress deny", RuleIndex: -1}
}

// EvaluateDomain checks whether an outbound connection to (domain, proto, port) is permitted.
// Also atomically reports whether an applicable CIDR allow rule exists before (or on,
// for mixed domain+CIDR allow rules) the matched rule, and whether such a CIDR allow rule
// precedes any applicable domain deny rule (allowing an uninspected CIDR splice).
func (pe *PolicyEngine) EvaluateDomain(domain, proto string, port uint16) Decision {
	host := normalizeDomain(domain)
	proto = strings.ToLower(proto)

	pe.mu.RLock()
	defer pe.mu.RUnlock()

	seenDomainDeny := false
	hasEarlierCIDRAllow := false
	hasUninspectedCIDRAllow := false

	for i, r := range pe.rules {
		if !r.matchesProtoPort(proto, port) {
			continue
		}
		if !r.allow {
			if len(r.domains) > 0 {
				if matchesAnyDomain(r.domains, host) {
					return Decision{
						Allowed:                 false,
						Reason:                  "matched egress domain deny rule",
						RuleIndex:               i,
						HasEarlierCIDRAllow:     hasEarlierCIDRAllow,
						HasUninspectedCIDRAllow: hasUninspectedCIDRAllow,
					}
				}
				seenDomainDeny = true
			}
			continue
		}
		if len(r.prefixes) > 0 {
			hasEarlierCIDRAllow = true
			if !seenDomainDeny {
				hasUninspectedCIDRAllow = true
			}
		}
		if len(r.domains) > 0 && matchesAnyDomain(r.domains, host) {
			return Decision{
				Allowed:                 true,
				Reason:                  "matched egress domain allow rule",
				RuleIndex:               i,
				HasEarlierCIDRAllow:     hasEarlierCIDRAllow,
				HasUninspectedCIDRAllow: hasUninspectedCIDRAllow,
			}
		}
	}

	if pe.defaultAllow {
		return Decision{
			Allowed:                 true,
			Reason:                  "default egress allow",
			RuleIndex:               -1,
			HasEarlierCIDRAllow:     hasEarlierCIDRAllow,
			HasUninspectedCIDRAllow: hasUninspectedCIDRAllow,
		}
	}
	return Decision{
		Allowed:                 false,
		Reason:                  "default egress deny",
		RuleIndex:               -1,
		HasEarlierCIDRAllow:     hasEarlierCIDRAllow,
		HasUninspectedCIDRAllow: hasUninspectedCIDRAllow,
	}
}

// EvaluateIP checks whether a direct-IP outbound connection to (addr, proto, port) is permitted.
// When block_private is enabled, broad CIDR allow rules such as 0.0.0.0/0 never permit
// private/IMDS addresses — only an allow rule whose matching prefix is itself strictly
// contained within private/reserved space (e.g. 10.1.0.0/16 or 169.254.169.254/32) overrides it.
func (pe *PolicyEngine) EvaluateIP(addr netip.Addr, proto string, port uint16) Decision {
	addr = addr.Unmap()
	proto = strings.ToLower(proto)
	isPriv := IsPrivateAddr(addr)

	pe.mu.RLock()
	defer pe.mu.RUnlock()

	seenDomainDeny := false
	for i, r := range pe.rules {
		if !r.matchesProtoPort(proto, port) {
			continue
		}
		if !r.allow && len(r.domains) > 0 {
			seenDomainDeny = true
		}
		if len(r.prefixes) == 0 {
			continue
		}
		matchedPrefix, ok := matchingPrefix(r.prefixes, addr)
		if !ok {
			continue
		}
		if !r.allow {
			return Decision{Allowed: false, Reason: "matched egress CIDR deny rule", RuleIndex: i}
		}
		if pe.blockPrivate && isPriv && !isPrivatePrefix(matchedPrefix) {
			// Broad prefix (e.g. 0.0.0.0/0) must not silently bypass block_private.
			continue
		}
		return Decision{
			Allowed:              true,
			Reason:               "matched egress CIDR allow rule",
			RuleIndex:            i,
			ExplicitCIDRAllow:    true,
			UninspectedCIDRAllow: !seenDomainDeny,
		}
	}

	if pe.blockPrivate && isPriv {
		return Decision{Allowed: false, Reason: "blocked private/reserved IP", RuleIndex: -1}
	}
	if pe.defaultAllow {
		return Decision{Allowed: true, Reason: "default egress allow", RuleIndex: -1}
	}
	return Decision{Allowed: false, Reason: "default egress deny", RuleIndex: -1}
}

// EvaluateDirectIPWithHost evaluates a direct-IP connection whose L7 hostname
// (TLS SNI or HTTP Host) has been inspected, honoring exact first-match-wins
// precedence across both domain and CIDR rules.
func (pe *PolicyEngine) EvaluateDirectIPWithHost(
	addr netip.Addr,
	l7Host string,
	proto string,
	port uint16,
) Decision {
	addr = addr.Unmap()
	host := normalizeDomain(l7Host)
	proto = strings.ToLower(proto)
	isPriv := IsPrivateAddr(addr)

	pe.mu.RLock()
	defer pe.mu.RUnlock()

	seenDomainDeny := false
	for i, r := range pe.rules {
		if !r.matchesProtoPort(proto, port) {
			continue
		}
		if !r.allow {
			if len(r.domains) > 0 {
				seenDomainDeny = true
				if host != "" && matchesAnyDomain(r.domains, host) {
					return Decision{Allowed: false, Reason: "matched egress domain deny rule", RuleIndex: i}
				}
			}
			if len(r.prefixes) > 0 {
				if _, ok := matchingPrefix(r.prefixes, addr); ok {
					return Decision{Allowed: false, Reason: "matched egress CIDR deny rule", RuleIndex: i}
				}
			}
			continue
		}
		if len(r.prefixes) > 0 {
			if matchedPrefix, ok := matchingPrefix(r.prefixes, addr); ok {
				if !pe.blockPrivate || !isPriv || isPrivatePrefix(matchedPrefix) {
					return Decision{
						Allowed:              true,
						Reason:               "matched egress CIDR allow rule",
						RuleIndex:            i,
						ExplicitCIDRAllow:    true,
						UninspectedCIDRAllow: !seenDomainDeny,
					}
				}
			}
		}
		if host != "" && len(r.domains) > 0 && matchesAnyDomain(r.domains, host) {
			if !pe.blockPrivate || !isPriv {
				return Decision{Allowed: true, Reason: "matched egress domain allow rule", RuleIndex: i}
			}
		}
	}

	if pe.blockPrivate && isPriv {
		return Decision{Allowed: false, Reason: "blocked private/reserved IP", RuleIndex: -1}
	}
	if pe.defaultAllow {
		return Decision{Allowed: true, Reason: "default egress allow", RuleIndex: -1}
	}
	return Decision{Allowed: false, Reason: "default egress deny", RuleIndex: -1}
}

// EvaluateResolvedIP validates an upstream IP resolved from a domain right before dialing,
// honoring ordered first-match-wins precedence relative to domainRuleIdx (pass -1 if the
// domain was allowed by default_egress rather than an explicit rule).
//
// Rules earlier than domainRuleIdx with matching CIDRs take precedence (both allow and deny).
// When block_private is enabled, private/metadata IPs are always blocked unless explicitly
// permitted by a higher-priority allow rule whose prefix is strictly private-scoped.
func (pe *PolicyEngine) EvaluateResolvedIP(
	addr netip.Addr,
	proto string,
	port uint16,
	domainRuleIdx int,
) Decision {
	addr = addr.Unmap()
	proto = strings.ToLower(proto)
	isPriv := IsPrivateAddr(addr)

	pe.mu.RLock()
	defer pe.mu.RUnlock()

	limit := len(pe.rules)
	if domainRuleIdx >= 0 && domainRuleIdx < limit {
		limit = domainRuleIdx
	}

	for i := 0; i < limit; i++ {
		r := pe.rules[i]
		if !r.matchesProtoPort(proto, port) || len(r.prefixes) == 0 {
			continue
		}
		matchedPrefix, ok := matchingPrefix(r.prefixes, addr)
		if !ok {
			continue
		}
		if !r.allow {
			return Decision{Allowed: false, Reason: "resolved IP matched CIDR deny rule", RuleIndex: i}
		}
		if pe.blockPrivate && isPriv && !isPrivatePrefix(matchedPrefix) {
			continue
		}
		return Decision{Allowed: true, Reason: "resolved IP matched CIDR allow rule", RuleIndex: i}
	}

	if pe.blockPrivate && isPriv {
		return Decision{Allowed: false, Reason: "resolved IP is private/reserved (SSRF protection)", RuleIndex: -1}
	}
	return Decision{Allowed: true, Reason: "resolved IP allowed", RuleIndex: domainRuleIdx}
}

func (r compiledRule) matchesProtoPort(proto string, port uint16) bool {
	if r.protocol != "any" && r.protocol != proto {
		return false
	}
	if len(r.ports) > 0 {
		if _, ok := r.ports[port]; !ok {
			return false
		}
	}
	return true
}

func matchesAnyDomain(patterns []string, host string) bool {
	for _, p := range patterns {
		if MatchDomain(p, host) {
			return true
		}
	}
	return false
}

func matchingPrefix(prefixes []netip.Prefix, addr netip.Addr) (netip.Prefix, bool) {
	var best netip.Prefix
	found := false
	for _, p := range prefixes {
		if !p.Contains(addr) {
			continue
		}
		if !found || p.Bits() > best.Bits() || (p.Bits() == best.Bits() && isPrivatePrefix(p) && !isPrivatePrefix(best)) {
			best = p
			found = true
		}
	}
	return best, found
}

// RecordEvent appends an event to separate allow/deny circular ring buffers so high-volume
// allowed traffic cannot flush deny records or contend with policy rule evaluations.
func (pe *PolicyEngine) RecordEvent(ev NetworkEvent) {
	if ev.Timestamp == "" {
		ev.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	pe.eventsMu.Lock()
	pe.eventSeq++
	ev.Seq = pe.eventSeq
	se := sequencedEvent{seq: pe.eventSeq, ev: ev}
	if ev.Allowed {
		pe.allowEvents.push(se)
	} else {
		pe.denyEvents.push(se)
	}
	pe.eventsMu.Unlock()
}

// Events returns a chronological snapshot copy of recorded audit events.
func (pe *PolicyEngine) Events() []NetworkEvent {
	pe.eventsMu.Lock()
	allows := pe.allowEvents.snapshot()
	denies := pe.denyEvents.snapshot()
	pe.eventsMu.Unlock()

	out := make([]NetworkEvent, 0, len(allows)+len(denies))
	i, j := 0, 0
	for i < len(allows) && j < len(denies) {
		if allows[i].seq < denies[j].seq {
			out = append(out, allows[i].ev)
			i++
		} else {
			out = append(out, denies[j].ev)
			j++
		}
	}
	for ; i < len(allows); i++ {
		out = append(out, allows[i].ev)
	}
	for ; j < len(denies); j++ {
		out = append(out, denies[j].ev)
	}
	return out
}
