package netstack

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
)

// ErrStalePolicyGeneration is returned when a policy update carries a generation
// less than or equal to the already-committed generation.
var ErrStalePolicyGeneration = errors.New("stale policy generation")

// Decision is the result of evaluating an egress or ingress policy check.
type Decision struct {
	Allowed                 bool
	Reason                  string
	RuleIndex               int  // index of matched rule, or -1 if default applied
	ExplicitCIDRAllow       bool // true when matched by an explicit CIDR allow rule
	UninspectedCIDRAllow    bool // true when ExplicitCIDRAllow and no applicable domain deny precedes RuleIndex
	HasEarlierCIDRAllow     bool // true when an applicable CIDR allow rule could match before (or on) the domain match
	HasUninspectedCIDRAllow bool // true when an applicable CIDR allow rule precedes any domain deny before (or on) the domain match
}

type compiledRule struct {
	targetPublic bool
	targetLAN    bool
	domains      []string
	prefixes     []netip.Prefix
	ports        map[uint16]struct{}
	protocol     string // "any", "tcp", "udp"
	allow        bool
}

func (r compiledRule) isDomainRule() bool {
	return len(r.domains) > 0
}

func (r compiledRule) hasIPScope() bool {
	return r.targetPublic || r.targetLAN || len(r.prefixes) > 0
}

type compiledIngressRule struct {
	prefixes []netip.Prefix
	ports    map[uint16]struct{}
	protocol string // "any", "tcp", "udp"
	allow    bool
}

// PolicyEngine evaluates egress and ingress firewall rules and delegates
// audit event recording to EventLog. Safe for concurrent reads and hot swaps.
type PolicyEngine struct {
	mu              sync.RWMutex
	inspectSNI      bool
	egressRules     []compiledRule
	ingressRules    []compiledIngressRule
	nat64Prefixes   []netip.Prefix
	discoveredNAT64 []netip.Prefix
	generation      uint64
	rawConfig       PolicyConfig

	events *EventLog
}

var privatePrefixes = mustParsePrefixes([]string{
	"0.0.0.0/8",
	"10.0.0.0/8",
	"100.64.0.0/10",
	"127.0.0.0/8",
	"168.63.129.16/32", // Azure WireServer
	"169.254.0.0/16",   // Link-local / cloud IMDS
	"172.16.0.0/12",
	"192.0.0.0/24",   // IETF Protocol Assignments
	"192.0.2.0/24",   // TEST-NET-1
	"192.88.99.0/24", // 6to4 Relay Anycast
	"192.168.0.0/16",
	"198.18.0.0/15",   // Benchmarking / synthetic FakeIP range
	"198.51.100.0/24", // TEST-NET-2
	"203.0.113.0/24",  // TEST-NET-3
	"224.0.0.0/4",     // Multicast
	"240.0.0.0/4",     // Reserved / Broadcast
	"::/128",          // Unspecified
	"::1/128",         // IPv6 Loopback
	"64:ff9b:1::/48",  // Local-Use NAT64 (RFC 8215)
	"100::/64",        // Discard-Only (RFC 6666)
	"2001:db8::/32",   // Documentation
	"fc00::/7",        // IPv6 ULA
	"fe80::/10",       // IPv6 Link-Local
	"fec0::/10",       // Deprecated IPv6 Site-Local
	"ff00::/8",        // IPv6 Multicast
})

var (
	// lanPrefixes covers RFC 1918 IPv4 and RFC 4193 IPv6 ULA routed private
	// networks ONLY. Host loopback, link-local/IMDS (169.254.0.0/16, fe80::/10),
	// Azure WireServer (168.63.129.16), CGNAT (100.64.0.0/10), FakeIP
	// (198.18.0.0/15), multicast, and reserved ranges are intentionally excluded.
	lanPrefixes = mustParsePrefixes([]string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"fc00::/7",
	})

	hostLoopbackPrefixes = mustParsePrefixes([]string{
		"127.0.0.0/8",
		"0.0.0.0/8",
		"::1/128",
		"::/128",
	})

	nat64WellKnown = netip.MustParsePrefix("64:ff9b::/96")
	sixToFour      = netip.MustParsePrefix("2002::/16")
	teredoPrefix   = netip.MustParsePrefix("2001::/32")
	ipv4Compat     = netip.MustParsePrefix("::/96")
	ipv6Loopback   = netip.MustParseAddr("::1")

	rfc7050IPv4A = netip.AddrFrom4([4]byte{192, 0, 0, 170})
	rfc7050IPv4B = netip.AddrFrom4([4]byte{192, 0, 0, 171})
)

func mustParsePrefixes(raw []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		out = append(out, netip.MustParsePrefix(s).Masked())
	}
	return out
}

func isValidNAT64PrefixLen(bits int) bool {
	switch bits {
	case 32, 40, 48, 56, 64, 96:
		return true
	default:
		return false
	}
}

func parseNAT64Prefix(raw string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(raw))
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid NAT64 prefix %q: %w", raw, err)
	}
	if !p.Addr().Is6() || p.Addr().Is4In6() {
		return netip.Prefix{}, fmt.Errorf("NAT64 prefix %q must be an IPv6 prefix", raw)
	}
	if !isValidNAT64PrefixLen(p.Bits()) {
		return netip.Prefix{}, fmt.Errorf("NAT64 prefix %q has unsupported length /%d (RFC 6052 allows /32, /40, /48, /56, /64, or /96)", raw, p.Bits())
	}
	return p.Masked(), nil
}

func extractRFC6052IPv4(addr netip.Addr, pl int) (netip.Addr, bool) {
	if !addr.Is6() {
		return netip.Addr{}, false
	}
	b := addr.As16()
	switch pl {
	case 32:
		return netip.AddrFrom4([4]byte{b[4], b[5], b[6], b[7]}), true
	case 40:
		return netip.AddrFrom4([4]byte{b[5], b[6], b[7], b[9]}), true
	case 48:
		return netip.AddrFrom4([4]byte{b[6], b[7], b[9], b[10]}), true
	case 56:
		return netip.AddrFrom4([4]byte{b[7], b[9], b[10], b[11]}), true
	case 64:
		return netip.AddrFrom4([4]byte{b[9], b[10], b[11], b[12]}), true
	case 96:
		return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}), true
	default:
		return netip.Addr{}, false
	}
}

func extractRFC6052IPv4Strict(addr netip.Addr, pl int) (netip.Addr, bool) {
	if !addr.Is6() {
		return netip.Addr{}, false
	}
	b := addr.As16()
	if pl <= 64 && b[8] != 0 {
		return netip.Addr{}, false
	}
	suffixStart := map[int]int{32: 9, 40: 10, 48: 11, 56: 12, 64: 13, 96: 16}[pl]
	if suffixStart == 0 {
		return netip.Addr{}, false
	}
	for i := suffixStart; i < 16; i++ {
		if b[i] != 0 {
			return netip.Addr{}, false
		}
	}
	return extractRFC6052IPv4(addr, pl)
}

func rfc6052EmbeddedV4Bits(pl, pBits int) int {
	if pBits <= pl {
		return 0
	}
	if pl == 96 {
		return min(32, pBits-96)
	}
	firstPart := 64 - pl
	if pBits <= 64 {
		return pBits - pl
	}
	if pBits <= 72 {
		return firstPart
	}
	return min(32, firstPart+(pBits-72))
}

// DiscoverRFC7050Prefixes extracts RFC 6052 NAT64 translation prefixes from
// synthesized AAAA records returned for "ipv4only.arpa." (RFC 7050 §3.1).
func DiscoverRFC7050Prefixes(addrs []net.IPAddr) []netip.Prefix {
	lengths := []int{96, 64, 56, 48, 40, 32}
	seen := make(map[netip.Prefix]struct{})
	var out []netip.Prefix
	for _, a := range addrs {
		ip, ok := netip.AddrFromSlice(a.IP)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		if !ip.Is6() {
			continue
		}
		for _, pl := range lengths {
			v4, ok := extractRFC6052IPv4Strict(ip, pl)
			if !ok {
				continue
			}
			if v4 == rfc7050IPv4A || v4 == rfc7050IPv4B {
				pfx := netip.PrefixFrom(ip, pl).Masked()
				if pfx == nat64WellKnown {
					break
				}
				if _, dup := seen[pfx]; !dup {
					seen[pfx] = struct{}{}
					out = append(out, pfx)
				}
				break
			}
		}
	}
	return out
}

type embeddedV4 struct {
	addr     netip.Addr
	baseBits int // prefix bits added to a matching IPv4 prefix for specificity ranking
	isNAT64  bool
}

// extractEmbeddedIPv4s projects any IPv4 address(es) embedded in an IPv6
// transition address (well-known/configured/discovered NAT64, IPv4-compatible,
// 6to4, or Teredo). Single source of truth used by loopback, private, subnet,
// and CIDR matching classifiers.
func extractEmbeddedIPv4s(addr netip.Addr, configured, discovered []netip.Prefix) []embeddedV4 {
	if !addr.Is6() {
		return nil
	}
	b := addr.As16()
	var out []embeddedV4

	switch {
	case nat64WellKnown.Contains(addr):
		out = append(out, embeddedV4{
			addr:     netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}),
			baseBits: 96,
			isNAT64:  true,
		})
	case ipv4Compat.Contains(addr) && addr != netip.IPv6Unspecified() && addr != ipv6Loopback:
		out = append(out, embeddedV4{
			addr:     netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}),
			baseBits: 96,
		})
	case sixToFour.Contains(addr):
		out = append(out, embeddedV4{
			addr:     netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]}),
			baseBits: 16,
		})
	case teredoPrefix.Contains(addr):
		out = append(out,
			embeddedV4{addr: netip.AddrFrom4([4]byte{^b[12], ^b[13], ^b[14], ^b[15]}), baseBits: 32},
			embeddedV4{addr: netip.AddrFrom4([4]byte{b[4], b[5], b[6], b[7]}), baseBits: 32},
		)
	}

	appendNAT64 := func(list []netip.Prefix) {
		for _, nat64 := range list {
			if nat64.Contains(addr) {
				if v4, ok := extractRFC6052IPv4(addr, nat64.Bits()); ok {
					out = append(out, embeddedV4{
						addr:     v4,
						baseBits: nat64.Bits(),
						isNAT64:  true,
					})
				}
			}
		}
	}
	appendNAT64(configured)
	appendNAT64(discovered)
	return out
}

// extractEmbeddedIPv4Prefixes returns IPv4 prefixes strictly embedded inside an
// IPv6 transition prefix p (used to verify whether an explicit CIDR allow rule
// is strictly scoped inside loopback or private space).
func extractEmbeddedIPv4Prefixes(p netip.Prefix, configured, discovered []netip.Prefix) []netip.Prefix {
	if !p.Addr().Is6() {
		return nil
	}
	b := p.Addr().As16()
	var out []netip.Prefix

	switch {
	case nat64WellKnown.Contains(p.Addr()) && p.Bits() > 96:
		v4 := netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
		out = append(out, netip.PrefixFrom(v4, p.Bits()-96).Masked())
	case ipv4Compat.Contains(p.Addr()) && p.Bits() > 96 &&
		!(p.Bits() == 128 && (p.Addr() == netip.IPv6Unspecified() || p.Addr() == ipv6Loopback)):
		v4 := netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
		out = append(out, netip.PrefixFrom(v4, p.Bits()-96).Masked())
	case sixToFour.Contains(p.Addr()) && p.Bits() > 16:
		v4 := netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]})
		out = append(out, netip.PrefixFrom(v4, min(32, p.Bits()-16)).Masked())
	case teredoPrefix.Contains(p.Addr()) && p.Bits() == 128:
		for _, e := range extractEmbeddedIPv4s(p.Addr(), nil, nil) {
			out = append(out, netip.PrefixFrom(e.addr, 32))
		}
	}

	appendNAT64 := func(list []netip.Prefix) {
		for _, nat64 := range list {
			if nat64.Contains(p.Addr()) && p.Bits() > nat64.Bits() {
				v4Bits := rfc6052EmbeddedV4Bits(nat64.Bits(), p.Bits())
				if v4Bits <= 0 {
					continue
				}
				if v4, ok := extractRFC6052IPv4(p.Addr(), nat64.Bits()); ok {
					out = append(out, netip.PrefixFrom(v4, v4Bits).Masked())
				}
			}
		}
	}
	appendNAT64(configured)
	appendNAT64(discovered)
	return out
}

func matchesAnyPrefix(list []netip.Prefix, addr netip.Addr) bool {
	for _, p := range list {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func prefixStrictlyInAny(list []netip.Prefix, p netip.Prefix) bool {
	for _, target := range list {
		if target.Addr().Is4() == p.Addr().Is4() && target.Contains(p.Addr()) && p.Bits() >= target.Bits() {
			return true
		}
	}
	return false
}

// IsHostLoopbackOrUnspecified reports whether addr targets host loopback or
// unspecified space directly or via IPv4-mapped / IPv6 transition encodings.
func IsHostLoopbackOrUnspecified(addr netip.Addr) bool {
	return isHostLoopbackWithNAT64(addr, nil, nil)
}

func isHostLoopbackWithNAT64(addr netip.Addr, configured, discovered []netip.Prefix) bool {
	if !addr.IsValid() {
		return true
	}
	addr = addr.Unmap()
	if matchesAnyPrefix(hostLoopbackPrefixes, addr) {
		return true
	}
	for _, e := range extractEmbeddedIPv4s(addr, configured, discovered) {
		if matchesAnyPrefix(hostLoopbackPrefixes, e.addr) {
			return true
		}
	}
	return false
}

func isHostLoopbackPrefixWithNAT64(p netip.Prefix, configured, discovered []netip.Prefix) bool {
	if !p.IsValid() {
		return false
	}
	p = p.Masked()
	if prefixStrictlyInAny(hostLoopbackPrefixes, p) {
		return true
	}
	for _, ep := range extractEmbeddedIPv4Prefixes(p, configured, discovered) {
		if prefixStrictlyInAny(hostLoopbackPrefixes, ep) {
			return true
		}
	}
	return false
}

func isHostLoopbackPrefixForAddrWithNAT64(p netip.Prefix, addr netip.Addr, configured, discovered []netip.Prefix) bool {
	if !p.IsValid() || !addr.IsValid() {
		return false
	}
	p = p.Masked()
	addr = addr.Unmap()

	hasLoopbackEmbedded := false
	for _, e := range extractEmbeddedIPv4s(addr, configured, discovered) {
		if !matchesAnyPrefix(hostLoopbackPrefixes, e.addr) {
			continue
		}
		hasLoopbackEmbedded = true
		if p.Addr().Is4() {
			if !p.Contains(e.addr) || !prefixStrictlyInAny(hostLoopbackPrefixes, p) {
				return false
			}
			continue
		}
		matchedEmbedded := false
		for _, ep := range extractEmbeddedIPv4Prefixes(p, configured, discovered) {
			if ep.Contains(e.addr) && prefixStrictlyInAny(hostLoopbackPrefixes, ep) {
				matchedEmbedded = true
				break
			}
		}
		if !matchedEmbedded {
			return false
		}
	}
	if hasLoopbackEmbedded {
		return true
	}
	return isHostLoopbackPrefixWithNAT64(p, configured, discovered)
}

// IsPrivateAddr reports whether addr falls in any loopback, private, link-local,
// cloud metadata (IMDS / Azure WireServer), multicast, non-global-unicast, or
// reserved range directly or via IPv6 transition/NAT64 encodings.
func IsPrivateAddr(addr netip.Addr) bool {
	return isPrivateWithNAT64(addr, nil, nil)
}

func isPrivateWithNAT64(addr netip.Addr, configured, discovered []netip.Prefix) bool {
	if !addr.IsValid() {
		return true
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || matchesAnyPrefix(privatePrefixes, addr) {
		return true
	}
	for _, e := range extractEmbeddedIPv4s(addr, configured, discovered) {
		if !e.addr.IsGlobalUnicast() || matchesAnyPrefix(privatePrefixes, e.addr) {
			return true
		}
	}
	return false
}

func isPrivatePrefixWithNAT64(p netip.Prefix, configured, discovered []netip.Prefix) bool {
	if !p.IsValid() {
		return false
	}
	p = p.Masked()
	if prefixStrictlyInAny(privatePrefixes, p) {
		return true
	}
	for _, ep := range extractEmbeddedIPv4Prefixes(p, configured, discovered) {
		if prefixStrictlyInAny(privatePrefixes, ep) {
			return true
		}
	}
	return false
}

func isPrivatePrefixForAddrWithNAT64(p netip.Prefix, addr netip.Addr, configured, discovered []netip.Prefix) bool {
	if !p.IsValid() || !addr.IsValid() {
		return false
	}
	p = p.Masked()
	addr = addr.Unmap()

	// If addr embeds any private/non-global IPv4 address (via NAT64, 6to4,
	// Teredo, or IPv4-compatible encoding), an outer IPv6 private container
	// like fc00::/7, 64:ff9b:1::/48, 2002::/16, or a whole NAT64 prefix must
	// not authorize the embedded private IPv4 — require p to explicitly scope
	// that embedded private IPv4 range.
	hasPrivateEmbedded := false
	for _, e := range extractEmbeddedIPv4s(addr, configured, discovered) {
		if e.addr.IsGlobalUnicast() && !matchesAnyPrefix(privatePrefixes, e.addr) {
			continue
		}
		hasPrivateEmbedded = true
		if p.Addr().Is4() {
			if !p.Contains(e.addr) || !prefixStrictlyInAny(privatePrefixes, p) {
				return false
			}
			continue
		}
		matchedEmbedded := false
		for _, ep := range extractEmbeddedIPv4Prefixes(p, configured, discovered) {
			if ep.Contains(e.addr) && prefixStrictlyInAny(privatePrefixes, ep) {
				matchedEmbedded = true
				break
			}
		}
		if !matchedEmbedded {
			return false
		}
	}
	if hasPrivateEmbedded {
		return true
	}
	return isPrivatePrefixWithNAT64(p, configured, discovered)
}

// IsLANAddr reports whether addr falls strictly in routed RFC 1918 / IPv6 ULA
// space (excluding loopback, link-local/IMDS, WireServer, CGNAT, FakeIP,
// multicast, and reserved ranges).
func IsLANAddr(addr netip.Addr) bool {
	return isLANWithNAT64(addr, nil, nil)
}

func isLANWithNAT64(addr netip.Addr, configured, discovered []netip.Prefix) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if isHostLoopbackWithNAT64(addr, configured, discovered) {
		return false
	}
	embedded := extractEmbeddedIPv4s(addr, configured, discovered)
	hasNAT64 := false
	for _, e := range embedded {
		if !e.isNAT64 {
			continue
		}
		hasNAT64 = true
		if !matchesAnyPrefix(lanPrefixes, e.addr) {
			return false
		}
	}
	if hasNAT64 {
		return true
	}
	return matchesAnyPrefix(lanPrefixes, addr)
}

func isLANPrefixWithNAT64(p netip.Prefix, configured, discovered []netip.Prefix) bool {
	if !p.IsValid() {
		return false
	}
	p = p.Masked()
	if isHostLoopbackPrefixWithNAT64(p, configured, discovered) {
		return false
	}
	if p.Addr().Is4() {
		return prefixStrictlyInAny(lanPrefixes, p)
	}
	nat64List := make([]netip.Prefix, 0, 1+len(configured)+len(discovered))
	nat64List = append(nat64List, nat64WellKnown)
	nat64List = append(nat64List, configured...)
	nat64List = append(nat64List, discovered...)
	overlapsNAT64 := false
	for _, np := range nat64List {
		if !np.IsValid() {
			continue
		}
		np = np.Masked()
		if np.Overlaps(p) {
			overlapsNAT64 = true
			if p.Bits() < np.Bits() {
				return false
			}
		}
	}
	if overlapsNAT64 {
		eps := extractEmbeddedIPv4Prefixes(p, configured, discovered)
		if len(eps) == 0 {
			return false
		}
		for _, ep := range eps {
			if !prefixStrictlyInAny(lanPrefixes, ep) {
				return false
			}
		}
		return true
	}
	return prefixStrictlyInAny(lanPrefixes, p)
}

// NewPolicyEngine compiles cfg into an active PolicyEngine.
func NewPolicyEngine(cfg PolicyConfig) (*PolicyEngine, error) {
	pe := &PolicyEngine{
		events: NewEventLog(250),
	}
	if err := pe.Update(cfg); err != nil {
		return nil, err
	}
	return pe, nil
}

// PreparedPolicy holds a validated, compiled policy ready for infallible commit.
type PreparedPolicy struct {
	inspectSNI    bool
	egressRules   []compiledRule
	ingressRules  []compiledIngressRule
	nat64Prefixes []netip.Prefix
	generation    uint64
	rawConfig     PolicyConfig
}

// PrepareUpdate validates and compiles cfg and verifies generation fencing
// without mutating PolicyEngine state. Caller must hold any external state
// transaction lock while pairing PrepareUpdate with Commit.
func (pe *PolicyEngine) PrepareUpdate(cfg PolicyConfig) (*PreparedPolicy, error) {
	egress := make([]compiledRule, 0, len(cfg.Egress))
	for i, r := range cfg.Egress {
		cr, err := compileEgressRule(r)
		if err != nil {
			return nil, fmt.Errorf("egress[%d]: %w", i, err)
		}
		egress = append(egress, cr)
	}

	ingress := make([]compiledIngressRule, 0, len(cfg.Ingress))
	for i, r := range cfg.Ingress {
		ir, err := compileIngressRule(r)
		if err != nil {
			return nil, fmt.Errorf("ingress[%d]: %w", i, err)
		}
		ingress = append(ingress, ir)
	}

	nat64 := make([]netip.Prefix, 0, len(cfg.NAT64Prefixes))
	for i, raw := range cfg.NAT64Prefixes {
		pfx, err := parseNAT64Prefix(raw)
		if err != nil {
			return nil, fmt.Errorf("nat64_prefixes[%d]: %w", i, err)
		}
		nat64 = append(nat64, pfx)
	}

	pe.mu.RLock()
	curGen := pe.generation
	pe.mu.RUnlock()
	if (cfg.Generation > 0 || curGen > 0) && cfg.Generation <= curGen {
		return nil, fmt.Errorf("%w: got %d, current is %d", ErrStalePolicyGeneration, cfg.Generation, curGen)
	}

	stored := cfg.clone()
	return &PreparedPolicy{
		inspectSNI:    cfg.inspectSNI(),
		egressRules:   egress,
		ingressRules:  ingress,
		nat64Prefixes: nat64,
		generation:    cfg.Generation,
		rawConfig:     stored,
	}, nil
}

// Commit atomically installs a PreparedPolicy, re-checking generation under lock.
func (pe *PolicyEngine) Commit(prep *PreparedPolicy) error {
	pe.mu.Lock()
	defer pe.mu.Unlock()
	if (prep.generation > 0 || pe.generation > 0) && prep.generation <= pe.generation {
		return fmt.Errorf("%w: got %d, current is %d", ErrStalePolicyGeneration, prep.generation, pe.generation)
	}
	pe.inspectSNI = prep.inspectSNI
	pe.egressRules = prep.egressRules
	pe.ingressRules = prep.ingressRules
	pe.nat64Prefixes = prep.nat64Prefixes
	if prep.generation > 0 {
		pe.generation = prep.generation
	}
	stored := prep.rawConfig.clone()
	stored.Generation = pe.generation
	pe.rawConfig = stored
	return nil
}

// Update atomically replaces the compiled egress and ingress firewall rules.
func (pe *PolicyEngine) Update(cfg PolicyConfig) error {
	prep, err := pe.PrepareUpdate(cfg)
	if err != nil {
		return err
	}
	return pe.Commit(prep)
}

// Config returns a copy of the latest committed PolicyConfig.
func (pe *PolicyEngine) Config() PolicyConfig {
	pe.mu.RLock()
	defer pe.mu.RUnlock()
	return pe.rawConfig.clone()
}

// Generation returns the latest committed policy generation.
func (pe *PolicyEngine) Generation() uint64 {
	pe.mu.RLock()
	defer pe.mu.RUnlock()
	return pe.generation
}

// SetDiscoveredNAT64Prefixes updates RFC 7050 discovered NAT64 prefixes.
// Returns true iff the effective set changed.
func (pe *PolicyEngine) SetDiscoveredNAT64Prefixes(prefixes []netip.Prefix) bool {
	seen := make(map[netip.Prefix]struct{}, len(prefixes))
	copied := make([]netip.Prefix, 0, len(prefixes))
	for _, p := range prefixes {
		if p.IsValid() && p.Addr().Is6() && isValidNAT64PrefixLen(p.Bits()) {
			m := p.Masked()
			if _, dup := seen[m]; !dup {
				seen[m] = struct{}{}
				copied = append(copied, m)
			}
		}
	}
	pe.mu.Lock()
	defer pe.mu.Unlock()
	if len(pe.discoveredNAT64) == len(copied) {
		same := true
		for _, prev := range pe.discoveredNAT64 {
			if _, ok := seen[prev]; !ok {
				same = false
				break
			}
		}
		if same {
			return false
		}
	}
	pe.discoveredNAT64 = copied
	return true
}

// InspectSNI reports whether TLS SNI / HTTP Host verification is enabled.
func (pe *PolicyEngine) InspectSNI() bool {
	pe.mu.RLock()
	defer pe.mu.RUnlock()
	return pe.inspectSNI
}

// AllowNonAddressDNS reports whether non-address DNS record types (SRV, TXT,
// MX, NS, CNAME, PTR) may be forwarded to the host resolver (enabled only when
// an unshadowed all-port public egress allow rule is active on at least one
// (protocol, address-family) channel).
func (pe *PolicyEngine) AllowNonAddressDNS() bool {
	pe.mu.RLock()
	defer pe.mu.RUnlock()
	// denied[proto][family]: proto 0=tcp, 1=udp; family 0=ipv4, 1=ipv6.
	var denied [2][2]bool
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
	for _, r := range pe.egressRules {
		if len(r.ports) != 0 || r.isDomainRule() {
			continue
		}
		protos := protosFor(r.protocol)
		if !r.allow {
			if r.targetPublic {
				for _, p := range protos {
					denied[p][0] = true
					denied[p][1] = true
				}
			}
			for _, pref := range r.prefixes {
				if pref.Bits() != 0 {
					continue
				}
				fam := 1
				if pref.Addr().Is4() {
					fam = 0
				}
				for _, p := range protos {
					denied[p][fam] = true
				}
			}
			continue
		}
		if r.targetPublic {
			for _, p := range protos {
				if !denied[p][0] || !denied[p][1] {
					return true
				}
			}
		}
	}
	return false
}

// AllowsReverseDNS reports whether a reverse DNS (PTR) lookup for addr is
// permitted by the active egress IP policy.
func (pe *PolicyEngine) AllowsReverseDNS(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	return pe.EvaluateIP(addr, "tcp", 0).Allowed || pe.EvaluateIP(addr, "udp", 0).Allowed
}

// EvaluateIngress evaluates an inbound remote IP targeting a forwarded guest port.
// First matching IngressRule wins; unmatched callers on declared user forwards
// are allowed.
func (pe *PolicyEngine) EvaluateIngress(srcIP netip.Addr, guestPort uint16, proto string) Decision {
	if srcIP.IsValid() {
		srcIP = srcIP.Unmap().WithZone("")
	}
	proto = strings.ToLower(proto)

	pe.mu.RLock()
	defer pe.mu.RUnlock()

	for i, r := range pe.ingressRules {
		if !matchesProtoPort(r.protocol, r.ports, proto, guestPort) {
			continue
		}
		if len(r.prefixes) > 0 {
			if !srcIP.IsValid() || !matchesAnyPrefix(r.prefixes, srcIP) {
				continue
			}
		}
		if r.allow {
			return Decision{Allowed: true, Reason: "matched ingress allow rule", RuleIndex: i}
		}
		return Decision{Allowed: false, Reason: "matched ingress deny rule", RuleIndex: i}
	}

	return Decision{Allowed: true, Reason: "default ingress allow", RuleIndex: -1}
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

func compileEgressRule(r EgressRule) (compiledRule, error) {
	action, proto, ports, err := compileRuleCommon(r.Action, r.Protocol, r.Ports)
	if err != nil {
		return compiledRule{}, err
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
			check := strings.TrimPrefix(norm, "*.")
			if !isValidASCIIHostname(check) {
				return compiledRule{}, fmt.Errorf("invalid domain pattern %q", d)
			}
		}
		domains = append(domains, norm)
	}

	var targetPublic, targetLAN bool
	prefixes := make([]netip.Prefix, 0, len(r.CIDRs))
	for _, c := range r.CIDRs {
		switch strings.ToLower(strings.TrimSpace(c)) {
		case "public":
			targetPublic = true
		case "lan":
			targetLAN = true
		default:
			p, err := parseCIDROrIP(c)
			if err != nil {
				return compiledRule{}, err
			}
			prefixes = append(prefixes, p)
		}
	}

	hasIPScope := targetPublic || targetLAN || len(prefixes) > 0
	if len(domains) == 0 && !hasIPScope {
		return compiledRule{}, fmt.Errorf("egress rule must specify at least one domain or CIDR/target")
	}
	if action != "allow" && len(domains) > 0 && hasIPScope {
		return compiledRule{}, fmt.Errorf("deny egress rules cannot combine domains and cidrs")
	}

	return compiledRule{
		targetPublic: targetPublic,
		targetLAN:    targetLAN,
		domains:      domains,
		prefixes:     prefixes,
		ports:        ports,
		protocol:     proto,
		allow:        action == "allow",
	}, nil
}

func compileIngressRule(r IngressRule) (compiledIngressRule, error) {
	action, proto, ports, err := compileRuleCommon(r.Action, r.Protocol, r.Ports)
	if err != nil {
		return compiledIngressRule{}, err
	}

	prefixes := make([]netip.Prefix, 0, len(r.CIDRs))
	for _, c := range r.CIDRs {
		p, err := parseCIDROrIP(c)
		if err != nil {
			return compiledIngressRule{}, err
		}
		prefixes = append(prefixes, p)
	}

	return compiledIngressRule{
		prefixes: prefixes,
		ports:    ports,
		protocol: proto,
		allow:    action == "allow",
	}, nil
}

func compileRuleCommon(rawAction, rawProto string, rawPorts []int) (string, string, map[uint16]struct{}, error) {
	action := strings.ToLower(strings.TrimSpace(rawAction))
	if action == "" {
		action = "allow"
	}
	if action != "allow" && action != "deny" {
		return "", "", nil, fmt.Errorf("invalid action %q", rawAction)
	}

	proto := strings.ToLower(strings.TrimSpace(rawProto))
	if proto == "" {
		proto = "any"
	}
	if proto != "any" && proto != "tcp" && proto != "udp" {
		return "", "", nil, fmt.Errorf("invalid protocol %q", rawProto)
	}

	var ports map[uint16]struct{}
	if len(rawPorts) > 0 {
		ports = make(map[uint16]struct{}, len(rawPorts))
		for _, port := range rawPorts {
			if port < 1 || port > 65535 {
				return "", "", nil, fmt.Errorf("invalid port %d", port)
			}
			ports[uint16(port)] = struct{}{}
		}
	}
	return action, proto, ports, nil
}

// MatchDomain checks if host matches pattern (exact, "*", or "*.example.com").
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

// EvaluateDNS decides whether the guest is permitted to resolve domain.
func (pe *PolicyEngine) EvaluateDNS(domain string) Decision {
	host := normalizeDomain(domain)
	pe.mu.RLock()
	defer pe.mu.RUnlock()

	type protoCoverage struct {
		allDenied   bool
		allDenyIdx  int
		deniedPorts map[uint16]int // port -> earliest deny rule index
	}
	type denyPrefixEntry struct {
		prefix    netip.Prefix
		protocol  string
		ports     map[uint16]struct{}
		ruleIndex int
	}
	var (
		domainDenies   [2]protoCoverage // 0: tcp, 1: udp
		publicDenies   [2]protoCoverage
		lanDenies      [2]protoCoverage
		allV4Denies    [2]protoCoverage
		allV6Denies    [2]protoCoverage
		deniedPrefixes []denyPrefixEntry
	)
	for i := 0; i < 2; i++ {
		domainDenies[i].allDenyIdx = -1
		publicDenies[i].allDenyIdx = -1
		lanDenies[i].allDenyIdx = -1
		allV4Denies[i].allDenyIdx = -1
		allV6Denies[i].allDenyIdx = -1
	}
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
	addDenyProtoPorts := func(covs *[2]protoCoverage, proto string, ports map[uint16]struct{}, ruleIdx int) {
		for _, pidx := range protosFor(proto) {
			cov := &covs[pidx]
			if len(ports) == 0 {
				if !cov.allDenied || ruleIdx < cov.allDenyIdx {
					cov.allDenied = true
					cov.allDenyIdx = ruleIdx
					for p, idx := range cov.deniedPorts {
						if idx >= ruleIdx {
							delete(cov.deniedPorts, p)
						}
					}
					if len(cov.deniedPorts) == 0 {
						cov.deniedPorts = nil
					}
				}
				continue
			}
			if cov.allDenied && ruleIdx >= cov.allDenyIdx {
				continue
			}
			if cov.deniedPorts == nil {
				cov.deniedPorts = make(map[uint16]int, len(ports))
			}
			for p := range ports {
				if cur, ok := cov.deniedPorts[p]; !ok || ruleIdx < cur {
					cov.deniedPorts[p] = ruleIdx
				}
			}
			if !cov.allDenied && len(cov.deniedPorts) == 65535 {
				maxIdx := -1
				for _, idx := range cov.deniedPorts {
					if idx > maxIdx {
						maxIdx = idx
					}
				}
				cov.allDenied = true
				cov.allDenyIdx = maxIdx
				for p, idx := range cov.deniedPorts {
					if idx >= maxIdx {
						delete(cov.deniedPorts, p)
					}
				}
				if len(cov.deniedPorts) == 0 {
					cov.deniedPorts = nil
				}
			}
		}
	}
	addDeny := func(covs *[2]protoCoverage, r compiledRule, ruleIdx int) {
		addDenyProtoPorts(covs, r.protocol, r.ports, ruleIdx)
	}
	mergeCov := func(dst, src *[2]protoCoverage) {
		for pidx := 0; pidx < 2; pidx++ {
			d := &dst[pidx]
			s := &src[pidx]
			if s.allDenied && (!d.allDenied || s.allDenyIdx < d.allDenyIdx) {
				d.allDenied = true
				d.allDenyIdx = s.allDenyIdx
				for p, idx := range d.deniedPorts {
					if idx >= d.allDenyIdx {
						delete(d.deniedPorts, p)
					}
				}
				if len(d.deniedPorts) == 0 {
					d.deniedPorts = nil
				}
			}
			for p, idx := range s.deniedPorts {
				if d.allDenied && idx >= d.allDenyIdx {
					continue
				}
				if d.deniedPorts == nil {
					d.deniedPorts = make(map[uint16]int, len(s.deniedPorts))
				}
				if cur, ok := d.deniedPorts[p]; !ok || idx < cur {
					d.deniedPorts[p] = idx
				}
			}
			if !d.allDenied && len(d.deniedPorts) == 65535 {
				maxIdx := -1
				for _, idx := range d.deniedPorts {
					if idx > maxIdx {
						maxIdx = idx
					}
				}
				d.allDenied = true
				d.allDenyIdx = maxIdx
				for p, idx := range d.deniedPorts {
					if idx >= maxIdx {
						delete(d.deniedPorts, p)
					}
				}
				if len(d.deniedPorts) == 0 {
					d.deniedPorts = nil
				}
			}
		}
	}
	portDenyRule := func(cov *protoCoverage, p uint16) (int, bool) {
		if cov == nil {
			return -1, false
		}
		if idx, ok := cov.deniedPorts[p]; ok {
			if cov.allDenied {
				return minIdx(idx, cov.allDenyIdx), true
			}
			return idx, true
		}
		if cov.allDenied {
			return cov.allDenyIdx, true
		}
		return -1, false
	}
	covMinIdx := func(cov *protoCoverage) int {
		if cov == nil {
			return -1
		}
		best := -1
		if cov.allDenied {
			best = cov.allDenyIdx
		}
		for _, idx := range cov.deniedPorts {
			best = minIdx(best, idx)
		}
		return best
	}
	hasUncovered := func(r compiledRule, targetDenies *[2]protoCoverage, checkAllV4V6 bool) (bool, int) {
		shadowIdx := -1
		for _, pidx := range protosFor(r.protocol) {
			dd := &domainDenies[pidx]
			var td *protoCoverage
			if targetDenies != nil {
				td = &targetDenies[pidx]
			}
			v4 := &allV4Denies[pidx]
			v6 := &allV6Denies[pidx]

			portBlockRule := func(p uint16) (int, bool) {
				best := -1
				blocked := false
				if idx, ok := portDenyRule(dd, p); ok {
					best = minIdx(best, idx)
					blocked = true
				}
				if idx, ok := portDenyRule(td, p); ok {
					best = minIdx(best, idx)
					blocked = true
				}
				if checkAllV4V6 {
					if idx4, ok4 := portDenyRule(v4, p); ok4 {
						if idx6, ok6 := portDenyRule(v6, p); ok6 {
							best = minIdx(best, minIdx(idx4, idx6))
							blocked = true
						}
					}
				}
				return best, blocked
			}
			if len(r.ports) > 0 {
				for p := range r.ports {
					idx, blocked := portBlockRule(p)
					if !blocked {
						return true, -1
					}
					shadowIdx = minIdx(shadowIdx, idx)
				}
				continue
			}
			allBlocked := false
			if dd.allDenied {
				shadowIdx = minIdx(shadowIdx, covMinIdx(dd))
				allBlocked = true
			}
			if td != nil && td.allDenied {
				shadowIdx = minIdx(shadowIdx, covMinIdx(td))
				allBlocked = true
			}
			if checkAllV4V6 && v4.allDenied && v6.allDenied {
				shadowIdx = minIdx(shadowIdx, minIdx(covMinIdx(v4), covMinIdx(v6)))
				allBlocked = true
			}
			if allBlocked {
				continue
			}
			v4v6Upper := 0
			if checkAllV4V6 {
				v4v6Upper = len(v4.deniedPorts)
				if v4.allDenied {
					v4v6Upper = 65535
				}
				v6Upper := len(v6.deniedPorts)
				if v6.allDenied {
					v6Upper = 65535
				}
				if v6Upper < v4v6Upper {
					v4v6Upper = v6Upper
				}
			}
			tdLen := 0
			if td != nil {
				tdLen = len(td.deniedPorts)
			}
			if len(dd.deniedPorts)+tdLen+v4v6Upper < 65535 {
				return true, -1
			}
			for p := 1; p <= 65535; p++ {
				idx, blocked := portBlockRule(uint16(p))
				if !blocked {
					return true, -1
				}
				shadowIdx = minIdx(shadowIdx, idx)
			}
		}
		return false, shadowIdx
	}

	firstDenyIdx := -1
	recordDenyIdx := func(idx int) {
		firstDenyIdx = minIdx(firstDenyIdx, idx)
	}
	for i, r := range pe.egressRules {
		matchesDomain := len(r.domains) > 0 && matchesAnyDomain(r.domains, host)
		if !r.allow {
			if matchesDomain {
				addDeny(&domainDenies, r, i)
				recordDenyIdx(i)
			}
			if r.targetPublic {
				addDeny(&publicDenies, r, i)
			}
			if r.targetLAN {
				addDeny(&lanDenies, r, i)
			}
			for _, pref := range r.prefixes {
				deniedPrefixes = append(deniedPrefixes, denyPrefixEntry{
					prefix:    pref,
					protocol:  r.protocol,
					ports:     r.ports,
					ruleIndex: i,
				})
				if pref.Bits() == 0 && pref.Addr().Is4() {
					addDeny(&allV4Denies, r, i)
				} else if pref.Bits() == 0 && pref.Addr().Is6() {
					addDeny(&allV6Denies, r, i)
				}
			}
			if domainDenies[0].allDenied && domainDenies[1].allDenied {
				return Decision{Allowed: false, Reason: "matched egress deny rule", RuleIndex: firstDenyIdx}
			}
			continue
		}

		if r.isDomainRule() {
			if !matchesDomain {
				continue
			}
			if !r.hasIPScope() {
				if ok, shadowIdx := hasUncovered(r, &publicDenies, true); ok {
					return Decision{Allowed: true, Reason: "matched egress allow rule", RuleIndex: i}
				} else {
					recordDenyIdx(shadowIdx)
				}
				continue
			}
			ruleShadowIdx := -1
			if r.targetPublic {
				if ok, shadowIdx := hasUncovered(r, &publicDenies, true); ok {
					return Decision{Allowed: true, Reason: "matched egress allow rule", RuleIndex: i}
				} else {
					ruleShadowIdx = minIdx(ruleShadowIdx, shadowIdx)
				}
			}
			if r.targetLAN {
				if ok, shadowIdx := hasUncovered(r, &lanDenies, true); ok {
					return Decision{Allowed: true, Reason: "matched egress allow rule", RuleIndex: i}
				} else {
					ruleShadowIdx = minIdx(ruleShadowIdx, shadowIdx)
				}
			}
			for _, allowP := range r.prefixes {
				var prefixDenies [2]protoCoverage
				prefixDenies[0].allDenyIdx = -1
				prefixDenies[1].allDenyIdx = -1
				if !isPrivatePrefixWithNAT64(allowP, pe.nat64Prefixes, pe.discoveredNAT64) &&
					!isHostLoopbackPrefixWithNAT64(allowP, pe.nat64Prefixes, pe.discoveredNAT64) {
					mergeCov(&prefixDenies, &publicDenies)
				}
				if isLANPrefixWithNAT64(allowP, pe.nat64Prefixes, pe.discoveredNAT64) {
					mergeCov(&prefixDenies, &lanDenies)
				}
				for _, dp := range deniedPrefixes {
					if denyPrefixCoversAllowPrefix(dp.prefix, allowP, pe.nat64Prefixes, pe.discoveredNAT64) {
						addDenyProtoPorts(&prefixDenies, dp.protocol, dp.ports, dp.ruleIndex)
					}
				}
				if ok, shadowIdx := hasUncovered(r, &prefixDenies, false); ok {
					return Decision{Allowed: true, Reason: "matched egress allow rule", RuleIndex: i}
				} else {
					ruleShadowIdx = minIdx(ruleShadowIdx, shadowIdx)
				}
			}
			recordDenyIdx(ruleShadowIdx)
			continue
		}
		if r.targetPublic {
			if ok, shadowIdx := hasUncovered(r, &publicDenies, true); ok {
				return Decision{Allowed: true, Reason: "matched egress allow rule", RuleIndex: i}
			} else {
				recordDenyIdx(shadowIdx)
			}
		}
		if r.targetLAN {
			if ok, shadowIdx := hasUncovered(r, &lanDenies, true); ok {
				return Decision{Allowed: true, Reason: "matched egress allow rule", RuleIndex: i}
			} else {
				recordDenyIdx(shadowIdx)
			}
		}
	}

	if firstDenyIdx >= 0 {
		return Decision{Allowed: false, Reason: "matched egress deny rule", RuleIndex: firstDenyIdx}
	}
	return Decision{Allowed: false, Reason: "default egress deny", RuleIndex: -1}
}

func denyPrefixCoversAllowPrefix(denyP, allowP netip.Prefix, configured, discovered []netip.Prefix) bool {
	if !denyP.IsValid() || !allowP.IsValid() {
		return false
	}
	denyP = denyP.Masked()
	allowP = allowP.Masked()
	if denyP.Addr().Is4() == allowP.Addr().Is4() {
		return denyP.Contains(allowP.Addr()) && allowP.Bits() >= denyP.Bits()
	}
	if !denyP.Addr().Is4() || !allowP.Addr().Is6() {
		return false
	}
	// :: and ::1 are skipped by IPv4-compatible extraction in extractEmbeddedIPv4s,
	// so if allowP contains and authorizes either address while denyP does not
	// match it via any configured/discovered NAT64 embedding, denyP does not
	// fully shadow allowP (e.g. allow("::/127") after deny("0.0.0.0/0")).
	for _, special := range []netip.Addr{netip.IPv6Unspecified(), ipv6Loopback} {
		if !allowP.Contains(special) {
			continue
		}
		if !isHostLoopbackPrefixForAddrWithNAT64(allowP, special, configured, discovered) ||
			!isPrivatePrefixForAddrWithNAT64(allowP, special, configured, discovered) {
			continue
		}
		deniedSpecial := false
		for _, e := range extractEmbeddedIPv4s(special, configured, discovered) {
			if denyP.Contains(e.addr) {
				deniedSpecial = true
				break
			}
		}
		if !deniedSpecial {
			return false
		}
	}
	// An IPv4 deny prefix matches IPv6 addresses via embedded IPv4 extraction
	// (NAT64, 6to4, Teredo, IPv4-compatible excluding :: and ::1).
	for _, ep := range extractEmbeddedIPv4Prefixes(allowP, configured, discovered) {
		if denyP.Contains(ep.Addr()) && ep.Bits() >= denyP.Bits() {
			return true
		}
	}
	if denyP.Bits() == 0 {
		if (nat64WellKnown.Contains(allowP.Addr()) && allowP.Bits() >= nat64WellKnown.Bits()) ||
			(sixToFour.Contains(allowP.Addr()) && allowP.Bits() >= sixToFour.Bits()) ||
			(teredoPrefix.Contains(allowP.Addr()) && allowP.Bits() >= teredoPrefix.Bits()) ||
			(ipv4Compat.Contains(allowP.Addr()) && allowP.Bits() >= ipv4Compat.Bits()) {
			return true
		}
		for _, list := range [][]netip.Prefix{configured, discovered} {
			for _, np := range list {
				if np.IsValid() && np.Contains(allowP.Addr()) && allowP.Bits() >= np.Bits() {
					return true
				}
			}
		}
	}
	return false
}

func (pe *PolicyEngine) isAllowPrefixShadowedLocked(
	allowP netip.Prefix,
	publicDenyIdx int,
	lanDenyIdx int,
	deniedPrefixes []netip.Prefix,
	deniedPrefixRuleIdx []int,
) (bool, int) {
	best := -1
	shadowed := false
	record := func(idx int) {
		if idx >= 0 && (best < 0 || idx < best) {
			best = idx
		}
		shadowed = true
	}
	if publicDenyIdx >= 0 &&
		!isPrivatePrefixWithNAT64(allowP, pe.nat64Prefixes, pe.discoveredNAT64) &&
		!isHostLoopbackPrefixWithNAT64(allowP, pe.nat64Prefixes, pe.discoveredNAT64) {
		record(publicDenyIdx)
	}
	if lanDenyIdx >= 0 && isLANPrefixWithNAT64(allowP, pe.nat64Prefixes, pe.discoveredNAT64) {
		record(lanDenyIdx)
	}
	for idx, denyP := range deniedPrefixes {
		if denyPrefixCoversAllowPrefix(denyP, allowP, pe.nat64Prefixes, pe.discoveredNAT64) {
			record(deniedPrefixRuleIdx[idx])
		}
	}
	return shadowed, best
}

func minIdx(a, b int) int {
	if a < 0 {
		return b
	}
	if b < 0 || a < b {
		return a
	}
	return b
}

type ipDenyTracker struct {
	publicDenyIdx       int
	lanDenyIdx          int
	allV4DenyIdx        int
	allV6DenyIdx        int
	deniedPrefixes      []netip.Prefix
	deniedPrefixRuleIdx []int
}

func newIPDenyTracker() ipDenyTracker {
	return ipDenyTracker{
		publicDenyIdx: -1,
		lanDenyIdx:    -1,
		allV4DenyIdx:  -1,
		allV6DenyIdx:  -1,
	}
}

func (t *ipDenyTracker) recordDeny(i int, r compiledRule) {
	if r.targetPublic && t.publicDenyIdx < 0 {
		t.publicDenyIdx = i
	}
	if r.targetLAN && t.lanDenyIdx < 0 {
		t.lanDenyIdx = i
	}
	for _, pref := range r.prefixes {
		t.deniedPrefixes = append(t.deniedPrefixes, pref)
		t.deniedPrefixRuleIdx = append(t.deniedPrefixRuleIdx, i)
		if pref.Bits() == 0 && pref.Addr().Is4() && t.allV4DenyIdx < 0 {
			t.allV4DenyIdx = i
		} else if pref.Bits() == 0 && pref.Addr().Is6() && t.allV6DenyIdx < 0 {
			t.allV6DenyIdx = i
		}
	}
}

func (t *ipDenyTracker) allIPsDenyIdx() int {
	if t.allV4DenyIdx >= 0 && t.allV6DenyIdx >= 0 {
		return minIdx(t.allV4DenyIdx, t.allV6DenyIdx)
	}
	return -1
}

// domainAllowReachable reports whether a domain allow rule r still has at least
// one IP destination not completely shadowed by earlier IP/target deny rules.
// When false, shadowIdx is the earliest shadowing deny rule index.
func (t *ipDenyTracker) domainAllowReachable(pe *PolicyEngine, r compiledRule) (bool, int) {
	allIPsDenyIdx := t.allIPsDenyIdx()
	allIPsDenied := allIPsDenyIdx >= 0
	if !r.hasIPScope() {
		if t.publicDenyIdx >= 0 || allIPsDenied {
			return false, minIdx(t.publicDenyIdx, allIPsDenyIdx)
		}
		return true, -1
	}
	shadowIdx := -1
	if r.targetPublic {
		if t.publicDenyIdx < 0 && !allIPsDenied {
			return true, -1
		}
		shadowIdx = minIdx(shadowIdx, minIdx(t.publicDenyIdx, allIPsDenyIdx))
	}
	if r.targetLAN {
		if t.lanDenyIdx < 0 && !allIPsDenied {
			return true, -1
		}
		shadowIdx = minIdx(shadowIdx, minIdx(t.lanDenyIdx, allIPsDenyIdx))
	}
	for _, allowP := range r.prefixes {
		shadowed, sIdx := pe.isAllowPrefixShadowedLocked(
			allowP, t.publicDenyIdx, t.lanDenyIdx, t.deniedPrefixes, t.deniedPrefixRuleIdx,
		)
		if !shadowed {
			return true, -1
		}
		shadowIdx = minIdx(shadowIdx, sIdx)
	}
	return false, shadowIdx
}

// EvaluateDomain checks whether an outbound connection to (domain, proto, port)
// is permitted and reports whether an earlier CIDR/target allow rule applies.
func (pe *PolicyEngine) EvaluateDomain(domain, proto string, port uint16) Decision {
	host := normalizeDomain(domain)
	proto = strings.ToLower(proto)

	pe.mu.RLock()
	defer pe.mu.RUnlock()

	seenDomainDeny := false
	hasEarlierCIDRAllow := false
	hasUninspectedCIDRAllow := false
	denies := newIPDenyTracker()
	firstDenyIdx := -1
	recordDenyIdx := func(idx int) {
		firstDenyIdx = minIdx(firstDenyIdx, idx)
	}

	for i, r := range pe.egressRules {
		if !matchesProtoPort(r.protocol, r.ports, proto, port) {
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
			denies.recordDeny(i, r)
			continue
		}

		allIPsDenyIdx := denies.allIPsDenyIdx()
		allIPsDenied := allIPsDenyIdx >= 0

		if r.isDomainRule() {
			if !matchesAnyDomain(r.domains, host) {
				continue
			}
			reachable, shadowIdx := denies.domainAllowReachable(pe, r)
			if !reachable {
				recordDenyIdx(shadowIdx)
				continue
			}
			return Decision{
				Allowed:                 true,
				Reason:                  "matched egress domain allow rule",
				RuleIndex:               i,
				HasEarlierCIDRAllow:     hasEarlierCIDRAllow,
				HasUninspectedCIDRAllow: hasUninspectedCIDRAllow,
			}
		}

		effectivePublic := r.targetPublic && denies.publicDenyIdx < 0 && !allIPsDenied
		effectiveLAN := r.targetLAN && denies.lanDenyIdx < 0 && !allIPsDenied
		if r.targetPublic && !effectivePublic {
			recordDenyIdx(minIdx(denies.publicDenyIdx, allIPsDenyIdx))
		}
		if r.targetLAN && !effectiveLAN {
			recordDenyIdx(minIdx(denies.lanDenyIdx, allIPsDenyIdx))
		}
		effectivePrefixes := false
		if len(r.prefixes) > 0 && !allIPsDenied {
			for _, allowP := range r.prefixes {
				shadowed, _ := pe.isAllowPrefixShadowedLocked(
					allowP, denies.publicDenyIdx, denies.lanDenyIdx, denies.deniedPrefixes, denies.deniedPrefixRuleIdx,
				)
				if !shadowed {
					effectivePrefixes = true
					break
				}
			}
		}

		if effectivePrefixes || effectivePublic || effectiveLAN {
			hasEarlierCIDRAllow = true
			if !seenDomainDeny {
				hasUninspectedCIDRAllow = true
			}
		}

		if effectivePublic || effectiveLAN {
			return Decision{
				Allowed:                 true,
				Reason:                  "matched egress target allow rule",
				RuleIndex:               i,
				HasEarlierCIDRAllow:     hasEarlierCIDRAllow,
				HasUninspectedCIDRAllow: hasUninspectedCIDRAllow,
			}
		}
	}

	if firstDenyIdx >= 0 {
		return Decision{
			Allowed:                 false,
			Reason:                  "matched egress deny rule",
			RuleIndex:               firstDenyIdx,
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

// IsAddrInSubnetOrNAT64 reports whether addr (or any embedded IPv4 address via
// IPv6 transition/NAT64 encodings) falls inside subnet.
func (pe *PolicyEngine) IsAddrInSubnetOrNAT64(addr netip.Addr, subnet netip.Prefix) bool {
	if !addr.IsValid() || !subnet.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if subnet.Contains(addr) {
		return true
	}
	if !addr.Is6() || !subnet.Addr().Is4() {
		return false
	}
	pe.mu.RLock()
	embedded := extractEmbeddedIPv4s(addr, pe.nat64Prefixes, pe.discoveredNAT64)
	pe.mu.RUnlock()
	for _, e := range embedded {
		if subnet.Contains(e.addr) {
			return true
		}
	}
	return false
}

// EvaluateIP checks whether a direct-IP outbound connection to (addr, proto, port) is permitted.
func (pe *PolicyEngine) EvaluateIP(addr netip.Addr, proto string, port uint16) Decision {
	addr = addr.Unmap()
	proto = strings.ToLower(proto)

	pe.mu.RLock()
	defer pe.mu.RUnlock()
	isPriv := isPrivateWithNAT64(addr, pe.nat64Prefixes, pe.discoveredNAT64)
	isLoopback := isHostLoopbackWithNAT64(addr, pe.nat64Prefixes, pe.discoveredNAT64)
	isPublic := !isPriv && !isLoopback
	isLAN := isLANWithNAT64(addr, pe.nat64Prefixes, pe.discoveredNAT64)

	seenDomainDeny := false
	for i, r := range pe.egressRules {
		if !matchesProtoPort(r.protocol, r.ports, proto, port) {
			continue
		}
		if r.isDomainRule() {
			if !r.allow {
				seenDomainDeny = true
			}
			continue
		}
		if (r.targetPublic && isPublic) || (r.targetLAN && isLAN) {
			if !r.allow {
				return Decision{Allowed: false, Reason: "matched egress target deny rule", RuleIndex: i}
			}
			return Decision{
				Allowed:              true,
				Reason:               "matched egress target allow rule",
				RuleIndex:            i,
				ExplicitCIDRAllow:    true,
				UninspectedCIDRAllow: !seenDomainDeny,
			}
		}
		if len(r.prefixes) == 0 {
			continue
		}
		matchedPrefix, ok := pe.matchingPrefixLocked(r.prefixes, addr, !r.allow)
		if !ok {
			continue
		}
		if !r.allow {
			return Decision{Allowed: false, Reason: "matched egress CIDR deny rule", RuleIndex: i}
		}
		if isLoopback && !isHostLoopbackPrefixForAddrWithNAT64(matchedPrefix, addr, pe.nat64Prefixes, pe.discoveredNAT64) {
			continue
		}
		if isPriv && !isPrivatePrefixForAddrWithNAT64(matchedPrefix, addr, pe.nat64Prefixes, pe.discoveredNAT64) {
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

	if isLoopback {
		return Decision{Allowed: false, Reason: "blocked host loopback/unspecified IP", RuleIndex: -1}
	}
	if isPriv {
		return Decision{Allowed: false, Reason: "blocked private/reserved IP", RuleIndex: -1}
	}
	return Decision{Allowed: false, Reason: "default egress deny", RuleIndex: -1}
}

// EvaluateDirectIPWithHost evaluates a flow with both IP and L7 hostname (SNI/Host),
// honoring exact first-match-wins precedence across target, domain, and CIDR rules.
func (pe *PolicyEngine) EvaluateDirectIPWithHost(
	addr netip.Addr,
	l7Host string,
	proto string,
	port uint16,
) Decision {
	addr = addr.Unmap()
	host := normalizeDomain(l7Host)
	proto = strings.ToLower(proto)

	pe.mu.RLock()
	defer pe.mu.RUnlock()
	isPriv := isPrivateWithNAT64(addr, pe.nat64Prefixes, pe.discoveredNAT64)
	isLoopback := isHostLoopbackWithNAT64(addr, pe.nat64Prefixes, pe.discoveredNAT64)
	isPublic := !isPriv && !isLoopback
	isLAN := isLANWithNAT64(addr, pe.nat64Prefixes, pe.discoveredNAT64)

	seenDomainDeny := false
	seenDomainAllow := false
	denies := newIPDenyTracker()
	for i, r := range pe.egressRules {
		if !matchesProtoPort(r.protocol, r.ports, proto, port) {
			continue
		}
		if !r.allow {
			if len(r.domains) > 0 {
				seenDomainDeny = true
				if host != "" && matchesAnyDomain(r.domains, host) {
					return Decision{Allowed: false, Reason: "matched egress domain deny rule", RuleIndex: i}
				}
			}
			if (r.targetPublic && isPublic) || (r.targetLAN && isLAN) {
				return Decision{Allowed: false, Reason: "matched egress target deny rule", RuleIndex: i}
			}
			if len(r.prefixes) > 0 {
				if _, ok := pe.matchingPrefixLocked(r.prefixes, addr, true); ok {
					return Decision{Allowed: false, Reason: "matched egress CIDR deny rule", RuleIndex: i}
				}
			}
			denies.recordDeny(i, r)
			continue
		}
		if r.isDomainRule() {
			if host != "" && matchesAnyDomain(r.domains, host) {
				if !r.hasIPScope() {
					if !isLoopback && !isPriv {
						return Decision{Allowed: true, Reason: "matched egress domain allow rule", RuleIndex: i}
					}
					if reachable, _ := denies.domainAllowReachable(pe, r); reachable {
						seenDomainAllow = true
					}
					continue
				}
				if (r.targetPublic && isPublic) || (r.targetLAN && isLAN) {
					return Decision{Allowed: true, Reason: "matched egress domain allow rule", RuleIndex: i}
				}
				if len(r.prefixes) > 0 {
					if resPrefix, ok := pe.matchingPrefixLocked(r.prefixes, addr, false); ok {
						loopbackOK := !isLoopback || isHostLoopbackPrefixForAddrWithNAT64(resPrefix, addr, pe.nat64Prefixes, pe.discoveredNAT64)
						privateOK := !isPriv || isPrivatePrefixForAddrWithNAT64(resPrefix, addr, pe.nat64Prefixes, pe.discoveredNAT64)
						if loopbackOK && privateOK {
							return Decision{Allowed: true, Reason: "matched egress domain allow rule", RuleIndex: i}
						}
					}
				}
				if reachable, _ := denies.domainAllowReachable(pe, r); reachable {
					seenDomainAllow = true
				}
			}
			continue
		}
		if (r.targetPublic && isPublic) || (r.targetLAN && isLAN) {
			return Decision{
				Allowed:              true,
				Reason:               "matched egress target allow rule",
				RuleIndex:            i,
				ExplicitCIDRAllow:    true,
				UninspectedCIDRAllow: !seenDomainDeny && !seenDomainAllow,
			}
		}
		if len(r.prefixes) > 0 {
			if matchedPrefix, ok := pe.matchingPrefixLocked(r.prefixes, addr, false); ok {
				loopbackOK := !isLoopback || isHostLoopbackPrefixForAddrWithNAT64(matchedPrefix, addr, pe.nat64Prefixes, pe.discoveredNAT64)
				privateOK := !isPriv || isPrivatePrefixForAddrWithNAT64(matchedPrefix, addr, pe.nat64Prefixes, pe.discoveredNAT64)
				if loopbackOK && privateOK {
					return Decision{
						Allowed:              true,
						Reason:               "matched egress CIDR allow rule",
						RuleIndex:            i,
						ExplicitCIDRAllow:    true,
						UninspectedCIDRAllow: !seenDomainDeny && !seenDomainAllow,
					}
				}
			}
		}
	}

	if isLoopback {
		return Decision{Allowed: false, Reason: "blocked host loopback/unspecified IP", RuleIndex: -1}
	}
	if isPriv {
		return Decision{Allowed: false, Reason: "blocked private/reserved IP", RuleIndex: -1}
	}
	return Decision{Allowed: false, Reason: "default egress deny", RuleIndex: -1}
}

func matchesProtoPort(ruleProto string, rulePorts map[uint16]struct{}, proto string, port uint16) bool {
	if ruleProto != "any" && ruleProto != proto {
		return false
	}
	if len(rulePorts) > 0 {
		if _, ok := rulePorts[port]; !ok {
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

func nat64EmbeddedPrefixSpecificity(nat64Bits, v4Bits int) int {
	if nat64Bits == 96 {
		return 96 + v4Bits
	}
	eff := nat64Bits + v4Bits
	if nat64Bits <= 64 && v4Bits > 64-nat64Bits {
		eff += 8
	}
	return min(128, eff)
}

func (pe *PolicyEngine) embeddedIPv4MatchesLocked(p netip.Prefix, addr netip.Addr, includeNonNAT64 bool) (int, bool) {
	if !addr.Is6() || !p.Addr().Is4() {
		return 0, false
	}
	bestBits := -1
	for _, e := range extractEmbeddedIPv4s(addr, pe.nat64Prefixes, pe.discoveredNAT64) {
		if !e.isNAT64 && !includeNonNAT64 {
			continue
		}
		if !p.Contains(e.addr) {
			continue
		}
		var eff int
		if e.isNAT64 {
			eff = nat64EmbeddedPrefixSpecificity(e.baseBits, p.Bits())
		} else {
			eff = e.baseBits + p.Bits()
		}
		if eff > bestBits {
			bestBits = eff
		}
	}
	if bestBits < 0 {
		return 0, false
	}
	return bestBits, true
}

func (pe *PolicyEngine) matchingPrefixLocked(prefixes []netip.Prefix, addr netip.Addr, includeNonNAT64 bool) (netip.Prefix, bool) {
	var best netip.Prefix
	bestBits := -1
	found := false
	for _, p := range prefixes {
		var effBits int
		if p.Contains(addr) {
			effBits = p.Bits()
		} else if embBits, ok := pe.embeddedIPv4MatchesLocked(p, addr, includeNonNAT64); ok {
			effBits = embBits
		} else {
			continue
		}
		if !found ||
			effBits > bestBits ||
			(effBits == bestBits && isPrivatePrefixForAddrWithNAT64(p, addr, pe.nat64Prefixes, pe.discoveredNAT64) && !isPrivatePrefixForAddrWithNAT64(best, addr, pe.nat64Prefixes, pe.discoveredNAT64)) ||
			(effBits == bestBits && isHostLoopbackPrefixForAddrWithNAT64(p, addr, pe.nat64Prefixes, pe.discoveredNAT64) && !isHostLoopbackPrefixForAddrWithNAT64(best, addr, pe.nat64Prefixes, pe.discoveredNAT64)) {
			best = p
			bestBits = effBits
			found = true
		}
	}
	return best, found
}

// RecordEvent delegates to the PolicyEngine's EventLog.
func (pe *PolicyEngine) RecordEvent(ev NetworkEvent) {
	pe.events.Record(ev)
}

// Events returns recorded audit events with Seq > since in chronological order.
func (pe *PolicyEngine) Events(since uint64) []NetworkEvent {
	return pe.events.Snapshot(since)
}
