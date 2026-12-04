package netstack

import (
	"errors"
	"fmt"
	"net"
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
	mu              sync.RWMutex
	defaultAllow    bool
	blockPrivate    bool
	inspectSNI      bool
	hasDomainDeny   bool
	rules           []compiledRule
	nat64Prefixes   []netip.Prefix // explicitly configured RFC 6052 NAT64 prefixes
	discoveredNAT64 []netip.Prefix // RFC 7050 ipv4only.arpa. discovered NAT64 prefixes
	generation      uint64
	version         atomic.Uint64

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

	// RFC 7050 well-known IPv4 addresses for ipv4only.arpa.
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

// parseNAT64Prefix validates an RFC 6052 IPv6 NAT64 prefix (/32, /40, /48, /56, /64, or /96).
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

// extractRFC6052IPv4 extracts the embedded IPv4 address from an IPv6 address
// formatted under an RFC 6052 prefix of length pl (32, 40, 48, 56, 64, or 96).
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

// extractRFC6052IPv4Strict additionally checks RFC 6052 §2.2 invariants (u-octet
// == 0 and zero suffix bits for prefix lengths <= 64) used by RFC 7050 discovery.
func extractRFC6052IPv4Strict(addr netip.Addr, pl int) (netip.Addr, bool) {
	if !addr.Is6() {
		return netip.Addr{}, false
	}
	b := addr.As16()
	if pl <= 64 && b[8] != 0 {
		return netip.Addr{}, false
	}
	var suffixStart int
	switch pl {
	case 32:
		suffixStart = 9
	case 40:
		suffixStart = 10
	case 48:
		suffixStart = 11
	case 56:
		suffixStart = 12
	case 64:
		suffixStart = 13
	case 96:
		suffixStart = 16
	default:
		return netip.Addr{}, false
	}
	for i := suffixStart; i < 16; i++ {
		if b[i] != 0 {
			return netip.Addr{}, false
		}
	}
	return extractRFC6052IPv4(addr, pl)
}

// rfc6052EmbeddedV4Bits computes how many leading bits of the embedded IPv4
// address are fixed by a prefix of length pBits contained inside a NAT64 prefix
// of length pl.
func rfc6052EmbeddedV4Bits(pl, pBits int) int {
	if pBits <= pl {
		return 0
	}
	if pl == 96 {
		return min(32, pBits-96)
	}
	firstPart := 64 - pl // IPv4 bits before the RFC 6052 u-octet (bits 64..71)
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

// IsHostLoopbackOrUnspecified returns true if addr targets host loopback or
// unspecified space (127.0.0.0/8, 0.0.0.0/8, ::1/128, ::/128) directly or via
// IPv4-mapped IPv6, NAT64, 6to4, Teredo, or IPv4-compatible IPv6 transition
// encodings. Host loopback/unspecified destinations are denied even when
// block_private=false (e.g. NetworkPolicy.FULL) unless an explicit CIDR allow
// rule strictly within loopback/unspecified space permits them.
func IsHostLoopbackOrUnspecified(addr netip.Addr) bool {
	return isHostLoopbackOrUnspecifiedWithNAT64(addr, nil, nil)
}

func isHostLoopbackOrUnspecifiedWithNAT64(addr netip.Addr, configured, discovered []netip.Prefix) bool {
	if !addr.IsValid() {
		return true
	}
	addr = addr.Unmap()
	for _, p := range hostLoopbackPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	if addr.Is6() {
		b := addr.As16()
		switch {
		case nat64WellKnown.Contains(addr) || ipv4Compat.Contains(addr):
			v4 := netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
			return IsHostLoopbackOrUnspecified(v4)
		case sixToFour.Contains(addr):
			v4 := netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]})
			return IsHostLoopbackOrUnspecified(v4)
		case teredoPrefix.Contains(addr):
			clientV4 := netip.AddrFrom4([4]byte{^b[12], ^b[13], ^b[14], ^b[15]})
			serverV4 := netip.AddrFrom4([4]byte{b[4], b[5], b[6], b[7]})
			return IsHostLoopbackOrUnspecified(clientV4) || IsHostLoopbackOrUnspecified(serverV4)
		}
		for _, nat64 := range configured {
			if nat64.Contains(addr) {
				if v4, ok := extractRFC6052IPv4(addr, nat64.Bits()); ok && IsHostLoopbackOrUnspecified(v4) {
					return true
				}
			}
		}
		for _, nat64 := range discovered {
			if nat64.Contains(addr) {
				if v4, ok := extractRFC6052IPv4(addr, nat64.Bits()); ok && IsHostLoopbackOrUnspecified(v4) {
					return true
				}
			}
		}
	}
	return false
}

func isHostLoopbackOrUnspecifiedPrefix(p netip.Prefix) bool {
	return isHostLoopbackOrUnspecifiedPrefixWithNAT64(p, nil, nil)
}

func isHostLoopbackOrUnspecifiedPrefixWithNAT64(p netip.Prefix, configured, discovered []netip.Prefix) bool {
	if !p.IsValid() {
		return false
	}
	p = p.Masked()
	for _, lp := range hostLoopbackPrefixes {
		if lp.Addr().Is4() == p.Addr().Is4() && lp.Contains(p.Addr()) && p.Bits() >= lp.Bits() {
			return true
		}
	}
	if p.Addr().Is6() {
		b := p.Addr().As16()
		switch {
		case (nat64WellKnown.Contains(p.Addr()) || ipv4Compat.Contains(p.Addr())) && p.Bits() > 96:
			v4 := netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
			return isHostLoopbackOrUnspecifiedPrefix(netip.PrefixFrom(v4, p.Bits()-96).Masked())
		case sixToFour.Contains(p.Addr()) && p.Bits() > 16:
			v4 := netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]})
			v4Bits := min(32, p.Bits()-16)
			return isHostLoopbackOrUnspecifiedPrefix(netip.PrefixFrom(v4, v4Bits).Masked())
		case teredoPrefix.Contains(p.Addr()) && p.Bits() == 128:
			return IsHostLoopbackOrUnspecified(p.Addr())
		}
		checkNAT64 := func(list []netip.Prefix) bool {
			for _, nat64 := range list {
				if nat64.Contains(p.Addr()) && p.Bits() > nat64.Bits() {
					v4Bits := rfc6052EmbeddedV4Bits(nat64.Bits(), p.Bits())
					if v4Bits <= 0 {
						continue
					}
					if v4, ok := extractRFC6052IPv4(p.Addr(), nat64.Bits()); ok {
						if isHostLoopbackOrUnspecifiedPrefix(netip.PrefixFrom(v4, v4Bits).Masked()) {
							return true
						}
					}
				}
			}
			return false
		}
		if checkNAT64(configured) || checkNAT64(discovered) {
			return true
		}
	}
	return false
}

// IsPrivateAddr returns true if addr falls in any loopback, private, link-local,
// cloud metadata (IMDS / Azure WireServer), multicast, non-global-unicast, or
// reserved range, or embeds a private/reserved IPv4 address via NAT64, 6to4,
// Teredo, or IPv4-compatible IPv6. Unmaps IPv4-mapped IPv6 first.
func IsPrivateAddr(addr netip.Addr) bool {
	return isPrivateAddrWithNAT64(addr, nil, nil)
}

func isPrivateAddrWithNAT64(addr netip.Addr, configured, discovered []netip.Prefix) bool {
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
		for _, nat64 := range configured {
			if nat64.Contains(addr) {
				if v4, ok := extractRFC6052IPv4(addr, nat64.Bits()); ok && IsPrivateAddr(v4) {
					return true
				}
			}
		}
		for _, nat64 := range discovered {
			if nat64.Contains(addr) {
				if v4, ok := extractRFC6052IPv4(addr, nat64.Bits()); ok && IsPrivateAddr(v4) {
					return true
				}
			}
		}
	}
	return false
}

// isPrivatePrefix returns true iff every address covered by p is strictly inside
// private/reserved space (e.g. 10.1.0.0/16, 169.254.169.254/32, or
// 64:ff9b::10.0.0.0/104, but NOT 0.0.0.0/0 or broad transition prefixes like
// 64:ff9b::/96, 2002::/16, or 2001::/32).
func isPrivatePrefix(p netip.Prefix) bool {
	return isPrivatePrefixWithNAT64(p, nil, nil)
}

func isPrivatePrefixWithNAT64(p netip.Prefix, configured, discovered []netip.Prefix) bool {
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
		checkNAT64 := func(list []netip.Prefix) bool {
			for _, nat64 := range list {
				if nat64.Contains(p.Addr()) && p.Bits() > nat64.Bits() {
					v4Bits := rfc6052EmbeddedV4Bits(nat64.Bits(), p.Bits())
					if v4Bits <= 0 {
						continue
					}
					if v4, ok := extractRFC6052IPv4(p.Addr(), nat64.Bits()); ok {
						if isPrivatePrefix(netip.PrefixFrom(v4, v4Bits).Masked()) {
							return true
						}
					}
				}
			}
			return false
		}
		if checkNAT64(configured) || checkNAT64(discovered) {
			return true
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

	nat64 := make([]netip.Prefix, 0, len(cfg.NAT64Prefixes))
	for i, raw := range cfg.NAT64Prefixes {
		pfx, err := parseNAT64Prefix(raw)
		if err != nil {
			return fmt.Errorf("nat64_prefixes[%d]: %w", i, err)
		}
		nat64 = append(nat64, pfx)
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
	pe.nat64Prefixes = nat64
	if cfg.Generation > 0 {
		pe.generation = cfg.Generation
	}
	pe.version.Add(1)
	pe.mu.Unlock()
	return nil
}

// SetDiscoveredNAT64Prefixes replaces the dynamically discovered RFC 7050 NAT64
// translation prefixes used alongside configured nat64_prefixes when block_private is enabled.
// Returns true if the effective set of discovered prefixes changed.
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

// RunAtGeneration invokes fn while holding the policy read lock iff the committed
// generation equals expectedGen. Because Update holds the write lock, no policy
// generation transition can interleave with fn.
func (pe *PolicyEngine) RunAtGeneration(expectedGen uint64, fn func()) error {
	pe.mu.RLock()
	defer pe.mu.RUnlock()
	if pe.generation != expectedGen {
		return fmt.Errorf("%w: got %d, current is %d", ErrStalePolicyGeneration, expectedGen, pe.generation)
	}
	fn()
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

// AllowNonAddressDNS reports whether non-address DNS record types (SRV, TXT,
// MX, NS, CNAME, PTR) may be forwarded to the host resolver. Enabled only for
// unrestricted policies (default_egress=allow, block_private=false,
// inspect_sni=false) to preserve DNS-tunneling protection under restricted
// policies.
func (pe *PolicyEngine) AllowNonAddressDNS() bool {
	pe.mu.RLock()
	defer pe.mu.RUnlock()
	return pe.defaultAllow && !pe.blockPrivate && !pe.inspectSNI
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

// IsAddrInSubnetOrNAT64 reports whether addr (unmapped) or any IPv4 address
// embedded inside addr via IPv6 transition/NAT64 mechanisms (RFC 6052 well-known,
// configured/discovered NAT64 prefixes, 6to4, Teredo, or IPv4-compatible IPv6)
// falls inside subnet.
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
	b := addr.As16()
	switch {
	case nat64WellKnown.Contains(addr) || ipv4Compat.Contains(addr):
		v4 := netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
		return subnet.Contains(v4)
	case sixToFour.Contains(addr):
		v4 := netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]})
		return subnet.Contains(v4)
	case teredoPrefix.Contains(addr):
		clientV4 := netip.AddrFrom4([4]byte{^b[12], ^b[13], ^b[14], ^b[15]})
		serverV4 := netip.AddrFrom4([4]byte{b[4], b[5], b[6], b[7]})
		return subnet.Contains(clientV4) || subnet.Contains(serverV4)
	}
	pe.mu.RLock()
	defer pe.mu.RUnlock()
	for _, nat64 := range pe.nat64Prefixes {
		if nat64.Contains(addr) {
			if v4, ok := extractRFC6052IPv4(addr, nat64.Bits()); ok && subnet.Contains(v4) {
				return true
			}
		}
	}
	for _, nat64 := range pe.discoveredNAT64 {
		if nat64.Contains(addr) {
			if v4, ok := extractRFC6052IPv4(addr, nat64.Bits()); ok && subnet.Contains(v4) {
				return true
			}
		}
	}
	return false
}

func (pe *PolicyEngine) isPrivateAddrLocked(addr netip.Addr) bool {
	return isPrivateAddrWithNAT64(addr, pe.nat64Prefixes, pe.discoveredNAT64)
}

func (pe *PolicyEngine) isPrivatePrefixLocked(p netip.Prefix) bool {
	return isPrivatePrefixWithNAT64(p, pe.nat64Prefixes, pe.discoveredNAT64)
}

func (pe *PolicyEngine) isHostLoopbackAddrLocked(addr netip.Addr) bool {
	return isHostLoopbackOrUnspecifiedWithNAT64(addr, pe.nat64Prefixes, pe.discoveredNAT64)
}

func (pe *PolicyEngine) isHostLoopbackPrefixLocked(p netip.Prefix) bool {
	return isHostLoopbackOrUnspecifiedPrefixWithNAT64(p, pe.nat64Prefixes, pe.discoveredNAT64)
}

// EvaluateIP checks whether a direct-IP outbound connection to (addr, proto, port) is permitted.
// Host loopback/unspecified destinations (127.0.0.0/8, 0.0.0.0/8, ::1/128, ::/128 and their
// mapped/transition forms) are always denied unless matched by an explicit CIDR allow rule
// strictly within loopback/unspecified space. When block_private is enabled, broad CIDR allow
// rules such as 0.0.0.0/0 never permit private/IMDS addresses — only an allow rule whose
// matching prefix is itself strictly contained within private/reserved space overrides it.
func (pe *PolicyEngine) EvaluateIP(addr netip.Addr, proto string, port uint16) Decision {
	addr = addr.Unmap()
	proto = strings.ToLower(proto)

	pe.mu.RLock()
	defer pe.mu.RUnlock()
	isPriv := pe.isPrivateAddrLocked(addr)
	isLoopback := pe.isHostLoopbackAddrLocked(addr)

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
		matchedPrefix, ok := pe.matchingPrefixLocked(r.prefixes, addr, !r.allow)
		if !ok {
			continue
		}
		if !r.allow {
			return Decision{Allowed: false, Reason: "matched egress CIDR deny rule", RuleIndex: i}
		}
		if isLoopback && !pe.isHostLoopbackPrefixLocked(matchedPrefix) {
			// Broad prefix (e.g. 0.0.0.0/0) must not silently expose host loopback/unspecified.
			continue
		}
		if pe.blockPrivate && isPriv && !pe.isPrivatePrefixLocked(matchedPrefix) {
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
	if isLoopback {
		return Decision{Allowed: false, Reason: "blocked host loopback/unspecified IP", RuleIndex: -1}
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

	pe.mu.RLock()
	defer pe.mu.RUnlock()
	isPriv := pe.isPrivateAddrLocked(addr)
	isLoopback := pe.isHostLoopbackAddrLocked(addr)

	seenDomainDeny := false
	seenDomainAllow := false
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
				if _, ok := pe.matchingPrefixLocked(r.prefixes, addr, true); ok {
					return Decision{Allowed: false, Reason: "matched egress CIDR deny rule", RuleIndex: i}
				}
			}
			continue
		}
		if len(r.prefixes) > 0 {
			if matchedPrefix, ok := pe.matchingPrefixLocked(r.prefixes, addr, false); ok {
				loopbackOK := !isLoopback || pe.isHostLoopbackPrefixLocked(matchedPrefix)
				privateOK := !pe.blockPrivate || !isPriv || pe.isPrivatePrefixLocked(matchedPrefix)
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
		if host != "" && len(r.domains) > 0 && matchesAnyDomain(r.domains, host) {
			if !isLoopback && (!pe.blockPrivate || !isPriv) {
				return Decision{Allowed: true, Reason: "matched egress domain allow rule", RuleIndex: i}
			}
			// An earlier matching domain allow rule means the flow is domain-scoped
			// and must still satisfy L7 inspection even if a later explicit CIDR rule
			// authorizes the resolved private/loopback IP.
			seenDomainAllow = true
		}
	}

	if pe.blockPrivate && isPriv {
		return Decision{Allowed: false, Reason: "blocked private/reserved IP", RuleIndex: -1}
	}
	if isLoopback {
		return Decision{Allowed: false, Reason: "blocked host loopback/unspecified IP", RuleIndex: -1}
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
// Host loopback/unspecified IPs are always denied unless matched by an explicit loopback/
// unspecified CIDR allow rule. When block_private is enabled, private/metadata IPs are
// always blocked unless explicitly permitted by a higher-priority private-scoped allow rule.
func (pe *PolicyEngine) EvaluateResolvedIP(
	addr netip.Addr,
	proto string,
	port uint16,
	domainRuleIdx int,
) Decision {
	addr = addr.Unmap()
	proto = strings.ToLower(proto)

	pe.mu.RLock()
	defer pe.mu.RUnlock()
	isPriv := pe.isPrivateAddrLocked(addr)
	isLoopback := pe.isHostLoopbackAddrLocked(addr)

	limit := len(pe.rules)
	if domainRuleIdx >= 0 && domainRuleIdx < limit {
		limit = domainRuleIdx
	}

	for i := 0; i < limit; i++ {
		r := pe.rules[i]
		if !r.matchesProtoPort(proto, port) || len(r.prefixes) == 0 {
			continue
		}
		matchedPrefix, ok := pe.matchingPrefixLocked(r.prefixes, addr, !r.allow)
		if !ok {
			continue
		}
		if !r.allow {
			return Decision{Allowed: false, Reason: "resolved IP matched CIDR deny rule", RuleIndex: i}
		}
		if isLoopback && !pe.isHostLoopbackPrefixLocked(matchedPrefix) {
			continue
		}
		if pe.blockPrivate && isPriv && !pe.isPrivatePrefixLocked(matchedPrefix) {
			continue
		}
		return Decision{Allowed: true, Reason: "resolved IP matched CIDR allow rule", RuleIndex: i}
	}

	if pe.blockPrivate && isPriv {
		return Decision{Allowed: false, Reason: "resolved IP is private/reserved (SSRF protection)", RuleIndex: -1}
	}
	if isLoopback {
		return Decision{Allowed: false, Reason: "resolved IP is host loopback/unspecified", RuleIndex: -1}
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

func nat64EmbeddedPrefixSpecificity(nat64Bits, v4Bits int) int {
	if nat64Bits == 96 {
		return 96 + v4Bits
	}
	eff := nat64Bits + v4Bits
	// Account for the RFC 6052 u-octet (bits 64..71) when v4 bits straddle bit 64.
	if nat64Bits <= 64 && v4Bits > 64-nat64Bits {
		eff += 8
	}
	if eff > 128 {
		return 128
	}
	return eff
}

func (pe *PolicyEngine) embeddedIPv4MatchesLocked(p netip.Prefix, addr netip.Addr, includeNonNAT64Transition bool) (int, bool) {
	if !addr.Is6() || !p.Addr().Is4() {
		return 0, false
	}
	b := addr.As16()
	bestBits := -1

	if nat64WellKnown.Contains(addr) {
		v4 := netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
		if p.Contains(v4) {
			bestBits = 96 + p.Bits()
		}
	}
	checkNAT64List := func(list []netip.Prefix) {
		for _, nat64 := range list {
			if !nat64.Contains(addr) {
				continue
			}
			if v4, ok := extractRFC6052IPv4(addr, nat64.Bits()); ok && p.Contains(v4) {
				if eff := nat64EmbeddedPrefixSpecificity(nat64.Bits(), p.Bits()); eff > bestBits {
					bestBits = eff
				}
			}
		}
	}
	checkNAT64List(pe.nat64Prefixes)
	checkNAT64List(pe.discoveredNAT64)

	if includeNonNAT64Transition {
		switch {
		case ipv4Compat.Contains(addr) && addr != netip.IPv6Unspecified() && addr != ipv6Loopback:
			v4 := netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
			if p.Contains(v4) && 96+p.Bits() > bestBits {
				bestBits = 96 + p.Bits()
			}
		case sixToFour.Contains(addr):
			v4 := netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]})
			if p.Contains(v4) && 16+p.Bits() > bestBits {
				bestBits = 16 + p.Bits()
			}
		case teredoPrefix.Contains(addr):
			clientV4 := netip.AddrFrom4([4]byte{^b[12], ^b[13], ^b[14], ^b[15]})
			serverV4 := netip.AddrFrom4([4]byte{b[4], b[5], b[6], b[7]})
			if (p.Contains(clientV4) || p.Contains(serverV4)) && 32+p.Bits() > bestBits {
				bestBits = 32 + p.Bits()
			}
		}
	}

	if bestBits < 0 {
		return 0, false
	}
	return bestBits, true
}

func (pe *PolicyEngine) matchingPrefixLocked(prefixes []netip.Prefix, addr netip.Addr, includeNonNAT64Transition bool) (netip.Prefix, bool) {
	var best netip.Prefix
	bestBits := -1
	found := false
	for _, p := range prefixes {
		var effBits int
		if p.Contains(addr) {
			effBits = p.Bits()
		} else if embBits, ok := pe.embeddedIPv4MatchesLocked(p, addr, includeNonNAT64Transition); ok {
			effBits = embBits
		} else {
			continue
		}
		if !found ||
			effBits > bestBits ||
			(effBits == bestBits && pe.isPrivatePrefixLocked(p) && !pe.isPrivatePrefixLocked(best)) ||
			(effBits == bestBits && pe.isHostLoopbackPrefixLocked(p) && !pe.isHostLoopbackPrefixLocked(best)) {
			best = p
			bestBits = effBits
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
