package netstack

import (
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// Decision is the result of evaluating an egress or ingress policy check.
type Decision struct {
	Allowed bool
	Reason  string
}

// NetworkEvent records an allow/deny decision for debugging and auditing.
type NetworkEvent struct {
	Timestamp string `json:"timestamp"`
	Direction string `json:"direction"` // "egress", "dns", "ingress"
	Protocol  string `json:"protocol"`
	Target    string `json:"target"`
	Port      uint16 `json:"port,omitempty"`
	Source    string `json:"source,omitempty"`
	Allowed   bool   `json:"allowed"`
	Reason    string `json:"reason"`
}

type compiledRule struct {
	domains   []string
	prefixes  []netip.Prefix
	ports     map[uint16]struct{}
	protocol  string // "any", "tcp", "udp"
	allow     bool
	hasTarget bool // true if domains or prefixes is non-empty
}

// PolicyEngine evaluates egress rules and records recent audit events.
// Safe for concurrent reads and hot policy swaps via Update.
type PolicyEngine struct {
	mu            sync.RWMutex
	defaultAllow  bool
	blockPrivate  bool
	inspectSNI    bool
	rules         []compiledRule
	events        []NetworkEvent
	maxEvents     int
}

// privatePrefixes covers loopback, RFC1918, link-local (including cloud IMDS 169.254.169.254),
// CGNAT, benchmarking/fake-IP, multicast, unspecified, and IPv6 ULA/link-local/loopback.
var privatePrefixes = mustParsePrefixes([]string{
	"0.0.0.0/8",
	"10.0.0.0/8",
	"100.64.0.0/10",
	"127.0.0.0/8",
	"169.254.0.0/16",
	"172.16.0.0/12",
	"192.0.0.0/24",
	"192.168.0.0/16",
	"198.18.0.0/15",
	"224.0.0.0/4",
	"240.0.0.0/4",
	"::/128",
	"::1/128",
	"fc00::/7",
	"fe80::/10",
	"ff00::/8",
})

func mustParsePrefixes(raw []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// IsPrivateAddr returns true if addr falls in any loopback, private, link-local,
// cloud metadata, multicast, or reserved range. Unmaps IPv4-mapped IPv6 addresses first.
func IsPrivateAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	addr = addr.Unmap()
	for _, p := range privatePrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// NewPolicyEngine compiles cfg into an active PolicyEngine.
func NewPolicyEngine(cfg PolicyConfig) (*PolicyEngine, error) {
	pe := &PolicyEngine{maxEvents: 500}
	if err := pe.Update(cfg); err != nil {
		return nil, err
	}
	return pe, nil
}

// Update atomically replaces the compiled policy rules.
func (pe *PolicyEngine) Update(cfg PolicyConfig) error {
	defaultAction := strings.ToLower(strings.TrimSpace(cfg.DefaultEgress))
	if defaultAction == "" {
		defaultAction = "deny"
	}
	if defaultAction != "allow" && defaultAction != "deny" {
		return fmt.Errorf("invalid default_egress %q: expected 'allow' or 'deny'", cfg.DefaultEgress)
	}

	compiled := make([]compiledRule, 0, len(cfg.Egress))
	for i, r := range cfg.Egress {
		cr, err := compileRule(r)
		if err != nil {
			return fmt.Errorf("egress[%d]: %w", i, err)
		}
		compiled = append(compiled, cr)
	}

	pe.mu.Lock()
	pe.defaultAllow = defaultAction == "allow"
	pe.blockPrivate = cfg.blockPrivate()
	pe.inspectSNI = cfg.inspectSNI()
	pe.rules = compiled
	pe.mu.Unlock()
	return nil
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
		domains:   domains,
		prefixes:  prefixes,
		ports:     ports,
		protocol:  proto,
		allow:     action == "allow",
		hasTarget: len(domains) > 0 || len(prefixes) > 0,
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
// A domain is allowed at DNS time if:
//   - a matching domain-level rule allows it (ignoring port/proto since DNS has neither),
//   - unless a higher-precedence unconditional domain deny rule (no port restriction) denies it.
// Note: port-specific rules are re-evaluated when the connection actually opens.
func (pe *PolicyEngine) EvaluateDNS(domain string) Decision {
	host := normalizeDomain(domain)
	pe.mu.RLock()
	defer pe.mu.RUnlock()

	for _, r := range pe.rules {
		if len(r.domains) == 0 && r.hasTarget {
			// CIDR-only rule does not apply to DNS queries.
			continue
		}
		if len(r.domains) > 0 && !matchesAnyDomain(r.domains, host) {
			continue
		}
		if r.allow {
			return Decision{Allowed: true, Reason: "matched egress allow rule"}
		}
		// Only short-circuit DNS on deny rules that apply to all ports and protocols.
		if len(r.ports) == 0 && r.protocol == "any" {
			return Decision{Allowed: false, Reason: "matched egress deny rule"}
		}
	}

	if pe.defaultAllow {
		return Decision{Allowed: true, Reason: "default egress allow"}
	}
	return Decision{Allowed: false, Reason: "default egress deny"}
}

// EvaluateDomain checks whether an outbound connection to (domain, proto, port) is permitted.
func (pe *PolicyEngine) EvaluateDomain(domain, proto string, port uint16) Decision {
	host := normalizeDomain(domain)
	proto = strings.ToLower(proto)

	pe.mu.RLock()
	defer pe.mu.RUnlock()

	for _, r := range pe.rules {
		if !r.matchesProtoPort(proto, port) {
			continue
		}
		if r.hasTarget {
			if len(r.domains) == 0 || !matchesAnyDomain(r.domains, host) {
				continue
			}
		}
		if r.allow {
			return Decision{Allowed: true, Reason: "matched egress domain allow rule"}
		}
		return Decision{Allowed: false, Reason: "matched egress domain deny rule"}
	}

	if pe.defaultAllow {
		return Decision{Allowed: true, Reason: "default egress allow"}
	}
	return Decision{Allowed: false, Reason: "default egress deny"}
}

// EvaluateIP checks whether a direct-IP outbound connection to (addr, proto, port) is permitted.
// Explicit CIDR allow rules may permit a specific private IP when the user explicitly listed it;
// default-allow catch-all never permits private IPs when block_private is enabled.
func (pe *PolicyEngine) EvaluateIP(addr netip.Addr, proto string, port uint16) Decision {
	addr = addr.Unmap()
	proto = strings.ToLower(proto)

	pe.mu.RLock()
	defer pe.mu.RUnlock()

	for _, r := range pe.rules {
		if !r.matchesProtoPort(proto, port) {
			continue
		}
		if r.hasTarget {
			if len(r.prefixes) == 0 || !matchesAnyPrefix(r.prefixes, addr) {
				continue
			}
		} else if pe.blockPrivate && IsPrivateAddr(addr) {
			// Wildcard (targetless) rules do not bypass block_private.
			continue
		}
		if r.allow {
			return Decision{Allowed: true, Reason: "matched egress CIDR allow rule"}
		}
		return Decision{Allowed: false, Reason: "matched egress CIDR deny rule"}
	}

	if pe.blockPrivate && IsPrivateAddr(addr) {
		return Decision{Allowed: false, Reason: "blocked private/reserved IP"}
	}
	if pe.defaultAllow {
		return Decision{Allowed: true, Reason: "default egress allow"}
	}
	return Decision{Allowed: false, Reason: "default egress deny"}
}

// EvaluateResolvedIP validates an upstream IP resolved from a domain right before dialing.
// Blocks private/loopback/metadata IPs when block_private is enabled (defeating DNS rebinding),
// and honors explicit CIDR deny rules.
func (pe *PolicyEngine) EvaluateResolvedIP(addr netip.Addr, proto string, port uint16) Decision {
	addr = addr.Unmap()
	proto = strings.ToLower(proto)

	pe.mu.RLock()
	defer pe.mu.RUnlock()

	if pe.blockPrivate && IsPrivateAddr(addr) {
		return Decision{Allowed: false, Reason: "resolved IP is private/reserved (SSRF protection)"}
	}
	for _, r := range pe.rules {
		if !r.allow && len(r.prefixes) > 0 && r.matchesProtoPort(proto, port) && matchesAnyPrefix(r.prefixes, addr) {
			return Decision{Allowed: false, Reason: "resolved IP matched CIDR deny rule"}
		}
	}
	return Decision{Allowed: true, Reason: "resolved IP allowed"}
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

func matchesAnyPrefix(prefixes []netip.Prefix, addr netip.Addr) bool {
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// RecordEvent appends an event to the bounded audit ring buffer.
func (pe *PolicyEngine) RecordEvent(ev NetworkEvent) {
	if ev.Timestamp == "" {
		ev.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	pe.mu.Lock()
	if len(pe.events) >= pe.maxEvents {
		copy(pe.events, pe.events[1:])
		pe.events[len(pe.events)-1] = ev
	} else {
		pe.events = append(pe.events, ev)
	}
	pe.mu.Unlock()
}

// Events returns a snapshot copy of recorded audit events.
func (pe *PolicyEngine) Events() []NetworkEvent {
	pe.mu.RLock()
	defer pe.mu.RUnlock()
	out := make([]NetworkEvent, len(pe.events))
	copy(out, pe.events)
	return out
}
