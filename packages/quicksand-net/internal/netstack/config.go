package netstack

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"strings"
)

const (
	ProtocolVersion          = 5
	MaxPolicyJSONBytes       = 4 << 20 // 4 MiB (shared across startup and live updates)
	DefaultGuestIP           = "10.0.2.15"
	DefaultGatewayIP         = "10.0.2.2"
	DefaultDNSIP             = "10.0.2.3"
	DefaultSMBIP             = "10.0.2.100"
	DefaultSMBPort           = 445
	DefaultGuestForwardIP    = "10.0.2.101"
	DefaultGatewayMAC        = "52:55:0a:00:02:02"
	DefaultSubnetBits        = 24
	DefaultMTU               = 1500
	DefaultMaxTCPEgressFlows = 512
	DefaultMaxUDPEgressFlows = 256
	DefaultMaxGuestFwdFlows  = 128
	DefaultMaxSMBFwdFlows    = 64
	DefaultMaxDNSWorkers     = 64

	ForwardHostToGuest = "host_to_guest"
	ForwardGuestToHost = "guest_to_host"
)

// Config is the top-level JSON configuration passed to quicksand-net at startup.
type Config struct {
	QemuListen            string           `json:"qemu_listen"`                        // "unix:/path" or "tcp:127.0.0.1:0"
	QemuExpectedParentPID int              `json:"qemu_expected_parent_pid,omitempty"` // optional parent PID for peer auth
	QemuDeferPeerAuth     bool             `json:"qemu_defer_peer_auth,omitempty"`     // wait for PUT /qemu-peer PID registration before accepting QEMU peer
	ControlListen         string           `json:"control_listen,omitempty"`           // "tcp:127.0.0.1:0" (default)
	ControlToken          string           `json:"control_token,omitempty"`
	GuestIP               string           `json:"guest_ip,omitempty"`
	GatewayIP             string           `json:"gateway_ip,omitempty"`
	DNSIP                 string           `json:"dns_ip,omitempty"`
	MaxTCPEgressFlows     int              `json:"max_tcp_egress_flows,omitempty"`
	MaxUDPEgressFlows     int              `json:"max_udp_egress_flows,omitempty"`
	MaxGuestFwdFlows      int              `json:"max_guest_fwd_flows,omitempty"`
	MaxDNSWorkers         int              `json:"max_dns_workers,omitempty"`
	Policy                PolicyConfig     `json:"policy"`
	InternalSMB           *InternalSMBSpec `json:"internal_smb,omitempty"`     // boot-only immutable SMB mount pinhole
	InternalIngress       []ForwardSpec    `json:"internal_ingress,omitempty"` // boot-only immutable internal channels (e.g. guest-agent)
	Forwards              []ForwardSpec    `json:"forwards,omitempty"`         // initial user forwards (host_to_guest + guest_to_host)

	rawPolicyBytes int
}

// UnmarshalJSON decodes Config strictly while enforcing MaxPolicyJSONBytes on
// the nested "policy" object.
func (c *Config) UnmarshalJSON(data []byte) error {
	type configAlias Config
	raw := struct {
		*configAlias
		Policy json.RawMessage `json:"policy"`
	}{
		configAlias: (*configAlias)(c),
	}
	if err := DecodeStrictJSON(bytes.NewReader(data), &raw); err != nil {
		return err
	}
	trimmed := bytes.TrimSpace(raw.Policy)
	c.rawPolicyBytes = len(trimmed)
	if len(trimmed) > MaxPolicyJSONBytes {
		return fmt.Errorf("policy exceeds maximum size of %d bytes (%d bytes)", MaxPolicyJSONBytes, len(trimmed))
	}
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		c.Policy = PolicyConfig{}
		return nil
	}
	var policy PolicyConfig
	if err := DecodeStrictJSON(bytes.NewReader(trimmed), &policy); err != nil {
		return err
	}
	c.Policy = policy
	return nil
}

// PolicyConfig describes ordered egress and ingress firewall rules.
// Unmatched outbound egress is always denied; unmatched inbound callers on
// declared Forward(Host, Guest) listeners are always allowed. Private,
// reserved, cloud-metadata, and host-loopback ranges are always protected
// unless explicitly permitted via targets ("lan"), narrow CIDRs, or
// domain resolved_in prefixes.
type PolicyConfig struct {
	Generation    uint64        `json:"generation,omitempty"`
	Egress        []EgressRule  `json:"egress,omitempty"`
	Ingress       []IngressRule `json:"ingress,omitempty"`
	InspectSNI    *bool         `json:"inspect_sni,omitempty"` // defaults to true
	NAT64Prefixes []string      `json:"nat64_prefixes,omitempty"`
}

// EgressRule matches outbound connections from the guest.
type EgressRule struct {
	Action     string   `json:"action,omitempty"`      // "allow" (default) or "deny"
	Targets    []string `json:"targets,omitempty"`     // built-in targets: "public", "lan"
	Domains    []string `json:"domains,omitempty"`     // exact, "*.example.com", or "*"
	CIDRs      []string `json:"cidrs,omitempty"`       // IP/CIDR prefixes
	ResolvedIn []string `json:"resolved_in,omitempty"` // optional CIDR pin for allow domain rules
	Ports      []int    `json:"ports,omitempty"`
	Protocol   string   `json:"protocol,omitempty"` // "any" (default), "tcp", "udp"
}

// IngressRule matches inbound caller IPs reaching forwarded guest ports.
type IngressRule struct {
	Action   string   `json:"action,omitempty"`   // "allow" (default) or "deny"
	CIDRs    []string `json:"cidrs,omitempty"`    // empty matches any remote IP
	Ports    []int    `json:"ports,omitempty"`    // guest destination ports; empty matches all
	Protocol string   `json:"protocol,omitempty"` // "any" (default), "tcp", "udp"
}

// InternalSMBSpec configures the boot-only immutable host SMB mount pinhole.
type InternalSMBSpec struct {
	GuestIP   string `json:"guest_ip,omitempty"`   // defaults to 10.0.2.100
	GuestPort uint16 `json:"guest_port,omitempty"` // defaults to 445
	HostAddr  string `json:"host_addr"`            // "127.0.0.1" or "unix:/path"
	HostPort  uint16 `json:"host_port,omitempty"`  // >0 for TCP, 0 for unix:
}

// ForwardSpec describes a pure host<->guest port tunnel with no firewall fields.
type ForwardSpec struct {
	ID            string `json:"id,omitempty"`
	InstanceID    string `json:"instance_id,omitempty"`    // unique occurrence identity (sidecar-generated if omitted on POST /forwards)
	ExpectedEpoch uint64 `json:"expected_epoch,omitempty"` // optional monotonic forward epoch fence checked on POST /forwards
	Direction     string `json:"direction,omitempty"`      // "host_to_guest" (default) or "guest_to_host"
	Protocol      string `json:"protocol,omitempty"`       // "tcp" (default) or "udp" (host_to_guest only)
	HostAddr      string `json:"host_address,omitempty"`   // default "127.0.0.1"
	HostPort      uint16 `json:"host_port"`                // 0 = ephemeral (host_to_guest only)
	GuestAddr     string `json:"guest_address,omitempty"`  // default GuestIP (host_to_guest) or DefaultGuestForwardIP (guest_to_host)
	GuestPort     uint16 `json:"guest_port"`
}

// StateUpdate is the payload for atomic PUT /state updates.
type StateUpdate struct {
	Policy     PolicyConfig   `json:"policy"`
	Forwards   *[]ForwardSpec `json:"forwards,omitempty"`    // nil = leave existing forwards untouched
	MutationID string         `json:"mutation_id,omitempty"` // optional caller-supplied mutation identity echoed in StateSnapshot
}

// StateSnapshot is returned by GET /state and PUT /state.
type StateSnapshot struct {
	Generation   uint64        `json:"generation"`
	ForwardEpoch uint64        `json:"forward_epoch,omitempty"`
	MutationID   string        `json:"mutation_id,omitempty"`
	Policy       PolicyConfig  `json:"policy"`
	Forwards     []ForwardSpec `json:"forwards"`
}

func (c *Config) applyDefaults() {
	if c.GuestIP == "" {
		c.GuestIP = DefaultGuestIP
	}
	if c.GatewayIP == "" {
		c.GatewayIP = DefaultGatewayIP
	}
	if c.DNSIP == "" {
		c.DNSIP = DefaultDNSIP
	}
	if c.ControlListen == "" {
		c.ControlListen = "tcp:127.0.0.1:0"
	}
	if c.MaxTCPEgressFlows <= 0 {
		c.MaxTCPEgressFlows = DefaultMaxTCPEgressFlows
	}
	if c.MaxUDPEgressFlows <= 0 {
		c.MaxUDPEgressFlows = DefaultMaxUDPEgressFlows
	}
	if c.MaxGuestFwdFlows <= 0 {
		c.MaxGuestFwdFlows = DefaultMaxGuestFwdFlows
	}
	if c.MaxDNSWorkers <= 0 {
		c.MaxDNSWorkers = DefaultMaxDNSWorkers
	}
}

func (p PolicyConfig) inspectSNI() bool {
	if p.InspectSNI == nil {
		return true
	}
	return *p.InspectSNI
}

func (p PolicyConfig) clone() PolicyConfig {
	out := p
	if p.InspectSNI != nil {
		v := *p.InspectSNI
		out.InspectSNI = &v
	}
	if p.Egress != nil {
		out.Egress = make([]EgressRule, len(p.Egress))
		for i, r := range p.Egress {
			r.Targets = append([]string(nil), r.Targets...)
			r.Domains = append([]string(nil), r.Domains...)
			r.CIDRs = append([]string(nil), r.CIDRs...)
			r.ResolvedIn = append([]string(nil), r.ResolvedIn...)
			r.Ports = append([]int(nil), r.Ports...)
			out.Egress[i] = r
		}
	}
	if p.Ingress != nil {
		out.Ingress = make([]IngressRule, len(p.Ingress))
		for i, r := range p.Ingress {
			r.CIDRs = append([]string(nil), r.CIDRs...)
			r.Ports = append([]int(nil), r.Ports...)
			out.Ingress[i] = r
		}
	}
	if p.NAT64Prefixes != nil {
		out.NAT64Prefixes = append([]string(nil), p.NAT64Prefixes...)
	}
	return out
}

// ValidatePolicyJSONSize enforces MaxPolicyJSONBytes uniformly on startup and live updates.
func ValidatePolicyJSONSize(cfg PolicyConfig) error {
	raw, err := json.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("marshal policy: %w", err)
	}
	if len(raw) > MaxPolicyJSONBytes {
		return fmt.Errorf("policy exceeds maximum size of %d bytes (%d bytes)", MaxPolicyJSONBytes, len(raw))
	}
	return nil
}

// DecodeStrictJSON decodes a single JSON object from r, rejecting unknown fields
// and trailing tokens.
func DecodeStrictJSON(r io.Reader, dst any) error {
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return fmt.Errorf("unexpected trailing data after JSON payload")
	}
	return nil
}

// parseCIDROrIP parses CIDR notation ("10.0.0.0/8") or a bare IP ("1.1.1.1"),
// normalizing IPv4-mapped IPv6 addresses/prefixes to IPv4.
func parseCIDROrIP(raw string) (netip.Prefix, error) {
	s := strings.TrimSpace(raw)
	if strings.Contains(s, "%") {
		return netip.Prefix{}, fmt.Errorf("invalid CIDR %q: IPv6 zone identifiers are not allowed", raw)
	}
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("invalid CIDR %q: %w", raw, err)
		}
		if p.Addr().Is4In6() && p.Bits() >= 96 {
			return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked(), nil
		}
		return p.Masked(), nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid IP %q: %w", raw, err)
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

// ValidateForwardID checks that id is URL/path-safe ([A-Za-z0-9._-], max 64 chars).
func ValidateForwardID(id string) error {
	if id == "" {
		return nil
	}
	if len(id) > 64 {
		return fmt.Errorf("forward id %q exceeds 64 characters", id)
	}
	if id == "." || id == ".." || strings.Contains(id, "..") {
		return fmt.Errorf("invalid forward id %q: dot segments are not allowed", id)
	}
	for i := 0; i < len(id); i++ {
		ch := id[i]
		ok := (ch >= 'a' && ch <= 'z') ||
			(ch >= 'A' && ch <= 'Z') ||
			(ch >= '0' && ch <= '9') ||
			ch == '.' || ch == '_' || ch == '-'
		if !ok {
			return fmt.Errorf("invalid forward id %q: allowed characters are [A-Za-z0-9._-]", id)
		}
	}
	return nil
}

// normalizeDomain lowercases and strips trailing dots from a domain or wildcard pattern.
func normalizeDomain(d string) string {
	s := strings.ToLower(strings.TrimSpace(d))
	if s == "*" {
		return "*"
	}
	if strings.HasPrefix(s, "*.") {
		suffix := strings.TrimRight(s[2:], ".")
		if suffix == "" {
			return ""
		}
		return "*." + suffix
	}
	return strings.TrimRight(s, ".")
}

// toFQDN returns an absolute DNS name ending with a root dot so OS resolvers do not
// apply local search domains / ndots expansion. "localhost" is kept unqualified so
// Go's pure-Go resolver still matches /etc/hosts entries when CGO_ENABLED=0.
func toFQDN(normDomain string) string {
	if normDomain == "" || normDomain == "localhost" || strings.HasSuffix(normDomain, ".") {
		return normDomain
	}
	return normDomain + "."
}
