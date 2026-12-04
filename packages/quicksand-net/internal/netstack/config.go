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
	ProtocolVersion          = 1
	MaxPolicyJSONBytes       = 4 << 20 // 4 MiB (shared across startup and PUT /policy)
	DefaultGuestIP           = "10.0.2.15"
	DefaultGatewayIP         = "10.0.2.2"
	DefaultDNSIP             = "10.0.2.3"
	DefaultSMBIP             = "10.0.2.100"
	DefaultSMBPort           = 445
	DefaultGatewayMAC        = "52:55:0a:00:02:02"
	DefaultSubnetBits        = 24
	DefaultMTU               = 1500
	DefaultMaxTCPEgressFlows = 512
	DefaultMaxUDPEgressFlows = 256
	DefaultMaxGuestFwdFlows  = 128
	DefaultMaxSMBFwdFlows    = 64
	DefaultMaxDNSWorkers     = 64
	InternalIngressPrefix    = "_quicksand_"
)

// Config is the top-level JSON configuration passed to quicksand-net at startup.
type Config struct {
	QemuListen            string         `json:"qemu_listen"`                        // "unix:/path" or "tcp:127.0.0.1:0"
	QemuExpectedParentPID int            `json:"qemu_expected_parent_pid,omitempty"` // optional parent PID for peer auth
	QemuDeferPeerAuth     bool           `json:"qemu_defer_peer_auth,omitempty"`     // wait for PUT /qemu-peer PID registration before accepting QEMU peer
	ControlListen         string         `json:"control_listen,omitempty"`           // "tcp:127.0.0.1:0" (default)
	ControlToken          string         `json:"control_token,omitempty"`
	GuestIP               string         `json:"guest_ip,omitempty"`
	GatewayIP             string         `json:"gateway_ip,omitempty"`
	DNSIP                 string         `json:"dns_ip,omitempty"`
	MaxTCPEgressFlows     int            `json:"max_tcp_egress_flows,omitempty"`
	MaxUDPEgressFlows     int            `json:"max_udp_egress_flows,omitempty"`
	MaxGuestFwdFlows      int            `json:"max_guest_fwd_flows,omitempty"`
	MaxDNSWorkers         int            `json:"max_dns_workers,omitempty"`
	Policy                PolicyConfig   `json:"policy"`
	GuestForwards         []GuestForward `json:"guest_forwards,omitempty"`
	Ingress               []IngressSpec  `json:"ingress,omitempty"`

	// rawPolicyBytes records the wire byte length of the JSON "policy" object
	// when Config is decoded from JSON so startup enforces the same wire-size
	// ceiling as PUT /policy even when the caller serializes empty slices.
	rawPolicyBytes int
}

// UnmarshalJSON decodes Config strictly while measuring the exact wire byte
// length of the nested "policy" object against MaxPolicyJSONBytes so startup
// configuration and live PUT /policy updates enforce the same limit.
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

// PolicyConfig describes egress enforcement rules and toggles.
type PolicyConfig struct {
	Generation    uint64       `json:"generation,omitempty"` // monotonically increasing update generation (optional)
	DefaultEgress string       `json:"default_egress"`       // "deny" (default) or "allow"
	Egress        []EgressRule `json:"egress,omitempty"`
	BlockPrivate  *bool        `json:"block_private,omitempty"`  // defaults to true
	InspectSNI    *bool        `json:"inspect_sni,omitempty"`    // defaults to true
	NAT64Prefixes []string     `json:"nat64_prefixes,omitempty"` // optional RFC 6052 NAT64 translation prefixes
}

// EgressRule matches outbound connections from the guest.
type EgressRule struct {
	Domains  []string `json:"domains,omitempty"`
	CIDRs    []string `json:"cidrs,omitempty"`
	Ports    []int    `json:"ports,omitempty"`
	Protocol string   `json:"protocol,omitempty"` // "any" (default), "tcp", "udp"
	Action   string   `json:"action,omitempty"`   // "allow" (default) or "deny"
}

// GuestForward maps a virtual IP:port on the guest subnet to a host TCP target.
// Used for internal SMB mounts (10.0.2.100:445) and Forward(Guest, Host).
type GuestForward struct {
	GuestIP   string `json:"guest_ip"`
	GuestPort uint16 `json:"guest_port"`
	HostAddr  string `json:"host_addr"`
	HostPort  uint16 `json:"host_port"`
	Internal  bool   `json:"internal,omitempty"` // true for internal pinholes (e.g. SMB) with dedicated flow budget
}

// IngressSpec exposes a guest port on a host bind address with optional source CIDR filtering.
type IngressSpec struct {
	ID               string   `json:"id,omitempty"`
	InstanceID       string   `json:"instance_id,omitempty"` // server-assigned monotonic token fencing ordinary DELETEs
	HostAddr         string   `json:"host_address"`
	HostPort         uint16   `json:"host_port"`
	GuestAddr        string   `json:"guest_address,omitempty"` // defaults to GuestIP
	GuestPort        uint16   `json:"guest_port"`
	Protocol         string   `json:"protocol,omitempty"` // "tcp" (default) or "udp"
	AllowFrom        []string `json:"allow_from,omitempty"`
	PolicyGeneration uint64   `json:"policy_generation,omitempty"` // optional fence for policy-managed mutations
	OperationID      string   `json:"operation_id,omitempty"`      // optional client token so rollback DELETE fences unreserved POSTs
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
	if c.Policy.DefaultEgress == "" {
		c.Policy.DefaultEgress = "deny"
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

func (p PolicyConfig) blockPrivate() bool {
	if p.BlockPrivate == nil {
		return true
	}
	return *p.BlockPrivate
}

func (p PolicyConfig) inspectSNI() bool {
	if p.InspectSNI == nil {
		return true
	}
	return *p.InspectSNI
}

// ValidatePolicyJSONSize checks that cfg's JSON encoding fits within
// MaxPolicyJSONBytes so startup configuration and live PUT /policy updates
// enforce the same policy size ceiling.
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
// and trailing tokens so typos or injected fields fail loudly instead of silently.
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

// parseCIDROrIP parses either CIDR notation ("10.0.0.0/8") or a bare IP ("1.1.1.1").
// IPv4-mapped IPv6 addresses and prefixes (::ffff:a.b.c.d/96..128) are normalized
// to their equivalent IPv4 prefixes so they match unmapped IPv4 destinations.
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

// ValidateIngressID checks that id is URL/path-safe (ASCII alphanumerics, '.', '_', '-')
// and optionally enforces that the internal "_quicksand_" namespace is not used.
func ValidateIngressID(id string, allowInternal bool) error {
	if id == "" {
		return nil
	}
	if len(id) > 64 {
		return fmt.Errorf("ingress id %q exceeds 64 characters", id)
	}
	if id == "." || id == ".." || strings.Contains(id, "..") {
		return fmt.Errorf("invalid ingress id %q: dot segments are not allowed", id)
	}
	for i := 0; i < len(id); i++ {
		ch := id[i]
		ok := (ch >= 'a' && ch <= 'z') ||
			(ch >= 'A' && ch <= 'Z') ||
			(ch >= '0' && ch <= '9') ||
			ch == '.' || ch == '_' || ch == '-'
		if !ok {
			return fmt.Errorf("invalid ingress id %q: allowed characters are [A-Za-z0-9._-]", id)
		}
	}
	if !allowInternal && strings.HasPrefix(id, InternalIngressPrefix) {
		return fmt.Errorf("ingress id %q uses reserved prefix %q", id, InternalIngressPrefix)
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
// apply local search domains / ndots expansion.
func toFQDN(normDomain string) string {
	if normDomain == "" || strings.HasSuffix(normDomain, ".") {
		return normDomain
	}
	return normDomain + "."
}
