package netstack

import (
	"fmt"
	"net/netip"
	"strings"
)

const (
	DefaultGuestIP    = "10.0.2.15"
	DefaultGatewayIP  = "10.0.2.2"
	DefaultDNSIP      = "10.0.2.3"
	DefaultGatewayMAC = "52:55:0a:00:02:02"
	DefaultSubnetBits = 24
	DefaultMTU        = 1500
)

// Config is the top-level JSON configuration passed to quicksand-net at startup.
type Config struct {
	QemuListen    string         `json:"qemu_listen"`              // "unix:/path" or "tcp:127.0.0.1:0"
	ControlListen string         `json:"control_listen,omitempty"` // "tcp:127.0.0.1:0" (default)
	ControlToken  string         `json:"control_token,omitempty"`
	GuestIP       string         `json:"guest_ip,omitempty"`
	GatewayIP     string         `json:"gateway_ip,omitempty"`
	DNSIP         string         `json:"dns_ip,omitempty"`
	Policy        PolicyConfig   `json:"policy"`
	GuestForwards []GuestForward `json:"guest_forwards,omitempty"`
	Ingress       []IngressSpec  `json:"ingress,omitempty"`
}

// PolicyConfig describes egress enforcement rules and toggles.
type PolicyConfig struct {
	DefaultEgress string       `json:"default_egress"` // "deny" (default) or "allow"
	Egress        []EgressRule `json:"egress,omitempty"`
	BlockPrivate  *bool        `json:"block_private,omitempty"` // defaults to true
	InspectSNI    *bool        `json:"inspect_sni,omitempty"`   // defaults to true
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
}

// IngressSpec exposes a guest port on a host bind address with optional source CIDR filtering.
type IngressSpec struct {
	ID        string   `json:"id,omitempty"`
	HostAddr  string   `json:"host_address"`
	HostPort  uint16   `json:"host_port"`
	GuestAddr string   `json:"guest_addr,omitempty"` // defaults to GuestIP
	GuestPort uint16   `json:"guest_port"`
	Protocol  string   `json:"protocol,omitempty"` // "tcp" (default) or "udp"
	AllowFrom []string `json:"allow_from,omitempty"`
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

// parseCIDROrIP parses either CIDR notation ("10.0.0.0/8") or a bare IP ("1.1.1.1").
func parseCIDROrIP(raw string) (netip.Prefix, error) {
	s := strings.TrimSpace(raw)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("invalid CIDR %q: %w", raw, err)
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
