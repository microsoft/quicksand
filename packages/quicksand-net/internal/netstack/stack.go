package netstack

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/link/ethernet"
	"gvisor.dev/gvisor/pkg/tcpip/network/arp"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

const nicID tcpip.NICID = 1

// Engine owns the full userspace network stack, QEMU link, DNS server,
// egress/ingress enforcement, and control API.
type Engine struct {
	Stack   *stack.Stack
	ChEP    *channel.Endpoint
	Policy  *PolicyEngine
	FakeIPs *FakeIPPool
	DNS     *DNSServer
	Egress  *EgressHandler
	Ingress *IngressManager
	Link    *QemuStreamLink
	Control *ControlServer
}

// EngineOptions allows tests to inject a custom resolver/dialer or skip binding sockets.
type EngineOptions struct {
	Resolver                HostResolver
	DialContext             DialContextFunc
	ExpectContinueTimeout   time.Duration
	RequestBodyIdleTimeout  time.Duration
	ResponseBodyIdleTimeout time.Duration
	SkipQemuLink            bool
	SkipControl             bool
}

// StartEngine builds and starts all components from cfg.
func StartEngine(cfg Config, opts EngineOptions) (*Engine, error) {
	cfg.applyDefaults()

	guestIP, err := netip.ParseAddr(cfg.GuestIP)
	if err != nil || !guestIP.Is4() {
		return nil, fmt.Errorf("invalid guest_ip %q", cfg.GuestIP)
	}
	gwIP, err := netip.ParseAddr(cfg.GatewayIP)
	if err != nil || !gwIP.Is4() {
		return nil, fmt.Errorf("invalid gateway_ip %q", cfg.GatewayIP)
	}
	dnsIP, err := netip.ParseAddr(cfg.DNSIP)
	if err != nil || !dnsIP.Is4() {
		return nil, fmt.Errorf("invalid dns_ip %q", cfg.DNSIP)
	}

	if cfg.rawPolicyBytes > MaxPolicyJSONBytes {
		return nil, fmt.Errorf("policy exceeds maximum size of %d bytes (%d bytes)", MaxPolicyJSONBytes, cfg.rawPolicyBytes)
	}
	if err := ValidatePolicyJSONSize(cfg.Policy); err != nil {
		return nil, err
	}
	policy, err := NewPolicyEngine(cfg.Policy)
	if err != nil {
		return nil, fmt.Errorf("invalid policy: %w", err)
	}
	fakeIPs := NewFakeIPPool()

	mac, err := net.ParseMAC(DefaultGatewayMAC)
	if err != nil {
		return nil, err
	}

	// channel.Endpoint holds raw Ethernet frames; ethernet.New strips the 14-byte header
	// so the IP layer sees a standard 1500-byte MTU.
	chEP := channel.New(1024, DefaultMTU+header.EthernetMinimumSize, tcpip.LinkAddress(mac))
	ethEP := ethernet.New(chEP)

	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol,
			arp.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol,
			udp.NewProtocol,
			// Local stack ICMPv4 (e.g. gateway/DNS reachability). External egress
			// forwarding is TCP and UDP only; external ICMP echo (ping) is not
			// forwarded even under NetworkPolicy.FULL.
			icmp.NewProtocol4,
		},
	})

	// Enable TCP SACK and auto-tuned receive buffers for solid throughput.
	sack := tcpip.TCPSACKEnabled(true)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack)
	modRecv := tcpip.TCPModerateReceiveBufferOption(true)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &modRecv)

	if tcpErr := s.CreateNIC(nicID, ethEP); tcpErr != nil {
		return nil, fmt.Errorf("CreateNIC: %s", tcpErr)
	}

	// Add gateway IP FIRST so gVisor uses it as the primary source IP when
	// dialing into the guest (ingress). Add DNS IP and every virtual guest_forward
	// IP so gVisor's ARP layer responds for all local-subnet endpoints automatically.
	guestSubnet := netip.PrefixFrom(guestIP, DefaultSubnetBits).Masked()
	localIPs := []netip.Addr{gwIP, dnsIP}
	seen := map[netip.Addr]struct{}{gwIP: {}, dnsIP: {}}
	seenEndpoints := make(map[netip.AddrPort]struct{}, len(cfg.GuestForwards))
	for i, gf := range cfg.GuestForwards {
		ip, parseErr := netip.ParseAddr(gf.GuestIP)
		if parseErr != nil || !ip.Is4() {
			s.Close()
			return nil, fmt.Errorf("guest_forwards[%d]: invalid IPv4 guest_ip %q", i, gf.GuestIP)
		}
		if !guestSubnet.Contains(ip) || ip == guestSubnet.Addr() || ip == ipv4Broadcast(guestSubnet) {
			s.Close()
			return nil, fmt.Errorf("guest_forwards[%d]: guest_ip %q must be a host address inside guest subnet %s", i, gf.GuestIP, guestSubnet)
		}
		if ip == gwIP || ip == dnsIP || ip == guestIP {
			s.Close()
			return nil, fmt.Errorf("guest_forwards[%d]: guest_ip %q is reserved", i, gf.GuestIP)
		}
		isUnix := strings.HasPrefix(gf.HostAddr, "unix:")
		unixPath := strings.TrimPrefix(gf.HostAddr, "unix:")
		if gf.GuestPort == 0 || gf.HostAddr == "" || (isUnix && (unixPath == "" || gf.HostPort != 0)) || (!isUnix && gf.HostPort == 0) {
			s.Close()
			return nil, fmt.Errorf("guest_forwards[%d]: invalid target (expected host_addr+host_port or unix:<path> with host_port=0)", i)
		}
		ep := netip.AddrPortFrom(ip, gf.GuestPort)
		if _, dup := seenEndpoints[ep]; dup {
			s.Close()
			return nil, fmt.Errorf("guest_forwards[%d]: duplicate guest endpoint %s", i, ep)
		}
		seenEndpoints[ep] = struct{}{}
		if _, dup := seen[ip]; !dup {
			seen[ip] = struct{}{}
			localIPs = append(localIPs, ip)
		}
	}
	for _, ip := range localIPs {
		addr := tcpip.ProtocolAddress{
			Protocol: ipv4.ProtocolNumber,
			AddressWithPrefix: tcpip.AddressWithPrefix{
				Address:   tcpip.AddrFrom4(ip.As4()),
				PrefixLen: DefaultSubnetBits,
			},
		}
		if tcpErr := s.AddProtocolAddress(nicID, addr, stack.AddressProperties{}); tcpErr != nil {
			s.Close()
			return nil, fmt.Errorf("AddProtocolAddress(%s): %s", ip, tcpErr)
		}
	}

	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: nicID},
	})
	if tcpErr := s.SetPromiscuousMode(nicID, true); tcpErr != nil {
		s.Close()
		return nil, fmt.Errorf("SetPromiscuousMode: %s", tcpErr)
	}
	if tcpErr := s.SetSpoofing(nicID, true); tcpErr != nil {
		s.Close()
		return nil, fmt.Errorf("SetSpoofing: %s", tcpErr)
	}

	eng := &Engine{
		Stack:   s,
		ChEP:    chEP,
		Policy:  policy,
		FakeIPs: fakeIPs,
	}

	// Egress forwarders (handles internal guest_forwards, FakeIP domains, raw IPs).
	eng.Egress = NewEgressHandler(
		policy,
		fakeIPs,
		opts.Resolver,
		cfg.GuestForwards,
		EgressOptions{
			MaxTCPFlows:             cfg.MaxTCPEgressFlows,
			MaxUDPFlows:             cfg.MaxUDPEgressFlows,
			MaxGuestFwdFlows:        cfg.MaxGuestFwdFlows,
			GuestSubnet:             guestSubnet,
			DialContext:             opts.DialContext,
			ExpectContinueTimeout:   opts.ExpectContinueTimeout,
			RequestBodyIdleTimeout:  opts.RequestBodyIdleTimeout,
			ResponseBodyIdleTimeout: opts.ResponseBodyIdleTimeout,
		},
	)
	eng.Egress.RegisterForwarders(s)

	// Built-in DNS server on 10.0.2.3:53 (explicit endpoint takes precedence over forwarders).
	dnsSrv, err := StartDNSServer(s, nicID, dnsIP, policy, fakeIPs, opts.Resolver, cfg.MaxDNSWorkers)
	if err != nil {
		eng.Close()
		return nil, fmt.Errorf("start DNS server: %w", err)
	}
	eng.DNS = dnsSrv

	// Ingress manager (initial rules, including internal _quicksand_* channels, + dynamic runtime updates).
	eng.Ingress = NewIngressManager(s, nicID, guestIP, policy)
	eng.Ingress.SetReservedGuestAddrs(gwIP, dnsIP, netip.MustParseAddr(DefaultSMBIP), localIPs[2:]...)
	if len(cfg.Ingress) > 0 {
		// Pre-assign auto-generated IDs in declaration order so fixed-first
		// binding preserves deterministic IDs, then bind fixed host ports
		// before ephemeral (host_port == 0) ones so an OS-assigned ephemeral
		// port cannot claim a fixed port requested by a later rule.
		specs := make([]IngressSpec, len(cfg.Ingress))
		copy(specs, cfg.Ingress)
		declaredIDs := make(map[string]struct{}, len(specs))
		for _, spec := range specs {
			if spec.ID != "" {
				declaredIDs[spec.ID] = struct{}{}
			}
		}
		for i := range specs {
			if specs[i].ID == "" {
				specs[i].ID = eng.Ingress.nextAutoID(declaredIDs)
				declaredIDs[specs[i].ID] = struct{}{}
			}
		}
		order := make([]int, 0, len(specs))
		for i, spec := range specs {
			if spec.HostPort != 0 {
				order = append(order, i)
			}
		}
		for i, spec := range specs {
			if spec.HostPort == 0 {
				order = append(order, i)
			}
		}
		for _, i := range order {
			if _, err := eng.Ingress.AddInternal(specs[i]); err != nil {
				eng.Close()
				return nil, fmt.Errorf("ingress[%d]: %w", i, err)
			}
		}
	}

	// QEMU -netdev stream listener.
	if !opts.SkipQemuLink {
		var link *QemuStreamLink
		if cfg.QemuDeferPeerAuth {
			link, err = ListenQemuStreamDeferred(cfg.QemuListen, chEP)
		} else {
			link, err = ListenQemuStream(cfg.QemuListen, chEP, cfg.QemuExpectedParentPID)
		}
		if err != nil {
			eng.Close()
			return nil, fmt.Errorf("start qemu stream link: %w", err)
		}
		eng.Link = link
	}

	// Control HTTP API.
	if !opts.SkipControl {
		ctrl, err := StartControlServer(
			cfg.ControlListen,
			cfg.ControlToken,
			policy,
			eng.Ingress,
			eng.Link,
			eng.Egress.RevokeDisallowed,
		)
		if err != nil {
			eng.Close()
			return nil, fmt.Errorf("start control server: %w", err)
		}
		eng.Control = ctrl
	}

	return eng, nil
}

// Close tears down every component in reverse startup order.
func (e *Engine) Close() {
	if e.Control != nil {
		_ = e.Control.Close()
	}
	if e.Link != nil {
		_ = e.Link.Close()
	}
	if e.Ingress != nil {
		e.Ingress.CloseAll()
	}
	if e.Egress != nil {
		e.Egress.CloseAll()
	}
	if e.DNS != nil {
		e.DNS.Close()
	}
	if e.ChEP != nil {
		e.ChEP.Close()
	}
	if e.Stack != nil {
		e.Stack.Close()
	}
}
