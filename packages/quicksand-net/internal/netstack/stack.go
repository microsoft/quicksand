package netstack

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"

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

const defaultNICID tcpip.NICID = 1

// EngineOptions allows overriding host dialer, resolver, and custom channel endpoint in tests.
type EngineOptions struct {
	DialContext     DialContextFunc
	Resolver        HostResolver
	ChannelOverride *channel.Endpoint
}

// Engine owns the complete userspace TCP/IP stack and policy/forward services.
type Engine struct {
	Stack         *stack.Stack
	Channel       *channel.Endpoint
	Link          *QemuStreamLink
	Policy        *PolicyEngine
	FakeIP        *FakeIPPool
	DNS           *DNSServer
	GuestForwards *GuestForwardManager
	Egress        *EgressHandler
	Ingress       *IngressManager
	Control       *ControlServer

	stateMu   sync.Mutex
	closeOnce sync.Once
	baseCtx   context.Context
	cancel    context.CancelFunc
}

// StartEngine validates cfg, boots gVisor TCP/IP + DNS + Egress + Guest/Host
// Forwards + Control HTTP API, and returns the running Engine.
func StartEngine(cfg Config, opts EngineOptions) (*Engine, error) {
	cfg.applyDefaults()
	if err := ValidatePolicyJSONSize(cfg.Policy); err != nil {
		return nil, err
	}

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

	policy, err := NewPolicyEngine(cfg.Policy)
	if err != nil {
		return nil, fmt.Errorf("compile policy: %w", err)
	}

	fakeIP := NewFakeIPPool()

	gwMAC, err := net.ParseMAC(DefaultGatewayMAC)
	if err != nil {
		return nil, err
	}

	var chEP *channel.Endpoint
	var qemuLink *QemuStreamLink
	if opts.ChannelOverride != nil {
		chEP = opts.ChannelOverride
	} else {
		if cfg.QemuListen == "" {
			return nil, errors.New("qemu_listen is required")
		}
		chEP = channel.New(1024, DefaultMTU+header.EthernetMinimumSize, tcpip.LinkAddress(gwMAC))
		if cfg.QemuDeferPeerAuth {
			qemuLink, err = ListenQemuStreamDeferred(cfg.QemuListen, chEP)
		} else {
			qemuLink, err = ListenQemuStream(cfg.QemuListen, chEP, cfg.QemuExpectedParentPID)
		}
		if err != nil {
			chEP.Close()
			return nil, fmt.Errorf("create qemu link: %w", err)
		}
	}

	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			arp.NewProtocol,
			ipv4.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol,
			udp.NewProtocol,
			icmp.NewProtocol4,
		},
	})

	cleanupOnErr := func() {
		s.Close()
		if qemuLink != nil {
			qemuLink.Close()
		}
		if opts.ChannelOverride == nil {
			chEP.Close()
		}
	}

	sack := tcpip.TCPSACKEnabled(true)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack)
	modRecv := tcpip.TCPModerateReceiveBufferOption(true)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &modRecv)

	ethEP := ethernet.New(chEP)
	if tcpErr := s.CreateNIC(defaultNICID, ethEP); tcpErr != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("CreateNIC: %s", tcpErr)
	}
	for _, ip := range []netip.Addr{gwIP, dnsIP} {
		addr := tcpip.ProtocolAddress{
			Protocol: ipv4.ProtocolNumber,
			AddressWithPrefix: tcpip.AddressWithPrefix{
				Address:   tcpip.AddrFrom4(ip.As4()),
				PrefixLen: DefaultSubnetBits,
			},
		}
		if tcpErr := s.AddProtocolAddress(defaultNICID, addr, stack.AddressProperties{}); tcpErr != nil {
			cleanupOnErr()
			return nil, fmt.Errorf("AddProtocolAddress(%s): %s", ip, tcpErr)
		}
	}
	if tcpErr := s.SetPromiscuousMode(defaultNICID, true); tcpErr != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("SetPromiscuousMode: %s", tcpErr)
	}
	if tcpErr := s.SetSpoofing(defaultNICID, true); tcpErr != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("SetSpoofing: %s", tcpErr)
	}
	s.SetRouteTable([]tcpip.Route{
		{
			Destination: tcpip.AddressWithPrefix{
				Address:   tcpip.AddrFrom4([4]byte{0, 0, 0, 0}),
				PrefixLen: 0,
			}.Subnet(),
			NIC: defaultNICID,
		},
	})

	baseCtx, baseCancel := context.WithCancel(context.Background())

	dialCtx := opts.DialContext
	if dialCtx == nil {
		d := &net.Dialer{Timeout: defaultDialTimeout, KeepAlive: 30_000_000_000}
		dialCtx = d.DialContext
	}

	guestForwards, err := NewGuestForwardManager(
		s,
		defaultNICID,
		guestIP,
		gwIP,
		dnsIP,
		cfg.InternalSMB,
		policy,
		dialCtx,
		defaultDialTimeout,
		cfg.MaxGuestFwdFlows,
		DefaultMaxSMBFwdFlows,
		baseCtx,
	)
	if err != nil {
		baseCancel()
		cleanupOnErr()
		return nil, err
	}

	dnsSrv, err := StartDNSServer(s, defaultNICID, dnsIP, policy, fakeIP, opts.Resolver, cfg.MaxDNSWorkers)
	if err != nil {
		baseCancel()
		guestForwards.CloseAll()
		cleanupOnErr()
		return nil, fmt.Errorf("start DNS server: %w", err)
	}

	egress := NewEgressHandler(
		policy,
		fakeIP,
		guestForwards,
		guestIP,
		dialCtx,
		opts.Resolver,
		cfg.MaxTCPEgressFlows,
		cfg.MaxUDPEgressFlows,
	)
	installTCPUDPForwarders(s, egress)

	ingress := NewIngressManager(s, defaultNICID, guestIP, policy)

	eng := &Engine{
		Stack:         s,
		Channel:       chEP,
		Link:          qemuLink,
		Policy:        policy,
		FakeIP:        fakeIP,
		DNS:           dnsSrv,
		GuestForwards: guestForwards,
		Egress:        egress,
		Ingress:       ingress,
		baseCtx:       baseCtx,
		cancel:        baseCancel,
	}

	for i, spec := range cfg.InternalIngress {
		if _, err := ingress.AddInternal(spec); err != nil {
			eng.Close()
			return nil, fmt.Errorf("internal_ingress[%d]: %w", i, err)
		}
	}

	if len(cfg.Forwards) > 0 {
		h2g, g2h, err := splitForwards(cfg.Forwards)
		if err != nil {
			eng.Close()
			return nil, err
		}
		staged, err := ingress.StageReconcile(h2g)
		if err != nil {
			eng.Close()
			return nil, err
		}
		if _, err := guestForwards.Reconcile(g2h); err != nil {
			staged.Rollback()
			eng.Close()
			return nil, err
		}
		staged.Commit()
	}

	if cfg.ControlListen != "" && cfg.ControlListen != "none" {
		ctrl, err := StartControlServer(cfg.ControlListen, cfg.ControlToken, eng)
		if err != nil {
			eng.Close()
			return nil, fmt.Errorf("start control server: %w", err)
		}
		eng.Control = ctrl
	}

	return eng, nil
}

// StateSnapshot returns the current committed generation, policy, and user forwards.
func (e *Engine) StateSnapshot() StateSnapshot {
	e.stateMu.Lock()
	defer e.stateMu.Unlock()
	return e.stateSnapshotLocked()
}

func (e *Engine) stateSnapshotLocked() StateSnapshot {
	return StateSnapshot{
		Generation: e.Policy.Generation(),
		Policy:     e.Policy.Config(),
		Forwards:   e.listForwardsLocked(),
	}
}

// ApplyPolicy atomically swaps firewall policy (egress + ingress) and revokes
// any newly disallowed egress or ingress flows.
func (e *Engine) ApplyPolicy(cfg PolicyConfig) error {
	e.stateMu.Lock()
	defer e.stateMu.Unlock()
	if err := e.Policy.Update(cfg); err != nil {
		return err
	}
	e.Egress.RevokeDisallowed()
	e.Ingress.RevokeDisallowed()
	return nil
}

// ApplyState performs an atomic 2-phase update of firewall policy and (when
// update.Forwards != nil) desired user forwards. If any validation or socket
// bind fails, no policy or forward state is mutated.
func (e *Engine) ApplyState(update StateUpdate) (StateSnapshot, error) {
	e.stateMu.Lock()
	defer e.stateMu.Unlock()

	prepPolicy, err := e.Policy.PrepareUpdate(update.Policy)
	if err != nil {
		return StateSnapshot{}, err
	}

	var stagedIngress *StagedIngressReconcile
	var g2h []ForwardSpec
	if update.Forwards != nil {
		var h2g []ForwardSpec
		h2g, g2h, err = splitForwards(*update.Forwards)
		if err != nil {
			return StateSnapshot{}, err
		}
		if err := e.GuestForwards.ValidateReconcile(g2h); err != nil {
			return StateSnapshot{}, err
		}
		stagedIngress, err = e.Ingress.StageReconcile(h2g)
		if err != nil {
			return StateSnapshot{}, err
		}
	}

	if err := e.Policy.Commit(prepPolicy); err != nil {
		stagedIngress.Rollback()
		return StateSnapshot{}, err
	}

	if update.Forwards != nil {
		if _, err := e.GuestForwards.Reconcile(g2h); err != nil {
			// Should be unreachable after ValidateReconcile unless NIC address add failed.
			stagedIngress.Rollback()
			return StateSnapshot{}, err
		}
		stagedIngress.Commit()
	}

	e.Egress.RevokeDisallowed()
	e.Ingress.RevokeDisallowed()
	return e.stateSnapshotLocked(), nil
}

// AddForward adds a single user Host->Guest or Guest->Host forward.
func (e *Engine) AddForward(spec ForwardSpec) (ForwardSpec, error) {
	e.stateMu.Lock()
	defer e.stateMu.Unlock()

	dir, err := normalizeForwardDirection(spec.Direction)
	if err != nil {
		return ForwardSpec{}, err
	}
	spec.Direction = dir

	if spec.ID != "" && e.hasForwardIDLocked(spec.ID) {
		return ForwardSpec{}, fmt.Errorf("%w: %q", ErrForwardIDExists, spec.ID)
	}

	if dir == ForwardGuestToHost {
		return e.GuestForwards.Add(spec)
	}
	return e.Ingress.Add(spec)
}

// RemoveForward removes a user forward (either direction) by ID.
func (e *Engine) RemoveForward(id string) error {
	e.stateMu.Lock()
	defer e.stateMu.Unlock()

	if err := e.Ingress.Remove(id); err == nil {
		return nil
	} else if !errors.Is(err, ErrForwardNotFound) {
		return err
	}
	return e.GuestForwards.Remove(id)
}

// ListForwards returns all active user forwards (both directions), sorted by ID.
func (e *Engine) ListForwards() []ForwardSpec {
	e.stateMu.Lock()
	defer e.stateMu.Unlock()
	return e.listForwardsLocked()
}

func (e *Engine) listForwardsLocked() []ForwardSpec {
	h2g := e.Ingress.List()
	g2h := e.GuestForwards.List()
	out := make([]ForwardSpec, 0, len(h2g)+len(g2h))
	out = append(out, h2g...)
	out = append(out, g2h...)
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (e *Engine) hasForwardIDLocked(id string) bool {
	for _, f := range e.listForwardsLocked() {
		if f.ID == id {
			return true
		}
	}
	return false
}

// Close shuts down every subsystem cleanly.
func (e *Engine) Close() {
	e.closeOnce.Do(func() {
		if e.cancel != nil {
			e.cancel()
		}
		if e.Control != nil {
			_ = e.Control.Close()
		}
		if e.Ingress != nil {
			e.Ingress.CloseAll()
		}
		if e.GuestForwards != nil {
			e.GuestForwards.CloseAll()
		}
		if e.Egress != nil {
			e.Egress.Close()
		}
		if e.DNS != nil {
			e.DNS.Close()
		}
		if e.Stack != nil {
			e.Stack.Close()
		}
		if e.Link != nil {
			e.Link.Close()
		}
		if e.Channel != nil && e.Link != nil {
			e.Channel.Close()
		}
	})
}

func normalizeForwardDirection(raw string) (string, error) {
	dir := strings.ToLower(strings.TrimSpace(raw))
	if dir == "" {
		return ForwardHostToGuest, nil
	}
	if dir != ForwardHostToGuest && dir != ForwardGuestToHost {
		return "", fmt.Errorf("invalid forward direction %q: expected %q or %q", raw, ForwardHostToGuest, ForwardGuestToHost)
	}
	return dir, nil
}

func splitForwards(forwards []ForwardSpec) (h2g []ForwardSpec, g2h []ForwardSpec, err error) {
	seenIDs := make(map[string]struct{}, len(forwards))
	for i, f := range forwards {
		if f.ID != "" {
			if _, dup := seenIDs[f.ID]; dup {
				return nil, nil, fmt.Errorf("forwards[%d]: duplicate forward id %q", i, f.ID)
			}
			seenIDs[f.ID] = struct{}{}
		}
		dir, err := normalizeForwardDirection(f.Direction)
		if err != nil {
			return nil, nil, fmt.Errorf("forwards[%d]: %w", i, err)
		}
		f.Direction = dir
		if dir == ForwardGuestToHost {
			g2h = append(g2h, f)
		} else {
			h2g = append(h2g, f)
		}
	}
	return h2g, g2h, nil
}
