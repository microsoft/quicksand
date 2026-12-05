package netstack

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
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

const defaultNICID tcpip.NICID = 1

var ErrStaleForwardEpoch = errors.New("stale forward epoch")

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

	stateMu        sync.Mutex
	forwardEpoch   uint64
	lastMutationID string
	closeOnce      sync.Once
	baseCtx        context.Context
	cancel         context.CancelFunc
}

func randomInstancePrefix() string {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano()&0xffffffff)
	}
	return hex.EncodeToString(b[:])
}

func validateOpaqueToken(field, val string) error {
	if len(val) > 64 {
		return fmt.Errorf("%s exceeds maximum length of 64 bytes", field)
	}
	for i := 0; i < len(val); i++ {
		if val[i] < 0x21 || val[i] > 0x7e {
			return fmt.Errorf("invalid %s %q: must contain only printable non-whitespace ASCII", field, val)
		}
	}
	return nil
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

	guestDialCtx := opts.DialContext
	if guestDialCtx == nil {
		d := &net.Dialer{Timeout: defaultDialTimeout, KeepAlive: 30 * time.Second}
		guestDialCtx = d.DialContext
	}

	guestForwards, err := NewGuestForwardManager(
		s,
		defaultNICID,
		guestIP,
		gwIP,
		dnsIP,
		cfg.InternalSMB,
		policy,
		guestDialCtx,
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

	// Pass raw opts.DialContext (nil in production) so EgressHandler uses Go's
	// stdlib net.Dialer{ControlContext} with native Happy Eyeballs in production.
	egress := NewEgressHandler(
		policy,
		fakeIP,
		guestForwards,
		guestIP,
		opts.DialContext,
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
		forwardEpoch:  1,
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
		stagedIngress, stagedGuest, err := stageForwards(ingress, guestForwards, cfg.Forwards)
		if err != nil {
			eng.Close()
			return nil, err
		}
		stagedGuest.Commit()
		stagedIngress.Commit()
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
		Generation:   e.Policy.Generation(),
		ForwardEpoch: e.forwardEpoch,
		MutationID:   e.lastMutationID,
		Policy:       e.Policy.Config(),
		Forwards:     e.listForwardsLocked(),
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
	e.lastMutationID = ""
	e.Egress.RevokeDisallowed()
	e.Ingress.RevokeDisallowed()
	return nil
}

// ApplyState performs an atomic 2-phase update of firewall policy and (when
// update.Forwards != nil) desired user forwards. If any validation, socket
// bind, or NIC address registration fails, no policy or forward state is mutated.
func (e *Engine) ApplyState(update StateUpdate) (StateSnapshot, error) {
	if err := validateOpaqueToken("mutation_id", update.MutationID); err != nil {
		return StateSnapshot{}, err
	}
	e.stateMu.Lock()
	defer e.stateMu.Unlock()

	prepPolicy, err := e.Policy.PrepareUpdate(update.Policy)
	if err != nil {
		return StateSnapshot{}, err
	}

	var stagedIngress *StagedIngressReconcile
	var stagedGuest *StagedGuestReconcile
	if update.Forwards != nil {
		stagedIngress, stagedGuest, err = stageForwards(e.Ingress, e.GuestForwards, *update.Forwards)
		if err != nil {
			return StateSnapshot{}, err
		}
	}

	if update.Forwards != nil && e.forwardEpoch == math.MaxUint64 {
		stagedGuest.Rollback()
		stagedIngress.Rollback()
		return StateSnapshot{}, errors.New("forward_epoch overflow")
	}

	if err := e.Policy.Commit(prepPolicy); err != nil {
		stagedGuest.Rollback()
		stagedIngress.Rollback()
		return StateSnapshot{}, err
	}
	e.lastMutationID = update.MutationID

	if update.Forwards != nil {
		stagedGuest.Commit()
		stagedIngress.Commit()
		e.forwardEpoch++
	}

	e.Egress.RevokeDisallowed()
	e.Ingress.RevokeDisallowed()
	return e.stateSnapshotLocked(), nil
}

// AddForward adds a single user Host->Guest or Guest->Host forward.
func (e *Engine) AddForward(spec ForwardSpec) (ForwardSpec, error) {
	if spec.InstanceID != "" {
		if err := validateOpaqueToken("instance_id", spec.InstanceID); err != nil {
			return ForwardSpec{}, err
		}
	}
	e.stateMu.Lock()
	defer e.stateMu.Unlock()

	if spec.ExpectedEpoch != 0 && e.forwardEpoch != spec.ExpectedEpoch {
		return ForwardSpec{}, fmt.Errorf("%w: expected %d, current %d", ErrStaleForwardEpoch, spec.ExpectedEpoch, e.forwardEpoch)
	}
	spec.ExpectedEpoch = 0

	dir, err := normalizeForwardDirection(spec.Direction)
	if err != nil {
		return ForwardSpec{}, err
	}
	spec.Direction = dir

	reservedIDs := e.allForwardIDsLocked()
	if spec.ID != "" {
		if _, exists := reservedIDs[spec.ID]; exists {
			return ForwardSpec{}, fmt.Errorf("%w: %q", ErrForwardIDExists, spec.ID)
		}
	}

	if dir == ForwardGuestToHost {
		_, ip, err := e.GuestForwards.validateSpec(spec)
		if err != nil {
			return ForwardSpec{}, err
		}
		if e.Ingress.HasGuestIP(ip) {
			return ForwardSpec{}, fmt.Errorf("guest_address %s is already used by a host_to_guest forward", ip)
		}
		return e.GuestForwards.AddWithReserved(spec, reservedIDs)
	}
	_, _, guestIP, err := e.Ingress.normalizeSpec(spec)
	if err != nil {
		return ForwardSpec{}, err
	}
	if e.GuestForwards.OwnsVirtualIP(guestIP) {
		return ForwardSpec{}, fmt.Errorf("guest_address %s is already used by a guest_to_host or internal forward", guestIP)
	}
	return e.Ingress.AddWithReserved(spec, reservedIDs)
}

// RemoveForward removes a user forward (either direction) by ID.
func (e *Engine) RemoveForward(id string) error {
	return e.RemoveForwardFenced(id, "", 0)
}

// RemoveForwardIfInstance removes a user forward (either direction) by ID,
// requiring its sidecar-issued or client-supplied InstanceID to match when
// instanceID is non-empty.
func (e *Engine) RemoveForwardIfInstance(id, instanceID string) error {
	return e.RemoveForwardFenced(id, instanceID, 0)
}

// RemoveForwardFenced removes a user forward (matching instanceID when non-empty)
// and, when fenceEpoch > 0, advances forwardEpoch past fenceEpoch even on 404 so
// any delayed POST /forwards carrying expected_epoch <= fenceEpoch is rejected
// forever without retaining per-instance tombstones.
func (e *Engine) RemoveForwardFenced(id, instanceID string, fenceEpoch uint64) error {
	if id == "" {
		return ErrForwardNotFound
	}
	if err := ValidateForwardID(id); err != nil {
		return err
	}
	if instanceID != "" {
		if err := validateOpaqueToken("instance_id", instanceID); err != nil {
			return err
		}
	}
	e.stateMu.Lock()
	defer e.stateMu.Unlock()

	if fenceEpoch > 0 {
		if fenceEpoch > e.forwardEpoch {
			return fmt.Errorf("fence_epoch %d exceeds current forward_epoch %d", fenceEpoch, e.forwardEpoch)
		}
		if fenceEpoch == e.forwardEpoch {
			if e.forwardEpoch == math.MaxUint64 {
				return errors.New("forward_epoch overflow")
			}
			e.forwardEpoch++
		}
	}

	if err := e.Ingress.RemoveIfInstance(id, instanceID); err == nil {
		return nil
	} else if !errors.Is(err, ErrForwardNotFound) {
		return err
	}
	return e.GuestForwards.RemoveIfInstance(id, instanceID)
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

func (e *Engine) allForwardIDsLocked() map[string]struct{} {
	all := e.listForwardsLocked()
	ids := make(map[string]struct{}, len(all))
	for _, f := range all {
		ids[f.ID] = struct{}{}
	}
	return ids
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

func stageForwards(
	ingress *IngressManager,
	guestForwards *GuestForwardManager,
	forwards []ForwardSpec,
) (*StagedIngressReconcile, *StagedGuestReconcile, error) {
	h2g, g2h, err := splitForwards(forwards)
	if err != nil {
		return nil, nil, err
	}

	// Validate cross-direction guest-IP disjointness before binding any host sockets.
	h2gGuestIPs := make(map[netip.Addr]struct{}, len(h2g))
	explicitH2GIDs := make(map[string]struct{}, len(h2g))
	for i, f := range h2g {
		_, _, guestIP, err := ingress.normalizeSpec(f)
		if err != nil {
			return nil, nil, fmt.Errorf("forwards[%d]: %w", i, err)
		}
		if guestForwards.smbSpec != nil && guestIP == guestForwards.smbIP {
			return nil, nil, fmt.Errorf("forwards[%d]: guest_address %s is reserved for internal SMB", i, guestIP)
		}
		h2gGuestIPs[guestIP] = struct{}{}
		if f.ID != "" {
			explicitH2GIDs[f.ID] = struct{}{}
		}
	}
	reservedForH2G := make(map[string]struct{}, len(g2h))
	for i, f := range g2h {
		_, ip, err := guestForwards.validateSpec(f)
		if err != nil {
			return nil, nil, fmt.Errorf("forwards[%d]: %w", i, err)
		}
		if _, clash := h2gGuestIPs[ip]; clash {
			return nil, nil, fmt.Errorf("forwards[%d]: guest_address %s cannot be shared by both host_to_guest and guest_to_host forwards", i, ip)
		}
		if f.ID != "" {
			reservedForH2G[f.ID] = struct{}{}
		}
	}
	// Reserve IDs of retained anonymous Guest->Host forwards before IngressManager
	// allocates any new autogenerated IDs.
	for id := range guestForwards.CollectRetainedIDs(g2h, explicitH2GIDs) {
		reservedForH2G[id] = struct{}{}
	}

	stagedIngress, err := ingress.StageReconcile(h2g, reservedForH2G)
	if err != nil {
		return nil, nil, err
	}

	reservedForG2H := make(map[string]struct{}, len(stagedIngress.nextByID))
	for id := range stagedIngress.nextByID {
		reservedForG2H[id] = struct{}{}
	}
	stagedGuest, err := guestForwards.StageReconcile(g2h, reservedForG2H)
	if err != nil {
		stagedIngress.Rollback()
		return nil, nil, err
	}
	return stagedIngress, stagedGuest, nil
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
