package netstack

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

type guestFwdKey struct {
	ip   netip.Addr
	port uint16
}

type activeGuestForward struct {
	spec    ForwardSpec
	guestIP netip.Addr
	ctx     context.Context
	cancel  context.CancelFunc
	closed  atomic.Bool

	connsMu sync.Mutex
	conns   map[net.Conn]struct{}
}

func newActiveGuestForward(parent context.Context, spec ForwardSpec, ip netip.Addr) *activeGuestForward {
	ctx, cancel := context.WithCancel(parent)
	return &activeGuestForward{
		spec:    spec,
		guestIP: ip,
		ctx:     ctx,
		cancel:  cancel,
	}
}

func (f *activeGuestForward) trackConn(c net.Conn) bool {
	f.connsMu.Lock()
	defer f.connsMu.Unlock()
	if f.closed.Load() {
		return false
	}
	if f.conns == nil {
		f.conns = make(map[net.Conn]struct{})
	}
	f.conns[c] = struct{}{}
	return true
}

func (f *activeGuestForward) untrackConn(c net.Conn) {
	f.connsMu.Lock()
	delete(f.conns, c)
	f.connsMu.Unlock()
}

func (f *activeGuestForward) closeAll() {
	f.closed.Store(true)
	if f.cancel != nil {
		f.cancel()
	}
	f.connsMu.Lock()
	conns := make([]net.Conn, 0, len(f.conns))
	for c := range f.conns {
		conns = append(conns, c)
	}
	f.conns = nil
	f.connsMu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

// GuestForwardManager owns the boot-only immutable internal SMB pinhole and
// dynamic user Guest->Host TCP forwards, dynamically registering/removing their
// virtual IPs on the gVisor NIC so guest ARP works seamlessly at runtime.
type GuestForwardManager struct {
	stack       *stack.Stack
	nicID       tcpip.NICID
	guestSubnet netip.Prefix
	reservedIPs map[netip.Addr]struct{} // guestIP, gwIP, dnsIP, internalSMB IP
	policy      *PolicyEngine
	dialCtx     DialContextFunc
	dialTimeout time.Duration
	baseCtx     context.Context

	smbSpec        *InternalSMBSpec
	smbIP          netip.Addr
	smbPort        uint16
	smbSem         chan struct{}
	userSem        chan struct{}
	instancePrefix string

	mu           sync.Mutex
	closed       bool
	byID         map[string]*activeGuestForward
	byEndpoint   map[guestFwdKey]*activeGuestForward
	ipRefCount   map[netip.Addr]int
	nextID       atomic.Uint64
	nextInstance atomic.Uint64

	lastErrLog atomic.Int64
}

func NewGuestForwardManager(
	s *stack.Stack,
	nicID tcpip.NICID,
	guestIP, gwIP, dnsIP netip.Addr,
	smb *InternalSMBSpec,
	policy *PolicyEngine,
	dialCtx DialContextFunc,
	dialTimeout time.Duration,
	maxUserFlows, maxSMBFlows int,
	baseCtx context.Context,
) (*GuestForwardManager, error) {
	if maxUserFlows <= 0 {
		maxUserFlows = DefaultMaxGuestFwdFlows
	}
	if maxSMBFlows <= 0 {
		maxSMBFlows = DefaultMaxSMBFwdFlows
	}
	guestSubnet := netip.PrefixFrom(guestIP.Unmap(), DefaultSubnetBits).Masked()
	reserved := map[netip.Addr]struct{}{
		guestIP.Unmap(): {},
		gwIP.Unmap():    {},
		dnsIP.Unmap():   {},
	}

	mgr := &GuestForwardManager{
		stack:          s,
		nicID:          nicID,
		guestSubnet:    guestSubnet,
		reservedIPs:    reserved,
		policy:         policy,
		dialCtx:        dialCtx,
		dialTimeout:    dialTimeout,
		baseCtx:        baseCtx,
		smbSem:         make(chan struct{}, maxSMBFlows),
		userSem:        make(chan struct{}, maxUserFlows),
		instancePrefix: randomInstancePrefix(),
		byID:           make(map[string]*activeGuestForward),
		byEndpoint:     make(map[guestFwdKey]*activeGuestForward),
		ipRefCount:     make(map[netip.Addr]int),
	}

	if smb != nil {
		copied := *smb
		if copied.GuestIP == "" {
			copied.GuestIP = DefaultSMBIP
		}
		if copied.GuestPort == 0 {
			copied.GuestPort = DefaultSMBPort
		}
		ip, err := netip.ParseAddr(copied.GuestIP)
		if err != nil || !ip.Is4() {
			return nil, fmt.Errorf("internal_smb: invalid IPv4 guest_ip %q", copied.GuestIP)
		}
		if !guestSubnet.Contains(ip) || ip == guestSubnet.Addr() || ip == ipv4Broadcast(guestSubnet) {
			return nil, fmt.Errorf("internal_smb: guest_ip %q must be a host address inside %s", copied.GuestIP, guestSubnet)
		}
		if _, isRes := reserved[ip]; isRes {
			return nil, fmt.Errorf("internal_smb: guest_ip %q is reserved", copied.GuestIP)
		}
		isUnix := strings.HasPrefix(copied.HostAddr, "unix:")
		unixPath := strings.TrimPrefix(copied.HostAddr, "unix:")
		if copied.HostAddr == "" || (isUnix && (unixPath == "" || copied.HostPort != 0)) || (!isUnix && copied.HostPort == 0) {
			return nil, errors.New("internal_smb: invalid target (expected host_addr+host_port or unix:<path> with host_port=0)")
		}
		if err := mgr.addNICAddr(ip); err != nil {
			return nil, fmt.Errorf("internal_smb: %w", err)
		}
		reserved[ip] = struct{}{}
		mgr.smbSpec = &copied
		mgr.smbIP = ip
		mgr.smbPort = copied.GuestPort
	} else {
		// Keep default SMB IP reserved against accidental user assignment when omitted?
		// Only reserve DefaultSMBIP if SMB is configured, or keep 10.0.2.100 reserved
		// so Guest(port) default 10.0.2.101 never collides.
		reserved[netip.MustParseAddr(DefaultSMBIP)] = struct{}{}
	}

	return mgr, nil
}

func (m *GuestForwardManager) addNICAddr(ip netip.Addr) error {
	if m.stack == nil {
		return nil
	}
	addr := tcpip.ProtocolAddress{
		Protocol: ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{
			Address:   tcpip.AddrFrom4(ip.As4()),
			PrefixLen: DefaultSubnetBits,
		},
	}
	if tcpErr := m.stack.AddProtocolAddress(m.nicID, addr, stack.AddressProperties{}); tcpErr != nil {
		return fmt.Errorf("AddProtocolAddress(%s): %s", ip, tcpErr)
	}
	return nil
}

func (m *GuestForwardManager) removeNICAddr(ip netip.Addr) {
	if m.stack == nil {
		return
	}
	_ = m.stack.RemoveAddress(m.nicID, tcpip.AddrFrom4(ip.As4()))
}

func (m *GuestForwardManager) validateSpec(spec ForwardSpec) (ForwardSpec, netip.Addr, error) {
	if err := ValidateForwardID(spec.ID); err != nil {
		return ForwardSpec{}, netip.Addr{}, err
	}
	proto := strings.ToLower(strings.TrimSpace(spec.Protocol))
	if proto == "" {
		proto = "tcp"
	}
	if proto != "tcp" {
		return ForwardSpec{}, netip.Addr{}, fmt.Errorf("guest_to_host forward only supports tcp, got %q", spec.Protocol)
	}
	if spec.GuestPort == 0 {
		return ForwardSpec{}, netip.Addr{}, errors.New("guest_to_host forward guest_port must be > 0")
	}
	guestAddr := strings.TrimSpace(spec.GuestAddr)
	if guestAddr == "" {
		guestAddr = DefaultGuestForwardIP
	}
	ip, err := netip.ParseAddr(guestAddr)
	if err != nil || !ip.Is4() {
		return ForwardSpec{}, netip.Addr{}, fmt.Errorf("guest_to_host forward: invalid IPv4 guest_address %q", guestAddr)
	}
	if !m.guestSubnet.Contains(ip) || ip == m.guestSubnet.Addr() || ip == ipv4Broadcast(m.guestSubnet) {
		return ForwardSpec{}, netip.Addr{}, fmt.Errorf("guest_to_host forward: guest_address %q must be a host address inside %s", guestAddr, m.guestSubnet)
	}
	if _, isRes := m.reservedIPs[ip]; isRes {
		return ForwardSpec{}, netip.Addr{}, fmt.Errorf("guest_to_host forward: guest_address %q is reserved", guestAddr)
	}

	hostAddr := strings.TrimSpace(spec.HostAddr)
	if hostAddr == "" {
		hostAddr = "127.0.0.1"
	}
	if strings.HasPrefix(strings.ToLower(hostAddr), "unix:") {
		return ForwardSpec{}, netip.Addr{}, errors.New("guest_to_host forward does not allow unix: targets")
	}
	if spec.HostPort == 0 {
		return ForwardSpec{}, netip.Addr{}, errors.New("guest_to_host forward host_port must be > 0")
	}

	spec.InstanceID = ""
	spec.Direction = ForwardGuestToHost
	spec.Protocol = "tcp"
	spec.GuestAddr = ip.String()
	spec.HostAddr = hostAddr
	return spec, ip, nil
}

// Add registers a new dynamic user Guest->Host forward.
func (m *GuestForwardManager) Add(spec ForwardSpec) (ForwardSpec, error) {
	return m.AddWithReserved(spec, nil)
}

// AddWithReserved registers a new dynamic user Guest->Host forward while
// avoiding any ID collision with reservedIDs (e.g. active Host->Guest IDs).
func (m *GuestForwardManager) AddWithReserved(spec ForwardSpec, reservedIDs map[string]struct{}) (ForwardSpec, error) {
	clientInst := ""
	if spec.InstanceID != "" {
		if err := validateOpaqueToken("instance_id", spec.InstanceID); err != nil {
			return ForwardSpec{}, err
		}
		clientInst = spec.InstanceID
	}
	norm, ip, err := m.validateSpec(spec)
	if err != nil {
		return ForwardSpec{}, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return ForwardSpec{}, errors.New("guest forward manager closed")
	}
	if norm.ID == "" {
		for {
			cand := fmt.Sprintf("gfwd-%d", m.nextID.Add(1))
			if _, exists := m.byID[cand]; exists {
				continue
			}
			if _, reserved := reservedIDs[cand]; reserved {
				continue
			}
			norm.ID = cand
			break
		}
	} else {
		if _, exists := m.byID[norm.ID]; exists {
			return ForwardSpec{}, fmt.Errorf("%w: %q", ErrForwardIDExists, norm.ID)
		}
		if _, reserved := reservedIDs[norm.ID]; reserved {
			return ForwardSpec{}, fmt.Errorf("%w: %q", ErrForwardIDExists, norm.ID)
		}
	}

	key := guestFwdKey{ip: ip, port: norm.GuestPort}
	if _, dup := m.byEndpoint[key]; dup {
		return ForwardSpec{}, fmt.Errorf("guest forward endpoint %s:%d already in use", ip, norm.GuestPort)
	}
	if m.ipRefCount[ip] == 0 {
		if err := m.addNICAddr(ip); err != nil {
			return ForwardSpec{}, err
		}
	}
	m.ipRefCount[ip]++
	if clientInst != "" {
		norm.InstanceID = clientInst
	} else {
		norm.InstanceID = fmt.Sprintf("gi-%s-%d", m.instancePrefix, m.nextInstance.Add(1))
	}
	entry := newActiveGuestForward(m.baseCtx, norm, ip)
	m.byID[norm.ID] = entry
	m.byEndpoint[key] = entry
	return norm, nil
}

// OwnsVirtualIP reports whether ip is currently owned by InternalSMB or an
// active user Guest->Host forward.
func (m *GuestForwardManager) OwnsVirtualIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if m.smbSpec != nil && ip == m.smbIP {
		return true
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.ipRefCount[ip] > 0
}

// Remove deletes a user Guest->Host forward by ID and immediately closes its active connections.
func (m *GuestForwardManager) Remove(id string) error {
	return m.RemoveIfInstance(id, "")
}

// RemoveIfInstance deletes a user Guest->Host forward by ID, requiring its
// sidecar-issued InstanceID to match when instanceID is non-empty.
func (m *GuestForwardManager) RemoveIfInstance(id, instanceID string) error {
	m.mu.Lock()
	entry, ok := m.byID[id]
	if !ok || (instanceID != "" && entry.spec.InstanceID != instanceID) {
		m.mu.Unlock()
		return fmt.Errorf("%w: %q", ErrForwardNotFound, id)
	}
	delete(m.byID, id)
	delete(m.byEndpoint, guestFwdKey{ip: entry.guestIP, port: entry.spec.GuestPort})
	m.ipRefCount[entry.guestIP]--
	if m.ipRefCount[entry.guestIP] <= 0 {
		delete(m.ipRefCount, entry.guestIP)
		m.removeNICAddr(entry.guestIP)
	}
	m.mu.Unlock()

	entry.closeAll()
	return nil
}

// CollectRetainedIDs returns the IDs of active Guest->Host forwards that will
// be reused by desired so cross-direction reconciliation reserves them before
// Host->Guest forwards allocate any autogenerated IDs.
func (m *GuestForwardManager) CollectRetainedIDs(desired []ForwardSpec, reservedIDs map[string]struct{}) map[string]struct{} {
	seenID := make(map[string]struct{}, len(desired))
	for _, raw := range desired {
		if raw.ID != "" {
			seenID[raw.ID] = struct{}{}
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	retained := make(map[string]struct{})
	for _, raw := range desired {
		norm, ip, err := m.validateSpec(raw)
		if err != nil {
			continue
		}
		key := guestFwdKey{ip: ip, port: norm.GuestPort}
		existing, ok := m.byEndpoint[key]
		if !ok || existing.spec.HostAddr != norm.HostAddr || existing.spec.HostPort != norm.HostPort {
			continue
		}
		if norm.ID != "" {
			if norm.ID == existing.spec.ID {
				retained[existing.spec.ID] = struct{}{}
			}
		} else {
			if _, inReserved := reservedIDs[existing.spec.ID]; inReserved {
				continue
			}
			if _, inSeen := seenID[existing.spec.ID]; inSeen {
				continue
			}
			retained[existing.spec.ID] = struct{}{}
		}
	}
	return retained
}

// StagedGuestReconcile holds staged Guest->Host forward entries and newly added
// NIC addresses ready for atomic Commit() or clean Rollback().
type StagedGuestReconcile struct {
	mgr          *GuestForwardManager
	nextByID     map[string]*activeGuestForward
	nextByEP     map[guestFwdKey]*activeGuestForward
	nextRefCount map[netip.Addr]int
	addedIPs     []netip.Addr
	removedIPs   []netip.Addr
	toClose      []*activeGuestForward
}

// Rollback removes any NIC virtual IPs added during staging without touching
// active Guest->Host forwards.
func (s *StagedGuestReconcile) Rollback() {
	if s == nil {
		return
	}
	for _, ip := range s.addedIPs {
		s.mgr.removeNICAddr(ip)
	}
	s.addedIPs = nil
}

// Commit swaps the active Guest->Host forward maps, removes unused NIC IPs, and
// closes connections belonging to removed forwards.
func (s *StagedGuestReconcile) Commit() []ForwardSpec {
	if s == nil {
		return nil
	}
	s.mgr.mu.Lock()
	for _, oldIP := range s.removedIPs {
		s.mgr.removeNICAddr(oldIP)
	}
	s.mgr.byID = s.nextByID
	s.mgr.byEndpoint = s.nextByEP
	s.mgr.ipRefCount = s.nextRefCount
	out := s.mgr.listLocked()
	s.mgr.mu.Unlock()

	for _, old := range s.toClose {
		old.closeAll()
	}
	s.addedIPs = nil
	s.removedIPs = nil
	s.toClose = nil
	return out
}

// StageReconcile validates desired Guest->Host forwards, stages any new NIC
// virtual IPs, and returns a StagedGuestReconcile that must be finalized with
// either Commit() or Rollback().
func (m *GuestForwardManager) StageReconcile(desired []ForwardSpec, reservedIDs map[string]struct{}) (*StagedGuestReconcile, error) {
	type validated struct {
		spec ForwardSpec
		ip   netip.Addr
		key  guestFwdKey
	}
	parsed := make([]validated, 0, len(desired))
	seenEP := make(map[guestFwdKey]struct{}, len(desired))
	seenID := make(map[string]struct{}, len(desired))
	for i, raw := range desired {
		norm, ip, err := m.validateSpec(raw)
		if err != nil {
			return nil, fmt.Errorf("forwards[%d]: %w", i, err)
		}
		key := guestFwdKey{ip: ip, port: norm.GuestPort}
		if _, dup := seenEP[key]; dup {
			return nil, fmt.Errorf("forwards[%d]: duplicate guest endpoint %s:%d", i, ip, norm.GuestPort)
		}
		seenEP[key] = struct{}{}
		if norm.ID != "" {
			if _, dup := seenID[norm.ID]; dup {
				return nil, fmt.Errorf("forwards[%d]: duplicate forward id %q", i, norm.ID)
			}
			if _, res := reservedIDs[norm.ID]; res {
				return nil, fmt.Errorf("forwards[%d]: duplicate forward id %q", i, norm.ID)
			}
			seenID[norm.ID] = struct{}{}
		}
		parsed = append(parsed, validated{spec: norm, ip: ip, key: key})
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil, errors.New("guest forward manager closed")
	}

	keep := make(map[*activeGuestForward]struct{})
	matched := make([]*activeGuestForward, len(parsed))
	nextByID := make(map[string]*activeGuestForward, len(parsed))
	nextByEP := make(map[guestFwdKey]*activeGuestForward, len(parsed))
	addedIPs := make([]netip.Addr, 0)
	nextRefCount := make(map[netip.Addr]int)

	// Pass 1: resolve every reusable existing forward first so all retained IDs
	// are recorded in nextByID before Pass 2 allocates any autogenerated IDs.
	for i := range parsed {
		v := &parsed[i]
		if existing, ok := m.byEndpoint[v.key]; ok &&
			existing.spec.HostAddr == v.spec.HostAddr &&
			existing.spec.HostPort == v.spec.HostPort {
			reusable := false
			if v.spec.ID != "" {
				reusable = v.spec.ID == existing.spec.ID
			} else {
				_, inReserved := reservedIDs[existing.spec.ID]
				_, inSeen := seenID[existing.spec.ID]
				reusable = !inReserved && !inSeen
			}
			if reusable {
				matched[i] = existing
				keep[existing] = struct{}{}
				nextByID[existing.spec.ID] = existing
				nextByEP[v.key] = existing
				nextRefCount[v.ip]++
			}
		}
	}

	// Pass 2: create new forwards and allocate fresh IDs avoiding all retained,
	// explicit, and reserved IDs.
	for i := range parsed {
		if matched[i] != nil {
			continue
		}
		v := &parsed[i]
		id := v.spec.ID
		if id == "" {
			for {
				cand := fmt.Sprintf("gfwd-%d", m.nextID.Add(1))
				if _, used := nextByID[cand]; used {
					continue
				}
				if _, used := seenID[cand]; used {
					continue
				}
				if _, used := reservedIDs[cand]; used {
					continue
				}
				id = cand
				break
			}
		}
		v.spec.ID = id
		v.spec.InstanceID = fmt.Sprintf("gi-%s-%d", m.instancePrefix, m.nextInstance.Add(1))
		if m.ipRefCount[v.ip] == 0 && nextRefCount[v.ip] == 0 {
			if err := m.addNICAddr(v.ip); err != nil {
				for _, rollbackIP := range addedIPs {
					m.removeNICAddr(rollbackIP)
				}
				return nil, err
			}
			addedIPs = append(addedIPs, v.ip)
		}
		nextRefCount[v.ip]++
		entry := newActiveGuestForward(m.baseCtx, v.spec, v.ip)
		nextByID[id] = entry
		nextByEP[v.key] = entry
	}

	var toClose []*activeGuestForward
	for _, old := range m.byID {
		if _, kept := keep[old]; !kept {
			toClose = append(toClose, old)
		}
	}
	var removedIPs []netip.Addr
	for oldIP := range m.ipRefCount {
		if nextRefCount[oldIP] == 0 {
			removedIPs = append(removedIPs, oldIP)
		}
	}

	return &StagedGuestReconcile{
		mgr:          m,
		nextByID:     nextByID,
		nextByEP:     nextByEP,
		nextRefCount: nextRefCount,
		addedIPs:     addedIPs,
		removedIPs:   removedIPs,
		toClose:      toClose,
	}, nil
}

// List returns active user Guest->Host forwards sorted by ID (never includes InternalSMB).
func (m *GuestForwardManager) List() []ForwardSpec {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.listLocked()
}

func (m *GuestForwardManager) listLocked() []ForwardSpec {
	out := make([]ForwardSpec, 0, len(m.byID))
	for _, entry := range m.byID {
		out = append(out, entry.spec)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// CloseAll shuts down all active user Guest->Host forwards.
func (m *GuestForwardManager) CloseAll() {
	m.mu.Lock()
	m.closed = true
	entries := make([]*activeGuestForward, 0, len(m.byID))
	for _, e := range m.byID {
		entries = append(entries, e)
	}
	m.byID = make(map[string]*activeGuestForward)
	m.byEndpoint = make(map[guestFwdKey]*activeGuestForward)
	m.mu.Unlock()
	for _, e := range entries {
		e.closeAll()
	}
}

// HandleTCP checks if (dstIP, dstPort) matches InternalSMB or a user Guest->Host
// forward. Returns true if handled (even on capacity deny), false otherwise.
func (m *GuestForwardManager) HandleTCP(r *tcp.ForwarderRequest, dstIP netip.Addr, dstPort uint16) bool {
	if m.smbSpec != nil && dstIP == m.smbIP && dstPort == m.smbPort {
		select {
		case m.smbSem <- struct{}{}:
			m.proxy(r, dstIP, dstPort, m.smbSpec.HostAddr, m.smbSpec.HostPort, nil, true, func() { <-m.smbSem })
		default:
			m.policy.RecordEvent(NetworkEvent{
				Direction: "egress",
				Protocol:  "tcp",
				Target:    dstIP.String(),
				Port:      dstPort,
				Allowed:   false,
				Reason:    "SMB forward flow limit reached",
			})
			r.Complete(true)
		}
		return true
	}

	m.mu.Lock()
	entry, ok := m.byEndpoint[guestFwdKey{ip: dstIP, port: dstPort}]
	m.mu.Unlock()
	if !ok {
		return false
	}

	select {
	case m.userSem <- struct{}{}:
		m.proxy(r, dstIP, dstPort, entry.spec.HostAddr, entry.spec.HostPort, entry, false, func() { <-m.userSem })
	default:
		m.policy.RecordEvent(NetworkEvent{
			Direction: "egress",
			Protocol:  "tcp",
			Target:    dstIP.String(),
			Port:      dstPort,
			Allowed:   false,
			Reason:    "guest forward flow limit reached",
		})
		r.Complete(true)
	}
	return true
}

func (m *GuestForwardManager) proxy(
	r *tcp.ForwarderRequest,
	dstIP netip.Addr,
	dstPort uint16,
	hostAddr string,
	hostPort uint16,
	entry *activeGuestForward,
	isSMB bool,
	releaseSem func(),
) {
	go func() {
		defer releaseSem()
		completed := false
		complete := func(reset bool) {
			if !completed {
				completed = true
				r.Complete(reset)
			}
		}
		defer complete(true)

		var upstream net.Conn
		var err error
		var target string
		parentCtx := m.baseCtx
		if entry != nil && entry.ctx != nil {
			parentCtx = entry.ctx
		}
		fwdCtx, fwdCancel := context.WithTimeout(parentCtx, m.dialTimeout)
		if strings.HasPrefix(hostAddr, "unix:") {
			target = hostAddr
			upstream, err = m.dialCtx(fwdCtx, "unix", strings.TrimPrefix(hostAddr, "unix:"))
		} else {
			target = net.JoinHostPort(hostAddr, strconv.Itoa(int(hostPort)))
			upstream, err = m.dialCtx(fwdCtx, "tcp", target)
		}
		fwdCancel()
		if err != nil {
			m.logDialErr(dstIP.String(), dstPort, target, err)
			return
		}
		defer upstream.Close()
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
		}
		if entry != nil && !entry.trackConn(upstream) {
			return
		}
		if entry != nil {
			defer entry.untrackConn(upstream)
		}

		guestConn, ok := acceptGuestTCP(r, complete)
		if !ok {
			return
		}
		defer guestConn.Close()
		if entry != nil && !entry.trackConn(guestConn) {
			return
		}
		if entry != nil {
			defer entry.untrackConn(guestConn)
		}

		if !isSMB {
			m.policy.RecordEvent(NetworkEvent{
				Direction: "egress",
				Protocol:  "tcp",
				Target:    dstIP.String(),
				Port:      dstPort,
				Allowed:   true,
				Reason:    "guest forward allowed",
			})
		}
		spliceBidirectional(guestConn, upstream)
	}()
}

func (m *GuestForwardManager) logDialErr(guestIP string, guestPort uint16, target string, err error) {
	now := time.Now().UnixNano()
	prev := m.lastErrLog.Load()
	if prev != 0 && now-prev < int64(time.Second) {
		return
	}
	if m.lastErrLog.CompareAndSwap(prev, now) {
		log.Printf("quicksand-net: guest forward %s:%d -> %s dial failed: %v", guestIP, guestPort, target, err)
	}
}
