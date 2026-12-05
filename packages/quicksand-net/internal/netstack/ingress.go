package netstack

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

const (
	ingressDialTimeout           = 10 * time.Second
	ingressUDPIdle               = 30 * time.Second
	maxIngressUDPSess            = 256
	maxIngressTCPConns           = 512
	maxIngressTCPConnsPerForward = 256
	ingressAcceptRetryMin        = 5 * time.Millisecond
	ingressAcceptRetryMax        = 100 * time.Millisecond
)

var (
	ErrForwardNotFound = errors.New("forward not found")
	ErrForwardIDExists = errors.New("forward id already exists")
)

type activeIngressTCPConn struct {
	remoteIP  netip.Addr
	guestPort uint16
	cancel    context.CancelFunc

	mu        sync.Mutex
	closed    bool
	hostConn  net.Conn
	guestConn net.Conn
}

func (c *activeIngressTCPConn) attachGuestConn(gc net.Conn) bool {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return false
	}
	c.guestConn = gc
	c.mu.Unlock()
	return true
}

func (c *activeIngressTCPConn) close() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	hc := c.hostConn
	gc := c.guestConn
	c.mu.Unlock()

	if c.cancel != nil {
		c.cancel()
	}
	if hc != nil {
		_ = hc.Close()
	}
	if gc != nil {
		_ = gc.Close()
	}
}

type ingressUDPSessionKey struct {
	peer      netip.AddrPort
	localAddr netip.Addr
	ifIndex   uint32
}

type ingressUDPSession struct {
	key       ingressUDPSessionKey
	peer      netip.AddrPort
	remoteIP  netip.Addr
	guestPort uint16
	replyInfo udpPacketInfo
	guestConn *gonet.UDPConn
	lastSeen  atomic.Int64
	closed    atomic.Bool
}

func (s *ingressUDPSession) close() {
	if !s.closed.CompareAndSwap(false, true) {
		return
	}
	if s.guestConn != nil {
		_ = s.guestConn.Close()
	}
}

type activeIngressForward struct {
	spec     ForwardSpec
	internal bool // true for boot-only internal_ingress (bypasses PolicyEngine.EvaluateIngress)
	guestIP  netip.Addr
	hostIP   netip.Addr

	tcpLn  net.Listener
	tcpSem chan struct{}
	udpCon *net.UDPConn

	ctx    context.Context
	cancel context.CancelFunc

	mu          sync.Mutex
	closed      bool
	tcpConns    map[*activeIngressTCPConn]struct{}
	udpSessions map[ingressUDPSessionKey]*ingressUDPSession
	wg          sync.WaitGroup
}

func (f *activeIngressForward) trackTCP(c *activeIngressTCPConn) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return false
	}
	if f.tcpConns == nil {
		f.tcpConns = make(map[*activeIngressTCPConn]struct{})
	}
	f.tcpConns[c] = struct{}{}
	return true
}

func (f *activeIngressForward) untrackTCP(c *activeIngressTCPConn) {
	f.mu.Lock()
	delete(f.tcpConns, c)
	f.mu.Unlock()
}

func (f *activeIngressForward) closeResources() {
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return
	}
	f.closed = true
	tcpConns := make([]*activeIngressTCPConn, 0, len(f.tcpConns))
	for c := range f.tcpConns {
		tcpConns = append(tcpConns, c)
	}
	f.tcpConns = nil
	udpSess := make([]*ingressUDPSession, 0, len(f.udpSessions))
	for _, s := range f.udpSessions {
		udpSess = append(udpSess, s)
	}
	f.udpSessions = nil
	f.mu.Unlock()

	if f.cancel != nil {
		f.cancel()
	}
	if f.tcpLn != nil {
		_ = f.tcpLn.Close()
	}
	if f.udpCon != nil {
		_ = f.udpCon.Close()
	}
	for _, c := range tcpConns {
		c.close()
	}
	for _, s := range udpSess {
		s.close()
	}
}

func (f *activeIngressForward) isClosed() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.closed
}

func (f *activeIngressForward) close() {
	f.closeResources()
	f.wg.Wait()
}

// StagedIngressReconcile holds newly bound host listeners ready for atomic commit
// or clean rollback if another step of PUT /state fails.
type StagedIngressReconcile struct {
	mgr      *IngressManager
	nextByID map[string]*activeIngressForward
	newlyNew []*activeIngressForward
	removed  []*activeIngressForward
}

// Rollback closes any newly staged host sockets without disturbing active forwards.
func (s *StagedIngressReconcile) Rollback() {
	if s == nil {
		return
	}
	for _, f := range s.newlyNew {
		f.close()
	}
	s.newlyNew = nil
}

// Commit swaps the active user ingress map and starts accept/read loops for new
// forwards while shutting down removed ones.
func (s *StagedIngressReconcile) Commit() []ForwardSpec {
	if s == nil {
		return nil
	}
	s.mgr.mu.Lock()
	// Omit any retained listener that suffered a terminal accept failure
	// between StageReconcile and Commit so a dead forward is never republished.
	for id, entry := range s.nextByID {
		if entry.isClosed() {
			delete(s.nextByID, id)
		}
	}
	s.mgr.userByID = s.nextByID
	out := s.mgr.listLocked()
	s.mgr.mu.Unlock()

	for _, f := range s.newlyNew {
		s.mgr.startLoops(f)
	}
	for _, f := range s.removed {
		f.close()
	}
	s.newlyNew = nil
	s.removed = nil
	return out
}

// IngressManager manages boot-only internal ingress channels (e.g. guest-agent)
// and dynamic user Host->Guest TCP/UDP port forwards, enforcing PolicyEngine
// ingress firewall rules on all user forwards including live revocation.
type IngressManager struct {
	stack          *stack.Stack
	nicID          tcpip.NICID
	guestIP        netip.Addr
	policy         *PolicyEngine
	instancePrefix string

	tcpSem chan struct{}

	mu              sync.Mutex
	closed          bool
	internalEntries []*activeIngressForward
	userByID        map[string]*activeIngressForward
	nextID          atomic.Uint64
	nextInstance    atomic.Uint64
}

// NewIngressManager creates an IngressManager targeting guestIP on stack s.
func NewIngressManager(s *stack.Stack, nicID tcpip.NICID, guestIP netip.Addr, policy *PolicyEngine) *IngressManager {
	return &IngressManager{
		stack:          s,
		nicID:          nicID,
		guestIP:        guestIP.Unmap(),
		policy:         policy,
		instancePrefix: randomInstancePrefix(),
		tcpSem:         make(chan struct{}, maxIngressTCPConns),
		userByID:       make(map[string]*activeIngressForward),
	}
}

// AddInternal registers a boot-only immutable internal ingress channel (e.g.
// guest-agent). Internal channels bypass user Ingress firewall rules and never
// appear in List() or /forwards.
func (m *IngressManager) AddInternal(spec ForwardSpec) (ForwardSpec, error) {
	entry, err := m.bindForward(spec, true, false)
	if err != nil {
		return ForwardSpec{}, err
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		entry.close()
		return ForwardSpec{}, errors.New("ingress manager closed")
	}
	if entry.spec.ID == "" {
		entry.spec.ID = fmt.Sprintf("internal-%d", len(m.internalEntries)+1)
	}
	m.internalEntries = append(m.internalEntries, entry)
	m.mu.Unlock()

	m.startLoops(entry)
	return entry.spec, nil
}

// InternalList returns all boot-only internal ingress specs (for startup readiness).
func (m *IngressManager) InternalList() []ForwardSpec {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]ForwardSpec, 0, len(m.internalEntries))
	for _, e := range m.internalEntries {
		out = append(out, e.spec)
	}
	return out
}

// Add binds and starts a user Host->Guest forward.
func (m *IngressManager) Add(spec ForwardSpec) (ForwardSpec, error) {
	return m.AddWithReserved(spec, nil)
}

// AddWithReserved binds and starts a user Host->Guest forward while avoiding
// any ID collision with reservedIDs (e.g. active Guest->Host forward IDs).
func (m *IngressManager) AddWithReserved(spec ForwardSpec, reservedIDs map[string]struct{}) (ForwardSpec, error) {
	if err := ValidateForwardID(spec.ID); err != nil {
		return ForwardSpec{}, err
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return ForwardSpec{}, errors.New("ingress manager closed")
	}
	if spec.ID != "" {
		if _, exists := m.userByID[spec.ID]; exists {
			m.mu.Unlock()
			return ForwardSpec{}, fmt.Errorf("%w: %q", ErrForwardIDExists, spec.ID)
		}
		if _, reserved := reservedIDs[spec.ID]; reserved {
			m.mu.Unlock()
			return ForwardSpec{}, fmt.Errorf("%w: %q", ErrForwardIDExists, spec.ID)
		}
	}
	m.mu.Unlock()

	entry, err := m.bindForward(spec, false, true)
	if err != nil {
		return ForwardSpec{}, err
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		entry.close()
		return ForwardSpec{}, errors.New("ingress manager closed")
	}
	if entry.spec.ID == "" {
		for {
			cand := fmt.Sprintf("hfwd-%d", m.nextID.Add(1))
			if _, exists := m.userByID[cand]; exists {
				continue
			}
			if _, reserved := reservedIDs[cand]; reserved {
				continue
			}
			entry.spec.ID = cand
			break
		}
	} else {
		if _, exists := m.userByID[entry.spec.ID]; exists {
			m.mu.Unlock()
			entry.close()
			return ForwardSpec{}, fmt.Errorf("%w: %q", ErrForwardIDExists, entry.spec.ID)
		}
		if _, reserved := reservedIDs[entry.spec.ID]; reserved {
			m.mu.Unlock()
			entry.close()
			return ForwardSpec{}, fmt.Errorf("%w: %q", ErrForwardIDExists, entry.spec.ID)
		}
	}
	m.userByID[entry.spec.ID] = entry
	m.mu.Unlock()

	m.startLoops(entry)
	return entry.spec, nil
}

// HasGuestIP reports whether any active user or internal Host->Guest forward targets ip.
func (m *IngressManager) HasGuestIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, f := range m.userByID {
		if f.guestIP == ip {
			return true
		}
	}
	for _, f := range m.internalEntries {
		if f.guestIP == ip {
			return true
		}
	}
	return false
}

// Remove closes and unregisters a user Host->Guest forward by ID.
func (m *IngressManager) Remove(id string) error {
	return m.RemoveIfInstance(id, "")
}

// RemoveIfInstance closes and unregisters a user Host->Guest forward by ID,
// requiring its sidecar-issued InstanceID to match when instanceID is non-empty.
func (m *IngressManager) RemoveIfInstance(id, instanceID string) error {
	m.mu.Lock()
	entry, ok := m.userByID[id]
	if !ok || (instanceID != "" && entry.spec.InstanceID != instanceID) {
		m.mu.Unlock()
		return fmt.Errorf("%w: %q", ErrForwardNotFound, id)
	}
	delete(m.userByID, id)
	m.mu.Unlock()

	entry.close()
	return nil
}

// StageReconcile validates and binds any new Host->Guest forwards needed to
// converge to desired while preserving unchanged active forwards (and their
// bound ephemeral ports and active connections). Must be followed by either
// Commit() or Rollback().
func (m *IngressManager) StageReconcile(desired []ForwardSpec, reservedIDs map[string]struct{}) (*StagedIngressReconcile, error) {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, errors.New("ingress manager closed")
	}
	existingSnapshot := make([]*activeIngressForward, 0, len(m.userByID))
	existingByID := make(map[string]*activeIngressForward, len(m.userByID))
	for id, f := range m.userByID {
		existingSnapshot = append(existingSnapshot, f)
		existingByID[id] = f
	}
	m.mu.Unlock()

	// Pre-validate all specs and collect explicit IDs before matching anonymous
	// entries so an anonymous entry never reuses an ID explicitly claimed later
	// in desired or in reservedIDs.
	type parsedSpec struct {
		norm    ForwardSpec
		hostIP  netip.Addr
		guestIP netip.Addr
	}
	parsed := make([]parsedSpec, 0, len(desired))
	seenIDs := make(map[string]struct{}, len(desired))
	for i, raw := range desired {
		if err := ValidateForwardID(raw.ID); err != nil {
			return nil, fmt.Errorf("forwards[%d]: %w", i, err)
		}
		if raw.ID != "" {
			if _, dup := seenIDs[raw.ID]; dup {
				return nil, fmt.Errorf("forwards[%d]: duplicate forward id %q", i, raw.ID)
			}
			if _, res := reservedIDs[raw.ID]; res {
				return nil, fmt.Errorf("forwards[%d]: duplicate forward id %q", i, raw.ID)
			}
			seenIDs[raw.ID] = struct{}{}
		}
		norm, hostIP, guestIP, err := m.normalizeSpec(raw)
		if err != nil {
			return nil, fmt.Errorf("forwards[%d]: %w", i, err)
		}
		parsed = append(parsed, parsedSpec{norm: norm, hostIP: hostIP, guestIP: guestIP})
	}

	used := make(map[*activeIngressForward]struct{})
	matched := make([]*activeIngressForward, len(parsed))
	nextByID := make(map[string]*activeIngressForward, len(parsed))
	var newlyNew []*activeIngressForward

	rollback := func() {
		for _, f := range newlyNew {
			f.close()
		}
	}

	// Pass 1: resolve every reusable existing forward first so all retained IDs
	// are recorded in nextByID before Pass 2 allocates any autogenerated IDs.
	for i, item := range parsed {
		norm, hostIP, guestIP := item.norm, item.hostIP, item.guestIP
		var match *activeIngressForward
		if norm.ID != "" {
			if cand, ok := existingByID[norm.ID]; ok {
				if _, taken := used[cand]; !taken && forwardReusable(cand, norm, hostIP, guestIP) {
					match = cand
				}
			}
		} else {
			for _, cand := range existingSnapshot {
				if _, taken := used[cand]; taken {
					continue
				}
				if _, reserved := reservedIDs[cand.spec.ID]; reserved {
					continue
				}
				if _, claimed := seenIDs[cand.spec.ID]; claimed {
					continue
				}
				if forwardReusable(cand, norm, hostIP, guestIP) {
					match = cand
					break
				}
			}
		}
		if match != nil {
			matched[i] = match
			used[match] = struct{}{}
			nextByID[match.spec.ID] = match
		}
	}

	// Pass 2: bind new forwards and allocate fresh IDs avoiding all retained,
	// explicit, and reserved IDs.
	for i, item := range parsed {
		if matched[i] != nil {
			continue
		}
		bound, err := m.bindForward(item.norm, false, false)
		if err != nil {
			rollback()
			return nil, fmt.Errorf("forwards[%d]: %w", i, err)
		}
		if bound.spec.ID == "" {
			for {
				cand := fmt.Sprintf("hfwd-%d", m.nextID.Add(1))
				if _, exists := nextByID[cand]; exists {
					continue
				}
				if _, exists := seenIDs[cand]; exists {
					continue
				}
				if _, exists := reservedIDs[cand]; exists {
					continue
				}
				bound.spec.ID = cand
				break
			}
		}
		newlyNew = append(newlyNew, bound)
		nextByID[bound.spec.ID] = bound
	}

	var removed []*activeIngressForward
	for _, old := range existingSnapshot {
		if _, kept := used[old]; !kept {
			removed = append(removed, old)
		}
	}

	return &StagedIngressReconcile{
		mgr:      m,
		nextByID: nextByID,
		newlyNew: newlyNew,
		removed:  removed,
	}, nil
}

func forwardReusable(existing *activeIngressForward, desired ForwardSpec, hostIP, guestIP netip.Addr) bool {
	if existing.spec.Protocol != desired.Protocol ||
		existing.hostIP != hostIP ||
		existing.guestIP != guestIP ||
		existing.spec.GuestPort != desired.GuestPort {
		return false
	}
	if desired.HostPort == 0 {
		// Only reuse an ephemeral port when the caller identified the same forward by ID.
		return desired.ID != "" && desired.ID == existing.spec.ID
	}
	return existing.spec.HostPort == desired.HostPort
}

// List returns active user Host->Guest forwards sorted by ID (never includes InternalIngress).
func (m *IngressManager) List() []ForwardSpec {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.listLocked()
}

func (m *IngressManager) listLocked() []ForwardSpec {
	out := make([]ForwardSpec, 0, len(m.userByID))
	for _, entry := range m.userByID {
		out = append(out, entry.spec)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// RevokeDisallowed closes any active user ingress TCP connections and UDP
// sessions whose (remoteIP, guestPort, protocol) is no longer allowed under
// PolicyEngine.EvaluateIngress. Boot-only InternalIngress channels are untouched.
func (m *IngressManager) RevokeDisallowed() {
	m.mu.Lock()
	forwards := make([]*activeIngressForward, 0, len(m.userByID))
	for _, f := range m.userByID {
		forwards = append(forwards, f)
	}
	m.mu.Unlock()

	for _, f := range forwards {
		if f.internal {
			continue
		}
		f.mu.Lock()
		var killTCP []*activeIngressTCPConn
		for c := range f.tcpConns {
			if !m.policy.EvaluateIngress(c.remoteIP, c.guestPort, "tcp").Allowed {
				killTCP = append(killTCP, c)
			}
		}
		var killUDP []*ingressUDPSession
		for peer, s := range f.udpSessions {
			if !m.policy.EvaluateIngress(s.remoteIP, s.guestPort, "udp").Allowed {
				killUDP = append(killUDP, s)
				delete(f.udpSessions, peer)
			}
		}
		f.mu.Unlock()

		for _, c := range killTCP {
			c.close()
		}
		for _, s := range killUDP {
			s.close()
		}
	}
}

// CloseAll shuts down all user and internal ingress listeners and connections.
func (m *IngressManager) CloseAll() {
	m.mu.Lock()
	m.closed = true
	all := make([]*activeIngressForward, 0, len(m.userByID)+len(m.internalEntries))
	for _, f := range m.userByID {
		all = append(all, f)
	}
	all = append(all, m.internalEntries...)
	m.userByID = make(map[string]*activeIngressForward)
	m.internalEntries = nil
	m.mu.Unlock()

	for _, f := range all {
		f.close()
	}
}

func (m *IngressManager) normalizeSpec(spec ForwardSpec) (ForwardSpec, netip.Addr, netip.Addr, error) {
	if spec.GuestPort == 0 {
		return ForwardSpec{}, netip.Addr{}, netip.Addr{}, errors.New("host_to_guest forward guest_port must be > 0")
	}
	proto := spec.Protocol
	if proto == "" {
		proto = "tcp"
	}
	if proto != "tcp" && proto != "udp" {
		return ForwardSpec{}, netip.Addr{}, netip.Addr{}, fmt.Errorf("invalid protocol %q: expected 'tcp' or 'udp'", spec.Protocol)
	}
	hostAddr := spec.HostAddr
	if hostAddr == "" {
		hostAddr = "127.0.0.1"
	}
	hostIP, err := netip.ParseAddr(hostAddr)
	if err != nil {
		return ForwardSpec{}, netip.Addr{}, netip.Addr{}, fmt.Errorf("invalid host_address %q: %w", hostAddr, err)
	}
	hostIP = hostIP.Unmap()

	guestIP := m.guestIP
	if spec.GuestAddr != "" {
		parsedGuest, err := netip.ParseAddr(spec.GuestAddr)
		if err != nil || !parsedGuest.Is4() {
			return ForwardSpec{}, netip.Addr{}, netip.Addr{}, fmt.Errorf("invalid IPv4 guest_address %q", spec.GuestAddr)
		}
		guestIP = parsedGuest
	}

	spec.InstanceID = ""
	spec.Direction = ForwardHostToGuest
	spec.Protocol = proto
	spec.HostAddr = hostIP.String()
	spec.GuestAddr = guestIP.String()
	return spec, hostIP, guestIP, nil
}

func (m *IngressManager) bindForward(spec ForwardSpec, internal, allowClientInstanceID bool) (*activeIngressForward, error) {
	clientInst := ""
	if allowClientInstanceID && spec.InstanceID != "" {
		if err := validateOpaqueToken("instance_id", spec.InstanceID); err != nil {
			return nil, err
		}
		clientInst = spec.InstanceID
	}
	norm, hostIP, guestIP, err := m.normalizeSpec(spec)
	if err != nil {
		return nil, err
	}
	if clientInst != "" {
		norm.InstanceID = clientInst
	} else {
		norm.InstanceID = fmt.Sprintf("hi-%s-%d", m.instancePrefix, m.nextInstance.Add(1))
	}

	ctx, cancel := context.WithCancel(context.Background())
	entry := &activeIngressForward{
		spec:        norm,
		internal:    internal,
		guestIP:     guestIP,
		hostIP:      hostIP,
		tcpSem:      make(chan struct{}, maxIngressTCPConnsPerForward),
		ctx:         ctx,
		cancel:      cancel,
		udpSessions: make(map[ingressUDPSessionKey]*ingressUDPSession),
	}

	bindAddr := netip.AddrPortFrom(hostIP, norm.HostPort)
	if norm.Protocol == "tcp" {
		network := "tcp4"
		if hostIP.Is6() {
			network = "tcp6"
		}
		ln, err := net.ListenTCP(network, net.TCPAddrFromAddrPort(bindAddr))
		if err != nil {
			cancel()
			return nil, fmt.Errorf("listen %s %s: %w", network, bindAddr, err)
		}
		entry.tcpLn = ln
		entry.spec.HostPort = uint16(ln.Addr().(*net.TCPAddr).Port)
	} else {
		network := "udp4"
		if hostIP.Is6() {
			network = "udp6"
		}
		uc, err := net.ListenUDP(network, net.UDPAddrFromAddrPort(bindAddr))
		if err != nil {
			cancel()
			return nil, fmt.Errorf("listen %s %s: %w", network, bindAddr, err)
		}
		if hostIP.IsUnspecified() {
			_ = enableUDPPacketInfo(uc, hostIP.Is6())
		}
		entry.udpCon = uc
		entry.spec.HostPort = uint16(uc.LocalAddr().(*net.UDPAddr).Port)
	}

	return entry, nil
}

func (m *IngressManager) startLoops(entry *activeIngressForward) {
	if entry.tcpLn != nil {
		entry.wg.Add(1)
		go m.acceptTCPLoop(entry)
	} else if entry.udpCon != nil {
		entry.wg.Add(1)
		go m.serveUDPLoop(entry)
	}
}

func (m *IngressManager) acceptTCPLoop(entry *activeIngressForward) {
	defer entry.wg.Done()
	var retryDelay time.Duration
	for {
		hostConn, err := entry.tcpLn.Accept()
		if err != nil {
			if entry.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			if errors.Is(err, syscall.EBADF) || errors.Is(err, syscall.EINVAL) {
				// Mark closed and tear down connections BEFORE removing from userByID
				// so a concurrent StagedIngressReconcile.Commit() observes isClosed().
				entry.closeResources()
				if !entry.internal {
					m.mu.Lock()
					if m.userByID[entry.spec.ID] == entry {
						delete(m.userByID, entry.spec.ID)
					}
					m.mu.Unlock()
				}
				return
			}
			if retryDelay == 0 {
				retryDelay = ingressAcceptRetryMin
			} else if retryDelay *= 2; retryDelay > ingressAcceptRetryMax {
				retryDelay = ingressAcceptRetryMax
			}
			timer := time.NewTimer(retryDelay)
			select {
			case <-timer.C:
			case <-entry.ctx.Done():
				timer.Stop()
				return
			}
			continue
		}
		retryDelay = 0
		remoteIP := remoteAddrIP(hostConn.RemoteAddr())

		if !entry.internal {
			dec := m.policy.EvaluateIngress(remoteIP, entry.spec.GuestPort, "tcp")
			if !dec.Allowed {
				m.policy.RecordEvent(NetworkEvent{
					Direction: "ingress",
					Protocol:  "tcp",
					Target:    remoteIP.String(),
					Port:      entry.spec.GuestPort,
					Allowed:   false,
					Reason:    dec.Reason,
				})
				_ = hostConn.Close()
				continue
			}
		}

		// Per-listener limit prevents any single forward from exhausting the
		// aggregate pool, while internal channels bypass the user pool entirely
		// so user forwards can never starve the guest agent.
		select {
		case entry.tcpSem <- struct{}{}:
		default:
			if !entry.internal {
				m.policy.RecordEvent(NetworkEvent{
					Direction: "ingress",
					Protocol:  "tcp",
					Target:    remoteIP.String(),
					Port:      entry.spec.GuestPort,
					Allowed:   false,
					Reason:    "ingress TCP connection limit reached",
				})
			}
			_ = hostConn.Close()
			continue
		}

		if !entry.internal {
			select {
			case m.tcpSem <- struct{}{}:
			default:
				<-entry.tcpSem
				m.policy.RecordEvent(NetworkEvent{
					Direction: "ingress",
					Protocol:  "tcp",
					Target:    remoteIP.String(),
					Port:      entry.spec.GuestPort,
					Allowed:   false,
					Reason:    "ingress TCP connection limit reached",
				})
				_ = hostConn.Close()
				continue
			}
		}

		entry.wg.Add(1)
		go func(hc net.Conn, srcIP netip.Addr) {
			defer entry.wg.Done()
			defer func() { <-entry.tcpSem }()
			if !entry.internal {
				defer func() { <-m.tcpSem }()
			}
			defer hc.Close()

			if tc, ok := hc.(*net.TCPConn); ok {
				_ = tc.SetNoDelay(true)
			}

			connCtx, connCancel := context.WithCancel(entry.ctx)
			defer connCancel()
			rec := &activeIngressTCPConn{
				remoteIP:  srcIP,
				guestPort: entry.spec.GuestPort,
				hostConn:  hc,
				cancel:    connCancel,
			}
			if !entry.trackTCP(rec) {
				return
			}
			defer entry.untrackTCP(rec)
			defer rec.close()

			if !entry.internal && !m.policy.EvaluateIngress(srcIP, entry.spec.GuestPort, "tcp").Allowed {
				return
			}

			dialCtx, dialCancel := context.WithTimeout(connCtx, ingressDialTimeout)
			guestAddr := tcpip.FullAddress{
				NIC:  m.nicID,
				Addr: tcpip.AddrFrom4(entry.guestIP.As4()),
				Port: entry.spec.GuestPort,
			}
			guestConn, err := gonet.DialContextTCP(dialCtx, m.stack, guestAddr, ipv4.ProtocolNumber)
			dialCancel()
			if err != nil {
				return
			}
			defer guestConn.Close()

			if !rec.attachGuestConn(guestConn) {
				return
			}
			if !entry.internal {
				dec := m.policy.EvaluateIngress(srcIP, entry.spec.GuestPort, "tcp")
				if !dec.Allowed {
					return
				}
				m.policy.RecordEvent(NetworkEvent{
					Direction: "ingress",
					Protocol:  "tcp",
					Target:    srcIP.String(),
					Port:      entry.spec.GuestPort,
					Allowed:   true,
					Reason:    dec.Reason,
				})
			}

			spliceBidirectional(hc, guestConn)
		}(hostConn, remoteIP)
	}
}

func (m *IngressManager) serveUDPLoop(entry *activeIngressForward) {
	defer entry.wg.Done()

	buf := make([]byte, 65535)
	oob := make([]byte, udpOOBBufSize)
	usePktInfo := entry.hostIP.IsUnspecified()

	for {
		n, oobn, _, peer, err := entry.udpCon.ReadMsgUDPAddrPort(buf, oob)
		if err != nil {
			return
		}
		if n == 0 {
			continue
		}
		srcIP := peer.Addr().Unmap().WithZone("")

		if !entry.internal {
			dec := m.policy.EvaluateIngress(srcIP, entry.spec.GuestPort, "udp")
			if !dec.Allowed {
				m.policy.RecordEvent(NetworkEvent{
					Direction: "ingress",
					Protocol:  "udp",
					Target:    srcIP.String(),
					Port:      entry.spec.GuestPort,
					Allowed:   false,
					Reason:    dec.Reason,
				})
				continue
			}
		}

		var pktInfo udpPacketInfo
		if usePktInfo && oobn > 0 {
			pktInfo = parseUDPPacketInfo(oob[:oobn])
		}
		key := ingressUDPSessionKey{
			peer:      peer,
			localAddr: pktInfo.localAddr,
			ifIndex:   pktInfo.ifIndex,
		}

		sess := m.getOrCreateUDPSession(entry, key, srcIP, pktInfo)
		if sess == nil {
			continue
		}
		sess.lastSeen.Store(time.Now().UnixNano())
		_, _ = sess.guestConn.Write(buf[:n])
	}
}

func (m *IngressManager) getOrCreateUDPSession(
	entry *activeIngressForward,
	key ingressUDPSessionKey,
	srcIP netip.Addr,
	pktInfo udpPacketInfo,
) *ingressUDPSession {
	entry.mu.Lock()
	if entry.closed {
		entry.mu.Unlock()
		return nil
	}
	if sess, ok := entry.udpSessions[key]; ok && !sess.closed.Load() {
		entry.mu.Unlock()
		return sess
	}
	if len(entry.udpSessions) >= maxIngressUDPSess {
		entry.mu.Unlock()
		if !entry.internal {
			m.policy.RecordEvent(NetworkEvent{
				Direction: "ingress",
				Protocol:  "udp",
				Target:    srcIP.String(),
				Port:      entry.spec.GuestPort,
				Allowed:   false,
				Reason:    "ingress UDP session limit reached",
			})
		}
		return nil
	}
	entry.mu.Unlock()

	guestAddr := &tcpip.FullAddress{
		NIC:  m.nicID,
		Addr: tcpip.AddrFrom4(entry.guestIP.As4()),
		Port: entry.spec.GuestPort,
	}
	gc, err := gonet.DialUDP(m.stack, nil, guestAddr, ipv4.ProtocolNumber)
	if err != nil {
		return nil
	}

	sess := &ingressUDPSession{
		key:       key,
		peer:      key.peer,
		remoteIP:  srcIP,
		guestPort: entry.spec.GuestPort,
		replyInfo: pktInfo,
		guestConn: gc,
	}
	sess.lastSeen.Store(time.Now().UnixNano())

	entry.mu.Lock()
	if entry.closed {
		entry.mu.Unlock()
		sess.close()
		return nil
	}
	// Re-check policy under entry.mu so a concurrent RevokeDisallowed cannot
	// race past insertion and leave a newly disallowed UDP session active.
	if !entry.internal && !m.policy.EvaluateIngress(srcIP, entry.spec.GuestPort, "udp").Allowed {
		entry.mu.Unlock()
		sess.close()
		return nil
	}
	if existing, ok := entry.udpSessions[key]; ok && !existing.closed.Load() {
		entry.mu.Unlock()
		sess.close()
		return existing
	}
	entry.udpSessions[key] = sess
	entry.mu.Unlock()

	if !entry.internal {
		m.policy.RecordEvent(NetworkEvent{
			Direction: "ingress",
			Protocol:  "udp",
			Target:    srcIP.String(),
			Port:      entry.spec.GuestPort,
			Allowed:   true,
			Reason:    "ingress UDP session allowed",
		})
	}

	entry.wg.Add(1)
	go m.pumpUDPReply(entry, sess)
	return sess
}

func (m *IngressManager) pumpUDPReply(entry *activeIngressForward, sess *ingressUDPSession) {
	defer entry.wg.Done()
	defer func() {
		entry.mu.Lock()
		if entry.udpSessions[sess.key] == sess {
			delete(entry.udpSessions, sess.key)
		}
		entry.mu.Unlock()
		sess.close()
	}()

	buf := make([]byte, 65535)
	for {
		_ = sess.guestConn.SetReadDeadline(time.Now().Add(ingressUDPIdle))
		n, err := sess.guestConn.Read(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				if time.Since(time.Unix(0, sess.lastSeen.Load())) < ingressUDPIdle {
					continue
				}
			}
			return
		}
		if !entry.internal && !m.policy.EvaluateIngress(sess.remoteIP, sess.guestPort, "udp").Allowed {
			return
		}
		sess.lastSeen.Store(time.Now().UnixNano())
		if err := writeUDPReply(entry.udpCon, buf[:n], sess.peer, sess.replyInfo); err != nil {
			return
		}
	}
}

func remoteAddrIP(addr net.Addr) netip.Addr {
	switch a := addr.(type) {
	case *net.TCPAddr:
		if ip, ok := netip.AddrFromSlice(a.IP); ok {
			return ip.Unmap()
		}
	case *net.UDPAddr:
		if ip, ok := netip.AddrFromSlice(a.IP); ok {
			return ip.Unmap()
		}
	}
	if addr == nil {
		return netip.Addr{}
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return netip.Addr{}
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap().WithZone("")
	}
	return netip.Addr{}
}
