package netstack

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

const (
	// DefaultMaxIngressTCPConns caps concurrent accepted TCP connections per ingress listener.
	DefaultMaxIngressTCPConns = 256
	// DefaultMaxIngressUDPSessions caps concurrent UDP peer sessions per ingress listener.
	DefaultMaxIngressUDPSessions = 256
	// defaultUDPWriteQueueSize caps queued host->guest datagrams per UDP session.
	defaultUDPWriteQueueSize = 64
	// defaultUDPWriteTimeout bounds a single host->guest UDP write before dropping it.
	defaultUDPWriteTimeout = 2 * time.Second
	// maxCanceledIngressOps bounds the FIFO tombstone ring of canceled operation IDs.
	maxCanceledIngressOps = 4096
	// maxIngressOperationIDLen caps client-supplied operation_id token length.
	maxIngressOperationIDLen = 128
)

// ErrReservedIngressID is returned when an external caller tries to create or remove
// a rule in the internal "_quicksand_" namespace (such as the guest-agent tunnel).
var ErrReservedIngressID = errors.New("reserved internal ingress rule id")

// ErrIngressNotFound is returned when removing an ingress rule ID that does not exist.
var ErrIngressNotFound = errors.New("ingress rule not found")

// ErrIngressIDExists is returned when adding an ingress rule with an ID already registered or pending.
var ErrIngressIDExists = errors.New("ingress rule id already exists")

// ErrIngressOperationCanceled is returned when an ingress add carries an operation_id
// that was already fenced by a compensating removal.
var ErrIngressOperationCanceled = errors.New("ingress add operation was canceled")

func validateIngressToken(field, val string) error {
	if val == "" {
		return nil
	}
	if len(val) > maxIngressOperationIDLen {
		return fmt.Errorf("invalid %s: length %d exceeds maximum %d", field, len(val), maxIngressOperationIDLen)
	}
	for i := 0; i < len(val); i++ {
		b := val[i]
		if b < 0x21 || b > 0x7e {
			return fmt.Errorf("invalid %s %q: must contain printable non-whitespace ASCII", field, val)
		}
	}
	return nil
}

// ValidateOperationID validates an optional client-supplied operation_id fencing token.
func ValidateOperationID(opID string) error {
	return validateIngressToken("operation_id", opID)
}

// ValidateInstanceID validates an optional server-assigned instance_id fencing token.
func ValidateInstanceID(instanceID string) error {
	return validateIngressToken("instance_id", instanceID)
}

type pendingIngress struct {
	tok  uint64
	opID string
}

type activeIngress struct {
	spec      IngressSpec
	opID      string
	allowFrom []netip.Prefix
	tcpSem    chan struct{}
	ctx       context.Context
	cancel    context.CancelFunc
	closed    atomic.Bool
	closeFn   func() error

	connsMu sync.Mutex
	conns   map[net.Conn]struct{}
}

func (a *activeIngress) trackConn(c net.Conn) bool {
	a.connsMu.Lock()
	defer a.connsMu.Unlock()
	if a.closed.Load() {
		return false
	}
	if a.conns == nil {
		a.conns = make(map[net.Conn]struct{})
	}
	a.conns[c] = struct{}{}
	return true
}

func (a *activeIngress) untrackConn(c net.Conn) {
	a.connsMu.Lock()
	delete(a.conns, c)
	a.connsMu.Unlock()
}

func (a *activeIngress) closeAll() error {
	a.closed.Store(true)
	if a.cancel != nil {
		a.cancel()
	}
	err := a.closeFn()
	a.connsMu.Lock()
	conns := make([]net.Conn, 0, len(a.conns))
	for c := range a.conns {
		conns = append(conns, c)
	}
	a.conns = nil
	a.connsMu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
	return err
}

// IngressManager manages host-side TCP and UDP listeners that forward traffic into
// the guest via gVisor netstack while enforcing source-CIDR allow_from rules.
type IngressManager struct {
	stack              *stack.Stack
	nicID              tcpip.NICID
	guestIP            netip.Addr
	guestSubnet        netip.Prefix
	reservedGuestAddrs map[netip.Addr]string
	policy             *PolicyEngine

	maxTCPConns     int
	maxUDPSessions  int
	tcpIdleTimeout  time.Duration
	dialTimeout     time.Duration
	udpWriteTimeout time.Duration
	dialGuestUDP    func(target tcpip.FullAddress) (net.Conn, error)

	mu               sync.Mutex
	closed           bool
	rules            map[string]*activeIngress
	pending          map[string]pendingIngress
	canceledOps      map[string]struct{}
	canceledOpsOrder []string
	nextID           atomic.Uint64
	nextTok          atomic.Uint64
}

func defaultReservedGuestAddrs(guestIP netip.Addr) map[netip.Addr]string {
	reserved := make(map[netip.Addr]string, 3)
	for _, entry := range []struct {
		raw    string
		reason string
	}{
		{DefaultGatewayIP, "the virtual gateway"},
		{DefaultDNSIP, "the built-in DNS forwarder"},
		{DefaultSMBIP, "the internal SMB mount tunnel"},
	} {
		addr := netip.MustParseAddr(entry.raw)
		if addr != guestIP {
			reserved[addr] = entry.reason
		}
	}
	return reserved
}

func ipv4Broadcast(prefix netip.Prefix) netip.Addr {
	bits := prefix.Bits()
	a := prefix.Masked().Addr().As4()
	ip := uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])
	var hostMask uint32
	if bits < 32 {
		hostMask = (uint32(1) << (32 - bits)) - 1
	}
	b := ip | hostMask
	return netip.AddrFrom4([4]byte{byte(b >> 24), byte(b >> 16), byte(b >> 8), byte(b)})
}

// NewIngressManager constructs an IngressManager bound to s and default guestIP.
func NewIngressManager(s *stack.Stack, nicID tcpip.NICID, guestIP netip.Addr, policy *PolicyEngine) *IngressManager {
	guestIP = guestIP.Unmap()
	return &IngressManager{
		stack:              s,
		nicID:              nicID,
		guestIP:            guestIP,
		guestSubnet:        netip.PrefixFrom(guestIP, DefaultSubnetBits).Masked(),
		reservedGuestAddrs: defaultReservedGuestAddrs(guestIP),
		policy:             policy,
		maxTCPConns:        DefaultMaxIngressTCPConns,
		maxUDPSessions:     DefaultMaxIngressUDPSessions,
		tcpIdleTimeout:     defaultTCPIdleTimeout,
		dialTimeout:        defaultUpstreamDialTimeout,
		rules:              make(map[string]*activeIngress),
		pending:            make(map[string]pendingIngress),
		canceledOps:        make(map[string]struct{}),
	}
}

// SetReservedGuestAddrs overrides the stack-owned addresses inside the guest
// subnet (gateway, DNS, SMB tunnel, and any configured guest-forward aliases)
// that ingress rules may not target.
func (m *IngressManager) SetReservedGuestAddrs(gatewayIP, dnsIP, smbIP netip.Addr, guestForwardIPs ...netip.Addr) {
	reserved := make(map[netip.Addr]string, 3+len(guestForwardIPs))
	for _, entry := range []struct {
		addr   netip.Addr
		reason string
	}{
		{gatewayIP.Unmap(), "the virtual gateway"},
		{dnsIP.Unmap(), "the built-in DNS forwarder"},
		{smbIP.Unmap(), "the internal SMB mount tunnel"},
	} {
		if entry.addr.Is4() && entry.addr != m.guestIP {
			reserved[entry.addr] = entry.reason
		}
	}
	for _, raw := range guestForwardIPs {
		addr := raw.Unmap()
		if addr.Is4() && addr != m.guestIP {
			if _, exists := reserved[addr]; !exists {
				reserved[addr] = "a configured guest forward"
			}
		}
	}
	m.mu.Lock()
	m.reservedGuestAddrs = reserved
	m.mu.Unlock()
}

func (m *IngressManager) recordCanceledOpLocked(opID string) {
	if opID == "" {
		return
	}
	if _, exists := m.canceledOps[opID]; exists {
		return
	}
	if len(m.canceledOpsOrder) >= maxCanceledIngressOps {
		evict := m.canceledOpsOrder[0]
		m.canceledOpsOrder = m.canceledOpsOrder[1:]
		delete(m.canceledOps, evict)
	}
	m.canceledOps[opID] = struct{}{}
	m.canceledOpsOrder = append(m.canceledOpsOrder, opID)
}

// Add starts a user-facing host listener for spec (rejecting reserved "_quicksand_" IDs).
func (m *IngressManager) Add(spec IngressSpec) (IngressSpec, error) {
	return m.add(spec, false)
}

// AddInternal starts a listener allowing the reserved "_quicksand_" namespace (startup only).
func (m *IngressManager) AddInternal(spec IngressSpec) (IngressSpec, error) {
	return m.add(spec, true)
}

// nextAutoID generates the next collision-free automatic ingress ID ("ing-N"),
// skipping any active, in-flight, or caller-excluded IDs.
func (m *IngressManager) nextAutoID(exclude map[string]struct{}) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	for {
		candidate := fmt.Sprintf("ing-%d", m.nextID.Add(1))
		if _, skip := exclude[candidate]; skip {
			continue
		}
		if _, exists := m.rules[candidate]; exists {
			continue
		}
		if _, inFlight := m.pending[candidate]; inFlight {
			continue
		}
		return candidate
	}
}

func (m *IngressManager) add(spec IngressSpec, allowInternal bool) (IngressSpec, error) {
	if err := ValidateIngressID(spec.ID, allowInternal); err != nil {
		if strings.HasPrefix(spec.ID, InternalIngressPrefix) && !allowInternal {
			return IngressSpec{}, fmt.Errorf("%w: %s", ErrReservedIngressID, spec.ID)
		}
		return IngressSpec{}, err
	}

	proto := strings.ToLower(strings.TrimSpace(spec.Protocol))
	if proto == "" {
		proto = "tcp"
	}
	if proto != "tcp" && proto != "udp" {
		return IngressSpec{}, fmt.Errorf("invalid ingress protocol %q", spec.Protocol)
	}
	if spec.GuestPort == 0 {
		return IngressSpec{}, fmt.Errorf("ingress guest_port must be > 0")
	}

	hostAddr := spec.HostAddr
	if hostAddr == "" {
		hostAddr = "127.0.0.1"
	}
	parsedHost, err := netip.ParseAddr(hostAddr)
	if err != nil {
		return IngressSpec{}, fmt.Errorf("invalid host_address %q: %w", hostAddr, err)
	}
	parsedHost = parsedHost.Unmap()

	guestIP := m.guestIP
	if spec.GuestAddr != "" {
		parsed, err := netip.ParseAddr(strings.TrimSpace(spec.GuestAddr))
		if err != nil {
			return IngressSpec{}, fmt.Errorf("invalid guest_address %q: %w", spec.GuestAddr, err)
		}
		if !parsed.Is4() {
			return IngressSpec{}, fmt.Errorf("invalid guest_address %q: guest network is IPv4-only", spec.GuestAddr)
		}
		guestIP = parsed
	}
	if !guestIP.Is4() {
		return IngressSpec{}, fmt.Errorf("invalid guest_address %q: guest network is IPv4-only", guestIP)
	}
	if m.guestSubnet.IsValid() {
		if !m.guestSubnet.Contains(guestIP) || guestIP == m.guestSubnet.Addr() || guestIP == ipv4Broadcast(m.guestSubnet) {
			return IngressSpec{}, fmt.Errorf("invalid guest_address %q: must be a host address inside guest subnet %s", guestIP, m.guestSubnet)
		}
	}
	m.mu.Lock()
	reservedReason := m.reservedGuestAddrs[guestIP]
	m.mu.Unlock()
	if reservedReason != "" {
		return IngressSpec{}, fmt.Errorf("invalid guest_address %q: reserved for %s", guestIP, reservedReason)
	}

	allowFrom := make([]netip.Prefix, 0, len(spec.AllowFrom))
	for _, raw := range spec.AllowFrom {
		p, err := parseCIDROrIP(raw)
		if err != nil {
			return IngressSpec{}, fmt.Errorf("ingress allow_from: %w", err)
		}
		allowFrom = append(allowFrom, p)
	}

	expectedGen := spec.PolicyGeneration
	spec.PolicyGeneration = 0
	opID := spec.OperationID
	spec.OperationID = ""
	if spec.InstanceID != "" {
		return IngressSpec{}, errors.New("instance_id is server-assigned")
	}
	if err := ValidateOperationID(opID); err != nil {
		return IngressSpec{}, err
	}
	if expectedGen > 0 && m.policy != nil {
		if cur := m.policy.Generation(); cur != expectedGen {
			return IngressSpec{}, fmt.Errorf("%w: got %d, current is %d", ErrStalePolicyGeneration, expectedGen, cur)
		}
	}

	// Reserve the ID atomically before binding so concurrent adds cannot race and leak listeners.
	// Auto-generated IDs skip any ID already occupied by a user-supplied rule.
	id := spec.ID
	tok := m.nextTok.Add(1)
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return IngressSpec{}, errors.New("ingress manager closed")
	}
	if opID != "" {
		if _, canceled := m.canceledOps[opID]; canceled {
			m.mu.Unlock()
			return IngressSpec{}, fmt.Errorf("%w: %q", ErrIngressOperationCanceled, opID)
		}
	}
	if id == "" {
		for {
			candidate := fmt.Sprintf("ing-%d", m.nextID.Add(1))
			if _, exists := m.rules[candidate]; exists {
				continue
			}
			if _, inFlight := m.pending[candidate]; inFlight {
				continue
			}
			id = candidate
			break
		}
	} else {
		if _, exists := m.rules[id]; exists {
			m.mu.Unlock()
			return IngressSpec{}, fmt.Errorf("%w: %q", ErrIngressIDExists, id)
		}
		if _, inFlight := m.pending[id]; inFlight {
			m.mu.Unlock()
			return IngressSpec{}, fmt.Errorf("%w: %q", ErrIngressIDExists, id)
		}
	}
	m.pending[id] = pendingIngress{tok: tok, opID: opID}
	m.mu.Unlock()

	releasePending := func() {
		m.mu.Lock()
		if m.pending[id].tok == tok {
			delete(m.pending, id)
		}
		m.mu.Unlock()
	}

	spec.ID = id
	spec.InstanceID = strconv.FormatUint(tok, 10)
	spec.Protocol = proto
	spec.HostAddr = parsedHost.String()
	spec.GuestAddr = guestIP.String()

	bindAddr := net.JoinHostPort(spec.HostAddr, strconv.Itoa(int(spec.HostPort)))
	maxTCP := m.maxTCPConns
	if maxTCP <= 0 {
		maxTCP = DefaultMaxIngressTCPConns
	}
	ctx, cancel := context.WithCancel(context.Background())
	entry := &activeIngress{
		spec:      spec,
		opID:      opID,
		allowFrom: allowFrom,
		tcpSem:    make(chan struct{}, maxTCP),
		ctx:       ctx,
		cancel:    cancel,
	}

	var startServe func()
	if proto == "tcp" {
		tcpNet := "tcp4"
		if parsedHost.Is6() {
			tcpNet = "tcp6"
		}
		ln, err := net.Listen(tcpNet, bindAddr)
		if err != nil {
			cancel()
			releasePending()
			return IngressSpec{}, fmt.Errorf("listen %s %s: %w", tcpNet, bindAddr, err)
		}
		if tcpAddr, ok := ln.Addr().(*net.TCPAddr); ok {
			spec.HostPort = uint16(tcpAddr.Port)
			entry.spec.HostPort = spec.HostPort
		}
		entry.closeFn = ln.Close
		startServe = func() { go m.serveTCP(ln, entry, guestIP, spec.GuestPort, allowFrom) }
	} else {
		udpNet := "udp4"
		if parsedHost.Is6() {
			udpNet = "udp6"
		}
		pc, err := net.ListenPacket(udpNet, bindAddr)
		if err != nil {
			cancel()
			releasePending()
			return IngressSpec{}, fmt.Errorf("listen %s %s: %w", udpNet, bindAddr, err)
		}
		if parsedHost.IsUnspecified() {
			if uc, ok := pc.(*net.UDPConn); ok {
				if err := enableUDPPacketInfo(uc, parsedHost.Is6()); err != nil {
					_ = pc.Close()
					cancel()
					releasePending()
					return IngressSpec{}, fmt.Errorf("enable UDP packet info on %s %s: %w", udpNet, bindAddr, err)
				}
			}
		}
		if udpAddr, ok := pc.LocalAddr().(*net.UDPAddr); ok {
			spec.HostPort = uint16(udpAddr.Port)
			entry.spec.HostPort = spec.HostPort
		}
		entry.closeFn = pc.Close
		startServe = func() { go m.serveUDP(pc, entry, guestIP, spec.GuestPort, allowFrom) }
	}

	// Atomically publish the listener. Policy-managed adds are fenced under the
	// PolicyEngine read lock so a cancelled or delayed POST from an older policy
	// generation can never publish after a newer PUT /policy has committed.
	// Also verify the pending token was not fenced by a concurrent Remove.
	var closedErr error
	publish := func() {
		m.mu.Lock()
		stillPending := m.pending[id].tok == tok
		if stillPending {
			delete(m.pending, id)
		}
		opCanceled := false
		if opID != "" {
			_, opCanceled = m.canceledOps[opID]
		}
		switch {
		case m.closed:
			closedErr = errors.New("ingress manager closed")
		case opCanceled:
			closedErr = fmt.Errorf("%w: %q", ErrIngressOperationCanceled, opID)
		case !stillPending:
			closedErr = errors.New("ingress add cancelled by concurrent removal")
		default:
			m.rules[id] = entry
		}
		m.mu.Unlock()
	}
	if expectedGen > 0 && m.policy != nil {
		if err := m.policy.RunAtGeneration(expectedGen, publish); err != nil {
			releasePending()
			_ = entry.closeAll()
			return IngressSpec{}, err
		}
	} else {
		publish()
	}
	if closedErr != nil {
		_ = entry.closeAll()
		return IngressSpec{}, closedErr
	}

	startServe()
	return spec, nil
}

// Remove stops the ingress listener with the given id and closes all of its active
// connections/sessions. Rejects reserved "_quicksand_" internal rules.
func (m *IngressManager) Remove(id string) error {
	return m.RemoveWithOptions(id, 0, "", false, "")
}

// RemoveWithGeneration stops the ingress listener with the given id, optionally
// fencing removal on expectedGen (when > 0) so a stale policy-managed DELETE
// cannot remove a listener owned by a newer policy generation.
func (m *IngressManager) RemoveWithGeneration(id string, expectedGen uint64) error {
	return m.RemoveWithOptions(id, expectedGen, "", false, "")
}

// RemoveWithOptions stops the ingress listener with the given id, optionally
// fencing removal on expectedGen (> 0), expectedInstanceID (when non-empty),
// and recording opID in the canceled-op set so a delayed POST /ingress that
// has not yet reserved m.pending[id] is rejected without binding a port.
// When expectedInstanceID is non-empty, only a published listener carrying
// that exact server-assigned instance_id is removed (leaving any replacement
// listener or unrelated pending add for the same id untouched). When
// matchOpOnly is true, only a pending or published listener created by opID
// is removed.
func (m *IngressManager) RemoveWithOptions(id string, expectedGen uint64, opID string, matchOpOnly bool, expectedInstanceID string) error {
	if strings.HasPrefix(id, InternalIngressPrefix) {
		return fmt.Errorf("%w: %s", ErrReservedIngressID, id)
	}
	if err := ValidateOperationID(opID); err != nil {
		return err
	}
	if err := ValidateInstanceID(expectedInstanceID); err != nil {
		return err
	}
	if matchOpOnly && opID == "" {
		return errors.New("match_operation requires operation_id")
	}
	var entry *activeIngress
	var ok bool
	removeFn := func() {
		m.mu.Lock()
		if opID != "" {
			m.recordCanceledOpLocked(opID)
		}
		if expectedInstanceID != "" {
			// Instance-scoped DELETE targets a specific published listener
			// instance and must never cancel an unrelated pending add or close
			// a replacement listener that reused the same id.
			if cur, exists := m.rules[id]; exists && cur.spec.InstanceID == expectedInstanceID && (!matchOpOnly || cur.opID == opID) {
				entry = cur
				ok = true
				delete(m.rules, id)
			}
		} else {
			// Fence any matching in-flight add() for this ID so it cannot publish
			// after this removal completes (even when not yet in m.rules).
			if p, inFlight := m.pending[id]; inFlight && (!matchOpOnly || p.opID == opID) {
				delete(m.pending, id)
			}
			if cur, exists := m.rules[id]; exists && (!matchOpOnly || cur.opID == opID) {
				entry = cur
				ok = true
				delete(m.rules, id)
			}
		}
		m.mu.Unlock()
	}
	if expectedGen > 0 && m.policy != nil {
		if err := m.policy.RunAtGeneration(expectedGen, removeFn); err != nil {
			return err
		}
	} else {
		removeFn()
	}
	if !ok {
		return fmt.Errorf("%w: %q", ErrIngressNotFound, id)
	}
	return entry.closeAll()
}

// List returns the specs of all active ingress listeners sorted deterministically by ID.
func (m *IngressManager) List() []IngressSpec {
	m.mu.Lock()
	out := make([]IngressSpec, 0, len(m.rules))
	for _, r := range m.rules {
		out = append(out, r.spec)
	}
	m.mu.Unlock()

	sort.Slice(out, func(i, j int) bool {
		return out[i].ID < out[j].ID
	})
	return out
}

// CloseAll tears down all active ingress listeners and their active connections.
func (m *IngressManager) CloseAll() {
	m.mu.Lock()
	m.closed = true
	entries := make([]*activeIngress, 0, len(m.rules))
	for _, r := range m.rules {
		entries = append(entries, r)
	}
	m.rules = make(map[string]*activeIngress)
	m.pending = make(map[string]pendingIngress)
	m.mu.Unlock()

	for _, e := range entries {
		_ = e.closeAll()
	}
}

func (m *IngressManager) isSourceAllowed(remote net.Addr, allowFrom []netip.Prefix) (netip.Addr, bool) {
	var ip netip.Addr
	switch a := remote.(type) {
	case *net.TCPAddr:
		if parsed, ok := netip.AddrFromSlice(a.IP); ok {
			ip = parsed
		}
	case *net.UDPAddr:
		if parsed, ok := netip.AddrFromSlice(a.IP); ok {
			ip = parsed
		}
	default:
		host, _, err := net.SplitHostPort(remote.String())
		if err == nil {
			if parsed, err := netip.ParseAddr(host); err == nil {
				ip = parsed
			}
		}
	}
	return m.isSourceIPAllowed(ip, allowFrom)
}

func (m *IngressManager) isSourceIPAllowed(ip netip.Addr, allowFrom []netip.Prefix) (netip.Addr, bool) {
	if ip.IsValid() {
		ip = ip.Unmap().WithZone("")
	}
	if len(allowFrom) == 0 {
		return ip, true
	}
	if !ip.IsValid() {
		return ip, false
	}
	for _, p := range allowFrom {
		if p.Contains(ip) {
			return ip, true
		}
	}
	return ip, false
}

func (m *IngressManager) serveTCP(
	ln net.Listener,
	entry *activeIngress,
	guestIP netip.Addr,
	guestPort uint16,
	allowFrom []netip.Prefix,
) {
	target := tcpip.FullAddress{
		NIC:  m.nicID,
		Addr: tcpip.AddrFrom4(guestIP.As4()),
		Port: guestPort,
	}
	var backoff time.Duration
	for {
		clientConn, err := ln.Accept()
		if err != nil {
			if entry.closed.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			// Transient error (e.g. EMFILE): retry with bounded exponential backoff
			// instead of leaving a dead listener registered.
			if backoff == 0 {
				backoff = 5 * time.Millisecond
			} else if backoff < 250*time.Millisecond {
				backoff *= 2
			}
			time.Sleep(backoff)
			continue
		}
		backoff = 0

		srcIP, allowed := m.isSourceAllowed(clientConn.RemoteAddr(), allowFrom)
		if !allowed {
			m.policy.RecordEvent(NetworkEvent{
				Direction: "ingress",
				Protocol:  "tcp",
				Source:    srcIP.String(),
				Target:    guestIP.String(),
				Port:      guestPort,
				Allowed:   false,
				Reason:    ingressReason(false),
			})
			_ = clientConn.Close()
			continue
		}
		// Enforce per-listener TCP connection budget before spawning a goroutine
		// or dialing the guest endpoint.
		select {
		case entry.tcpSem <- struct{}{}:
		default:
			m.policy.RecordEvent(NetworkEvent{
				Direction: "ingress",
				Protocol:  "tcp",
				Source:    srcIP.String(),
				Target:    guestIP.String(),
				Port:      guestPort,
				Allowed:   false,
				Reason:    "ingress TCP connection limit reached",
			})
			_ = clientConn.Close()
			continue
		}
		if !entry.trackConn(clientConn) {
			<-entry.tcpSem
			_ = clientConn.Close()
			return
		}
		m.policy.RecordEvent(NetworkEvent{
			Direction: "ingress",
			Protocol:  "tcp",
			Source:    srcIP.String(),
			Target:    guestIP.String(),
			Port:      guestPort,
			Allowed:   true,
			Reason:    ingressReason(true),
		})
		go func(c net.Conn) {
			defer func() {
				<-entry.tcpSem
				entry.untrackConn(c)
				_ = c.Close()
			}()
			dialCtx, dialCancel := context.WithTimeout(entry.ctx, m.dialTimeout)
			guestConn, err := gonet.DialContextTCP(dialCtx, m.stack, target, ipv4.ProtocolNumber)
			dialCancel()
			if err != nil {
				return
			}
			if !entry.trackConn(guestConn) {
				_ = guestConn.Close()
				return
			}
			defer func() {
				entry.untrackConn(guestConn)
				_ = guestConn.Close()
			}()
			idleTimeout := m.tcpIdleTimeout
			if strings.HasPrefix(entry.spec.ID, InternalIngressPrefix) {
				idleTimeout = 0
			}
			spliceBidirectionalWithIdle(c, guestConn, idleTimeout)
		}(clientConn)
	}
}

func (m *IngressManager) serveUDP(
	pc net.PacketConn,
	entry *activeIngress,
	guestIP netip.Addr,
	guestPort uint16,
	allowFrom []netip.Prefix,
) {
	target := tcpip.FullAddress{
		NIC:  m.nicID,
		Addr: tcpip.AddrFrom4(guestIP.As4()),
		Port: guestPort,
	}
	type udpSessionKey struct {
		peerAP    netip.AddrPort
		peerStr   string
		localAddr netip.Addr
		ifIndex   uint32
	}
	type udpSession struct {
		guestConn    net.Conn
		toGuest      chan []byte
		done         chan struct{}
		closeOnce    sync.Once
		start        time.Time
		lastActivity atomic.Int64 // monotonic nanoseconds elapsed since start
	}
	closeSess := func(s *udpSession) {
		s.closeOnce.Do(func() {
			close(s.done)
			_ = s.guestConn.Close()
		})
	}
	writeTimeout := m.udpWriteTimeout
	if writeTimeout <= 0 {
		writeTimeout = defaultUDPWriteTimeout
	}
	dialGuest := m.dialGuestUDP
	if dialGuest == nil {
		dialGuest = func(addr tcpip.FullAddress) (net.Conn, error) {
			return gonet.DialUDP(m.stack, nil, &addr, ipv4.ProtocolNumber)
		}
	}
	var mu sync.Mutex
	sessions := make(map[udpSessionKey]*udpSession)

	uc, isUDP := pc.(*net.UDPConn)
	var oob []byte
	if isUDP {
		if laddr, ok := uc.LocalAddr().(*net.UDPAddr); ok && laddr.IP.IsUnspecified() {
			oob = make([]byte, udpOOBBufSize)
		}
	}

	buf := make([]byte, 65535)
	var backoff time.Duration
	for {
		var (
			n        int
			peerAddr net.Addr
			peerAP   netip.AddrPort
			pktInfo  udpPacketInfo
			err      error
		)
		if len(oob) > 0 {
			var oobn int
			n, oobn, _, peerAP, err = uc.ReadMsgUDPAddrPort(buf, oob)
			if err == nil && oobn > 0 {
				pktInfo = parseUDPPacketInfo(oob[:oobn])
			}
		} else {
			n, peerAddr, err = pc.ReadFrom(buf)
		}
		if err != nil {
			if entry.closed.Load() || errors.Is(err, net.ErrClosed) {
				mu.Lock()
				for _, s := range sessions {
					closeSess(s)
				}
				mu.Unlock()
				return
			}
			// Transient error (e.g. Windows WSAENETRESET / ICMP port unreachable
			// reported back on a UDP socket): retry with bounded exponential backoff
			// instead of leaving a dead listener registered.
			if backoff == 0 {
				backoff = 5 * time.Millisecond
			} else if backoff < 250*time.Millisecond {
				backoff *= 2
			}
			timer := time.NewTimer(backoff)
			select {
			case <-entry.ctx.Done():
				timer.Stop()
				mu.Lock()
				for _, s := range sessions {
					closeSess(s)
				}
				mu.Unlock()
				return
			case <-timer.C:
			}
			continue
		}
		backoff = 0
		var (
			srcIP   netip.Addr
			allowed bool
			key     udpSessionKey
		)
		if len(oob) > 0 {
			srcIP, allowed = m.isSourceIPAllowed(peerAP.Addr(), allowFrom)
			key = udpSessionKey{
				peerAP:    peerAP,
				localAddr: pktInfo.localAddr,
				ifIndex:   pktInfo.ifIndex,
			}
		} else {
			srcIP, allowed = m.isSourceAllowed(peerAddr, allowFrom)
			key = udpSessionKey{peerStr: peerAddr.String()}
		}
		if !allowed {
			m.policy.RecordEvent(NetworkEvent{
				Direction: "ingress",
				Protocol:  "udp",
				Source:    srcIP.String(),
				Target:    guestIP.String(),
				Port:      guestPort,
				Allowed:   false,
				Reason:    "ingress source CIDR denied",
			})
			continue
		}
		mu.Lock()
		sess, exists := sessions[key]
		if !exists {
			maxUDP := m.maxUDPSessions
			if maxUDP <= 0 {
				maxUDP = DefaultMaxIngressUDPSessions
			}
			if len(sessions) >= maxUDP {
				mu.Unlock()
				m.policy.RecordEvent(NetworkEvent{
					Direction: "ingress",
					Protocol:  "udp",
					Source:    srcIP.String(),
					Target:    guestIP.String(),
					Port:      guestPort,
					Allowed:   false,
					Reason:    "ingress UDP session limit reached",
				})
				continue
			}
			gc, err := dialGuest(target)
			if err != nil {
				mu.Unlock()
				continue
			}
			if !entry.trackConn(gc) {
				_ = gc.Close()
				mu.Unlock()
				return
			}
			sess = &udpSession{
				guestConn: gc,
				toGuest:   make(chan []byte, defaultUDPWriteQueueSize),
				done:      make(chan struct{}),
				start:     time.Now(),
			}
			sessions[key] = sess
			m.policy.RecordEvent(NetworkEvent{
				Direction: "ingress",
				Protocol:  "udp",
				Source:    srcIP.String(),
				Target:    guestIP.String(),
				Port:      guestPort,
				Allowed:   true,
				Reason:    "ingress allowed",
			})
			// Per-session writer goroutine isolates the shared host UDP
			// listener from slow/paused guest send buffers.
			go func(s *udpSession) {
				for {
					select {
					case <-s.done:
						return
					case pkt := <-s.toGuest:
						_ = s.guestConn.SetWriteDeadline(time.Now().Add(writeTimeout))
						if _, werr := s.guestConn.Write(pkt); werr != nil {
							if ne, ok := werr.(net.Error); ok && ne.Timeout() {
								continue
							}
							closeSess(s)
							return
						}
					}
				}
			}(sess)
			go func(k udpSessionKey, peer net.Addr, peerAP netip.AddrPort, pktInfo udpPacketInfo, s *udpSession) {
				defer func() {
					mu.Lock()
					if cur, ok := sessions[k]; ok && cur == s {
						delete(sessions, k)
					}
					mu.Unlock()
					entry.untrackConn(s.guestConn)
					closeSess(s)
				}()
				rbuf := make([]byte, 65535)
				for {
					_ = s.guestConn.SetReadDeadline(time.Now().Add(udpPollInterval))
					rn, err := s.guestConn.Read(rbuf)
					if err != nil {
						if ne, ok := err.(net.Error); ok && ne.Timeout() {
							mu.Lock()
							if time.Since(s.start)-time.Duration(s.lastActivity.Load()) < defaultUDPIdleTimeout {
								mu.Unlock()
								continue
							}
							if cur, ok := sessions[k]; ok && cur == s {
								delete(sessions, k)
							}
							mu.Unlock()
							return
						}
						return
					}
					s.lastActivity.Store(int64(time.Since(s.start)))
					writeUDPReply(pc, uc, rbuf[:rn], peer, peerAP, pktInfo)
				}
			}(key, peerAddr, peerAP, pktInfo, sess)
		} else {
			sess.lastActivity.Store(int64(time.Since(sess.start)))
		}
		targetSess := sess
		mu.Unlock()
		payload := make([]byte, n)
		copy(payload, buf[:n])
		select {
		case <-targetSess.done:
		case targetSess.toGuest <- payload:
		default:
			// Bounded per-session queue full; drop datagram rather than stalling
			// host UDP reception for other peers.
		}
	}
}

func ingressReason(allowed bool) string {
	if allowed {
		return "ingress allowed"
	}
	return "ingress source CIDR denied"
}
