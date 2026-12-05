package netstack

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	udpIdleTimeout                   = 30 * time.Second
	defaultDialTimeout               = 10 * time.Second
	nat64ProbeTimeout                = 1500 * time.Millisecond
	nat64ProbeSuccessTTL             = 5 * time.Minute
	nat64ProbeErrTTL                 = 30 * time.Second
	maxHTTPRequestHeaderBytes        = 64 << 10
	maxHTTPResponseHeaderBytes       = 64 << 10
	httpKeepAliveTimeout             = 60 * time.Second
	defaultHTTPResponseHeaderTimeout = 60 * time.Second
	defaultHTTPBodyIdleTimeout       = 60 * time.Second
	defaultExpectContinueWait        = 1 * time.Second
)

// DialContextFunc abstracts host-side outbound dialing for testing.
type DialContextFunc func(ctx context.Context, network, address string) (net.Conn, error)

type nat64ProbeCall struct {
	done  chan struct{}
	known bool
}

// activeFlow tracks a live outbound TCP, UDP, or HTTP keep-alive connection so
// policy updates immediately revoke newly disallowed flows.
type activeFlow struct {
	proto       string // "tcp" or "udp"
	domain      string // Fake-IP domain (empty for direct IP flows)
	port        uint16
	inspected   bool // true when TLS SNI or HTTP Host was verified
	httpKeepAlv bool // true when every HTTP request re-checks Host on the same flow
	cancel      context.CancelFunc

	mu       sync.Mutex
	dstIP    netip.Addr
	l7Host   string
	closers  []io.Closer
	upstream io.Closer
	revoked  bool
}

func (f *activeFlow) isRevoked() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.revoked
}

func (f *activeFlow) attachConn(c io.Closer) bool {
	if c == nil {
		return true
	}
	f.mu.Lock()
	if f.revoked {
		f.mu.Unlock()
		return false
	}
	f.closers = append(f.closers, c)
	f.mu.Unlock()
	return true
}

func (f *activeFlow) setUpstream(c io.Closer, ip netip.Addr) bool {
	f.mu.Lock()
	if f.revoked {
		f.mu.Unlock()
		return false
	}
	if ip.IsValid() {
		f.dstIP = ip
	}
	f.upstream = c
	f.mu.Unlock()
	return true
}

func (f *activeFlow) setDstIP(ip netip.Addr) {
	f.mu.Lock()
	f.dstIP = ip
	f.mu.Unlock()
}

func (f *activeFlow) setL7Host(host string) {
	f.mu.Lock()
	f.l7Host = host
	f.mu.Unlock()
}

func (f *activeFlow) commitDialIP(ip netip.Addr) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.revoked {
		return false
	}
	f.dstIP = ip
	return true
}

func (f *activeFlow) closeFlow() {
	f.mu.Lock()
	if f.revoked {
		f.mu.Unlock()
		return
	}
	f.revoked = true
	closers := f.closers
	f.closers = nil
	upstream := f.upstream
	f.upstream = nil
	cancel := f.cancel
	f.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if upstream != nil {
		_ = upstream.Close()
	}
	for _, c := range closers {
		if c != nil {
			_ = c.Close()
		}
	}
}

func (f *activeFlow) snapshot() (dstIP netip.Addr, l7Host string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.dstIP, f.l7Host
}

// EgressHandler intercepts outbound TCP and UDP connections from the guest via
// gVisor promiscuous-mode forwarders and enforces PolicyEngine rules.
type EgressHandler struct {
	policy          *PolicyEngine
	fakeIP          *FakeIPPool
	guestForwards   *GuestForwardManager
	dialCtx         DialContextFunc
	resolver        HostResolver
	useStdlibDialer bool
	guestSubnet     netip.Prefix

	baseCtx    context.Context
	baseCancel context.CancelFunc

	tcpSem chan struct{}
	udpSem chan struct{}

	upstreamDialTimeout       time.Duration
	httpResponseHeaderTimeout time.Duration
	httpBodyIdleTimeout       time.Duration
	expectContinueTimeout     time.Duration

	flowsMu sync.Mutex
	flows   map[*activeFlow]struct{}

	nat64Mu        sync.Mutex
	nat64LastProbe time.Time
	nat64CacheTTL  time.Duration
	nat64Known     bool
	nat64Inflight  *nat64ProbeCall

	closed atomic.Bool
}

// NewEgressHandler constructs an EgressHandler.
func NewEgressHandler(
	policy *PolicyEngine,
	fakeIP *FakeIPPool,
	guestForwards *GuestForwardManager,
	guestIP netip.Addr,
	dialCtx DialContextFunc,
	resolver HostResolver,
	maxTCPFlows, maxUDPFlows int,
) *EgressHandler {
	useStdlib := dialCtx == nil && resolver == nil
	if dialCtx == nil {
		d := &net.Dialer{Timeout: defaultDialTimeout, KeepAlive: 30 * time.Second}
		dialCtx = d.DialContext
	}
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	if maxTCPFlows <= 0 {
		maxTCPFlows = DefaultMaxTCPEgressFlows
	}
	if maxUDPFlows <= 0 {
		maxUDPFlows = DefaultMaxUDPEgressFlows
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &EgressHandler{
		policy:                    policy,
		fakeIP:                    fakeIP,
		guestForwards:             guestForwards,
		dialCtx:                   dialCtx,
		resolver:                  resolver,
		useStdlibDialer:           useStdlib,
		guestSubnet:               netip.PrefixFrom(guestIP.Unmap(), DefaultSubnetBits).Masked(),
		baseCtx:                   ctx,
		baseCancel:                cancel,
		tcpSem:                    make(chan struct{}, maxTCPFlows),
		udpSem:                    make(chan struct{}, maxUDPFlows),
		upstreamDialTimeout:       defaultDialTimeout,
		httpResponseHeaderTimeout: defaultHTTPResponseHeaderTimeout,
		httpBodyIdleTimeout:       defaultHTTPBodyIdleTimeout,
		expectContinueTimeout:     defaultExpectContinueWait,
		flows:                     make(map[*activeFlow]struct{}),
	}
}

// Close cancels all in-flight and active egress flows.
func (h *EgressHandler) Close() {
	if !h.closed.CompareAndSwap(false, true) {
		return
	}
	h.baseCancel()
	h.flowsMu.Lock()
	all := make([]*activeFlow, 0, len(h.flows))
	for f := range h.flows {
		all = append(all, f)
	}
	h.flows = make(map[*activeFlow]struct{})
	h.flowsMu.Unlock()
	for _, f := range all {
		f.closeFlow()
	}
}

func (h *EgressHandler) registerFlow(f *activeFlow) bool {
	if h.closed.Load() {
		return false
	}
	h.flowsMu.Lock()
	defer h.flowsMu.Unlock()
	if h.closed.Load() {
		return false
	}
	h.flows[f] = struct{}{}
	return true
}

func (h *EgressHandler) unregisterFlow(f *activeFlow) {
	h.flowsMu.Lock()
	delete(h.flows, f)
	h.flowsMu.Unlock()
}

func (h *EgressHandler) isGuestSubnetCandidate(ip netip.Addr) bool {
	return h.policy.IsAddrInSubnetOrNAT64(ip, h.guestSubnet)
}

func (h *EgressHandler) isFlowAllowed(f *activeFlow) bool {
	dstIP, l7Host := f.snapshot()

	var dec Decision
	switch {
	case f.domain != "":
		if dstIP.IsValid() {
			if h.isGuestSubnetCandidate(dstIP) {
				return false
			}
			dec = h.policy.EvaluateDomainAndIP(f.domain, dstIP, f.proto, f.port)
		} else {
			dec = h.policy.EvaluateDomain(f.domain, f.proto, f.port)
			if !dec.Allowed && dec.HasEarlierCIDRAllow {
				return true
			}
		}
	case dstIP.IsValid():
		if h.isGuestSubnetCandidate(dstIP) {
			return false
		}
		// Direct-IP flows MUST remain authorized by IP policy even when L7
		// Host/SNI was inspected; a domain-only rule cannot keep a direct-IP
		// flow alive after IP authorization is revoked.
		ipDec := h.policy.EvaluateIP(dstIP, f.proto, f.port)
		if !ipDec.Allowed {
			return false
		}
		if l7Host != "" {
			dec = h.policy.EvaluateDirectIPWithHost(dstIP, l7Host, f.proto, f.port)
		} else {
			dec = ipDec
		}
	default:
		return false
	}
	if !dec.Allowed {
		return false
	}
	if h.policy.InspectSNI() && !dec.UninspectedCIDRAllow {
		if f.proto == "udp" && (f.port == 80 || f.port == 443) {
			return false
		}
		if f.proto == "tcp" && (f.port == 80 || f.port == 443) && !f.inspected && !f.httpKeepAlv {
			return false
		}
	}
	return true
}

// RevokeDisallowed closes any active egress flows no longer permitted under
// the current PolicyEngine rules.
func (h *EgressHandler) RevokeDisallowed() {
	h.revokeDisallowedWithoutProbe(false)
}

func (h *EgressHandler) revokeDisallowedWithoutProbe(skipProbe bool) {
	h.flowsMu.Lock()
	flows := make([]*activeFlow, 0, len(h.flows))
	for f := range h.flows {
		flows = append(flows, f)
	}
	h.flowsMu.Unlock()

	if !skipProbe {
		var v6IPs []netip.Addr
		for _, f := range flows {
			dstIP, _ := f.snapshot()
			if dstIP.IsValid() && needsNAT64Probe(dstIP) {
				v6IPs = append(v6IPs, dstIP)
			}
		}
		if len(v6IPs) > 0 {
			h.probeNAT64Prefixes(h.baseCtx, v6IPs)
		}
	}

	for _, f := range flows {
		if !h.isFlowAllowed(f) {
			f.closeFlow()
		}
	}
}

// HandleTCP handles an intercepted outbound guest TCP SYN.
func (h *EgressHandler) HandleTCP(r *tcp.ForwarderRequest) {
	id := r.ID()
	dstIP, ok := tcpipAddrToNetip(id.LocalAddress)
	if !ok {
		r.Complete(true)
		return
	}
	dstPort := id.LocalPort

	// 1. Check boot-only SMB and dynamic user Guest->Host forwards first.
	if h.guestForwards != nil && h.guestForwards.HandleTCP(r, dstIP, dstPort) {
		return
	}

	// 2. Reject any direct guest-subnet destinations not owned by a forward.
	if h.guestSubnet.Contains(dstIP) {
		h.policy.RecordEvent(NetworkEvent{
			Direction: "egress",
			Protocol:  "tcp",
			Target:    dstIP.String(),
			Port:      dstPort,
			Allowed:   false,
			Reason:    "blocked reserved guest virtual subnet destination",
		})
		r.Complete(true)
		return
	}

	// 3. Classify Fake-IP domain vs direct-IP target and pre-authorize before SYN-ACK.
	// Any destination inside 198.18.0.0/15 is exclusively owned by FakeIPPool and
	// MUST fail closed if unallocated (even under NetworkPolicy.FULL), pinning the
	// slot's refcount for the entire flow lifetime.
	var domain string
	var releaseFakeIP func()
	isFakeIP := IsFakeIP(dstIP)
	var domDec, ipDec Decision
	if isFakeIP {
		var acquired bool
		domain, releaseFakeIP, acquired = h.fakeIP.Acquire(dstIP)
		if !acquired {
			h.policy.RecordEvent(NetworkEvent{
				Direction: "egress",
				Protocol:  "tcp",
				Target:    dstIP.String(),
				Port:      dstPort,
				Allowed:   false,
				Reason:    "blocked unallocated synthetic fake-IP destination",
			})
			r.Complete(true)
			return
		}
		domDec = h.policy.EvaluateDomain(domain, "tcp", dstPort)
		if !domDec.Allowed && !domDec.HasEarlierCIDRAllow {
			releaseFakeIP()
			h.policy.RecordEvent(NetworkEvent{
				Direction: "egress",
				Protocol:  "tcp",
				Target:    domain,
				Port:      dstPort,
				Allowed:   false,
				Reason:    domDec.Reason,
			})
			r.Complete(true)
			return
		}
	} else {
		ipDec = h.policy.EvaluateIP(dstIP, "tcp", dstPort)
		if !ipDec.Allowed {
			h.policy.RecordEvent(NetworkEvent{
				Direction: "egress",
				Protocol:  "tcp",
				Target:    dstIP.String(),
				Port:      dstPort,
				Allowed:   false,
				Reason:    ipDec.Reason,
			})
			r.Complete(true)
			return
		}
	}

	select {
	case h.tcpSem <- struct{}{}:
	default:
		if releaseFakeIP != nil {
			releaseFakeIP()
		}
		target := dstIP.String()
		if isFakeIP {
			target = domain
		}
		h.policy.RecordEvent(NetworkEvent{
			Direction: "egress",
			Protocol:  "tcp",
			Target:    target,
			Port:      dstPort,
			Allowed:   false,
			Reason:    "TCP egress flow limit reached",
		})
		r.Complete(true)
		return
	}

	go func() {
		defer func() { <-h.tcpSem }()
		if releaseFakeIP != nil {
			defer releaseFakeIP()
		}
		h.serveTCPFlow(r, dstIP, dstPort, domain, isFakeIP, domDec, ipDec)
	}()
}

func (h *EgressHandler) serveTCPFlow(
	r *tcp.ForwarderRequest,
	dstIP netip.Addr,
	dstPort uint16,
	domain string,
	isFakeIP bool,
	domDec, ipDec Decision,
) {
	completed := false
	complete := func(reset bool) {
		if !completed {
			completed = true
			r.Complete(reset)
		}
	}
	defer complete(true)

	inspectActive := h.policy.InspectSNI()

	// If an earlier CIDR allow rule may exempt the resolved IP from L7
	// inspection on port 80/443, attempt an uninspected dial first. dialDomainSafe
	// only permits resolved IPs whose EvaluateDomainAndIP returns
	// UninspectedCIDRAllow == true (rejecting non-exempt IPs before connect(2)).
	// If no resolved IP is CIDR-exempt and a later domain rule allows the host,
	// fall through to normal HTTP/TLS L7 inspection.
	if inspectActive && isFakeIP && (dstPort == 80 || dstPort == 443) && domDec.HasUninspectedCIDRAllow {
		flowCtx, flowCancel := context.WithCancel(h.baseCtx)
		flow := &activeFlow{
			proto:  "tcp",
			domain: domain,
			port:   dstPort,
			cancel: flowCancel,
		}
		if !h.registerFlow(flow) {
			flowCancel()
			return
		}
		upstream, _, reason, err := h.dialTCPTarget(flowCtx, flow, domain, dstIP, true, dstPort, false, "")
		if err == nil {
			defer flowCancel()
			defer h.unregisterFlow(flow)
			defer flow.closeFlow()
			defer upstream.Close()
			if !flow.attachConn(upstream) || !h.isFlowAllowed(flow) {
				return
			}
			guestConn, ok := acceptGuestTCP(r, complete)
			if !ok {
				return
			}
			defer guestConn.Close()
			if !flow.attachConn(guestConn) || !h.isFlowAllowed(flow) {
				return
			}
			h.policy.RecordEvent(NetworkEvent{
				Direction: "egress",
				Protocol:  "tcp",
				Target:    domain,
				Port:      dstPort,
				Allowed:   true,
				Reason:    reason,
			})
			spliceBidirectional(guestConn, upstream)
			return
		}
		h.unregisterFlow(flow)
		flow.closeFlow()
		flowCancel()
		if !(errors.Is(err, errMissingL7Inspection) && domDec.Allowed) {
			h.policy.RecordEvent(NetworkEvent{
				Direction: "egress",
				Protocol:  "tcp",
				Target:    domain,
				Port:      dstPort,
				Allowed:   false,
				Reason:    reason,
			})
			return
		}
	}

	needHTTPInspect := inspectActive && dstPort == 80 && (isFakeIP || !ipDec.UninspectedCIDRAllow)
	needTLSInspect := inspectActive && dstPort == 443 && (isFakeIP || !ipDec.UninspectedCIDRAllow)

	// Path A: Port 80 HTTP inspection via stdlib net/http + ReverseProxy.
	if needHTTPInspect {
		guestConn, ok := acceptGuestTCP(r, complete)
		if !ok {
			return
		}
		defer guestConn.Close()
		var directTarget netip.Addr
		if !isFakeIP {
			directTarget = dstIP
		}
		h.proxyInspectedHTTP(guestConn, domain, directTarget, dstPort)
		return
	}

	// Path B: Port 443 TLS SNI inspection via stdlib crypto/tls.Server.
	if needTLSInspect {
		guestConn, ok := acceptGuestTCP(r, complete)
		if !ok {
			return
		}
		defer guestConn.Close()

		flowCtx, flowCancel := context.WithCancel(h.baseCtx)
		defer flowCancel()

		var replayConn net.Conn
		var l7Host string
		inspected := false

		rawBytes, sni, peekErr := PeekTLSClientHello(guestConn, maxInspectBytes, inspectReadTimeout)
		if peekErr == nil && sni != "" {
			normSNI := normalizeDomain(sni)
			peeked := &prefixedConn{Conn: guestConn, prefix: rawBytes}
			if isFakeIP {
				if normSNI == domain {
					inspected = true
					l7Host = normSNI
					replayConn = peeked
				} else if domDec.HasUninspectedCIDRAllow {
					// Keep going uninspected: dialDomainSafe will only permit
					// resolved IPs that independently satisfy UninspectedCIDRAllow.
					replayConn = peeked
				} else {
					h.policy.RecordEvent(NetworkEvent{
						Direction: "egress",
						Protocol:  "tcp",
						Target:    domain,
						Port:      dstPort,
						Allowed:   false,
						Reason:    fmt.Sprintf("TLS SNI %q does not match DNS name %q", normSNI, domain),
					})
					return
				}
			} else {
				dec := h.policy.EvaluateDirectIPWithHost(dstIP, normSNI, "tcp", dstPort)
				if !dec.Allowed {
					h.policy.RecordEvent(NetworkEvent{
						Direction: "egress",
						Protocol:  "tcp",
						Target:    normSNI,
						Port:      dstPort,
						Allowed:   false,
						Reason:    dec.Reason,
					})
					return
				}
				inspected = true
				l7Host = normSNI
				replayConn = peeked
			}
		} else {
			// Missing SNI, ECH, or non-TLS on port 443.
			if isFakeIP && domDec.HasUninspectedCIDRAllow && len(rawBytes) > 0 && !errors.Is(peekErr, errTLSClientHelloECH) {
				replayConn = &prefixedConn{Conn: guestConn, prefix: rawBytes}
			} else {
				target := dstIP.String()
				if isFakeIP {
					target = domain
				}
				reason := "TLS ClientHello inspection failed on port 443"
				if peekErr != nil {
					reason = fmt.Sprintf("TLS SNI inspection denied: %v", peekErr)
				} else if sni == "" {
					reason = "TLS ClientHello missing SNI on port 443"
				}
				h.policy.RecordEvent(NetworkEvent{
					Direction: "egress",
					Protocol:  "tcp",
					Target:    target,
					Port:      dstPort,
					Allowed:   false,
					Reason:    reason,
				})
				return
			}
		}

		flow := &activeFlow{
			proto:     "tcp",
			domain:    domain,
			port:      dstPort,
			inspected: inspected,
			l7Host:    l7Host,
			cancel:    flowCancel,
		}
		if !isFakeIP {
			flow.dstIP = dstIP
		}
		flow.attachConn(guestConn)
		if !h.registerFlow(flow) {
			return
		}
		defer h.unregisterFlow(flow)
		defer flow.closeFlow()

		upstream, resolvedIP, reason, err := h.dialTCPTarget(flowCtx, flow, domain, dstIP, isFakeIP, dstPort, inspected, l7Host)
		if err != nil {
			target := dstIP.String()
			if isFakeIP {
				target = domain
			} else if l7Host != "" {
				target = l7Host
			}
			h.policy.RecordEvent(NetworkEvent{
				Direction: "egress",
				Protocol:  "tcp",
				Target:    target,
				Port:      dstPort,
				Allowed:   false,
				Reason:    reason,
			})
			return
		}
		defer upstream.Close()
		if !flow.attachConn(upstream) || !h.isFlowAllowed(flow) {
			return
		}
		target := resolvedIP.String()
		if isFakeIP {
			target = domain
		} else if l7Host != "" {
			target = l7Host
		}
		h.policy.RecordEvent(NetworkEvent{
			Direction: "egress",
			Protocol:  "tcp",
			Target:    target,
			Port:      dstPort,
			Allowed:   true,
			Reason:    reason,
		})
		spliceBidirectional(replayConn, upstream)
		return
	}

	// Path C: Direct/uninspected TCP — dial upstream BEFORE accepting guest SYN
	// so connection refused/timeout propagates cleanly as a guest TCP RST.
	flowCtx, flowCancel := context.WithCancel(h.baseCtx)
	defer flowCancel()

	flow := &activeFlow{
		proto:  "tcp",
		domain: domain,
		port:   dstPort,
		cancel: flowCancel,
	}
	if !isFakeIP {
		flow.dstIP = dstIP
	}
	if !h.registerFlow(flow) {
		return
	}
	defer h.unregisterFlow(flow)
	defer flow.closeFlow()

	upstream, resolvedIP, reason, err := h.dialTCPTarget(flowCtx, flow, domain, dstIP, isFakeIP, dstPort, false, "")
	if err != nil {
		target := dstIP.String()
		if isFakeIP {
			target = domain
		}
		h.policy.RecordEvent(NetworkEvent{
			Direction: "egress",
			Protocol:  "tcp",
			Target:    target,
			Port:      dstPort,
			Allowed:   false,
			Reason:    reason,
		})
		return
	}
	defer upstream.Close()
	if !flow.attachConn(upstream) || !h.isFlowAllowed(flow) {
		return
	}

	guestConn, ok := acceptGuestTCP(r, complete)
	if !ok {
		return
	}
	defer guestConn.Close()
	if !flow.attachConn(guestConn) || !h.isFlowAllowed(flow) {
		return
	}

	target := resolvedIP.String()
	if isFakeIP {
		target = domain
	}
	h.policy.RecordEvent(NetworkEvent{
		Direction: "egress",
		Protocol:  "tcp",
		Target:    target,
		Port:      dstPort,
		Allowed:   true,
		Reason:    reason,
	})
	spliceBidirectional(guestConn, upstream)
}

func (h *EgressHandler) dialTCPTarget(
	ctx context.Context,
	flow *activeFlow,
	domain string,
	dstIP netip.Addr,
	isFakeIP bool,
	dstPort uint16,
	inspected bool,
	l7Host string,
) (net.Conn, netip.Addr, string, error) {
	if isFakeIP {
		return h.dialDomainSafe(ctx, flow, "tcp", domain, dstPort, inspected, l7Host)
	}
	if !h.probeNAT64Prefixes(ctx, []netip.Addr{dstIP}) && needsNAT64Probe(dstIP) {
		return nil, netip.Addr{}, "NAT64 prefix discovery failed for IPv6 target", errors.New("nat64 probe failed")
	}
	var dec Decision
	if l7Host != "" {
		dec = h.policy.EvaluateDirectIPWithHost(dstIP, l7Host, "tcp", dstPort)
	} else {
		dec = h.policy.EvaluateIP(dstIP, "tcp", dstPort)
	}
	if !dec.Allowed {
		return nil, netip.Addr{}, dec.Reason, errors.New(dec.Reason)
	}
	if h.policy.InspectSNI() && !dec.UninspectedCIDRAllow && (dstPort == 80 || dstPort == 443) && !inspected {
		return nil, netip.Addr{}, "missing required L7 SNI/Host inspection", errors.New("missing inspection")
	}

	dialCtx, cancel := context.WithTimeout(ctx, h.upstreamDialTimeout)
	defer cancel()
	conn, err := h.dialCtx(dialCtx, "tcp", net.JoinHostPort(dstIP.String(), strconv.Itoa(int(dstPort))))
	if err != nil {
		return nil, netip.Addr{}, fmt.Sprintf("dial failed: %v", err), err
	}
	return conn, dstIP, dec.Reason, nil
}

// HandleUDP handles an intercepted outbound guest UDP session.
// Returning false before CreateEndpoint lets gVisor release the cloned packet ref.
func (h *EgressHandler) HandleUDP(r *udp.ForwarderRequest) bool {
	id := r.ID()
	dstIP, ok := tcpipAddrToNetip(id.LocalAddress)
	if !ok {
		return false
	}
	dstPort := id.LocalPort

	if h.guestSubnet.Contains(dstIP) {
		h.policy.RecordEvent(NetworkEvent{
			Direction: "egress",
			Protocol:  "udp",
			Target:    dstIP.String(),
			Port:      dstPort,
			Allowed:   false,
			Reason:    "blocked reserved guest virtual subnet destination",
		})
		return false
	}

	var domain string
	var releaseFakeIP func()
	isFakeIP := IsFakeIP(dstIP)
	if isFakeIP {
		var acquired bool
		domain, releaseFakeIP, acquired = h.fakeIP.Acquire(dstIP)
		if !acquired {
			h.policy.RecordEvent(NetworkEvent{
				Direction: "egress",
				Protocol:  "udp",
				Target:    dstIP.String(),
				Port:      dstPort,
				Allowed:   false,
				Reason:    "blocked unallocated synthetic fake-IP destination",
			})
			return false
		}
		domDec := h.policy.EvaluateDomain(domain, "udp", dstPort)
		if !domDec.Allowed && !domDec.HasEarlierCIDRAllow {
			releaseFakeIP()
			h.policy.RecordEvent(NetworkEvent{
				Direction: "egress",
				Protocol:  "udp",
				Target:    domain,
				Port:      dstPort,
				Allowed:   false,
				Reason:    domDec.Reason,
			})
			return false
		}
		if h.policy.InspectSNI() && (dstPort == 80 || dstPort == 443) && !domDec.HasUninspectedCIDRAllow {
			releaseFakeIP()
			h.policy.RecordEvent(NetworkEvent{
				Direction: "egress",
				Protocol:  "udp",
				Target:    domain,
				Port:      dstPort,
				Allowed:   false,
				Reason:    "UDP/QUIC on port 80/443 denied while inspect_sni is enabled",
			})
			return false
		}
	} else {
		ipDec := h.policy.EvaluateIP(dstIP, "udp", dstPort)
		if !ipDec.Allowed {
			h.policy.RecordEvent(NetworkEvent{
				Direction: "egress",
				Protocol:  "udp",
				Target:    dstIP.String(),
				Port:      dstPort,
				Allowed:   false,
				Reason:    ipDec.Reason,
			})
			return false
		}
		if h.policy.InspectSNI() && (dstPort == 80 || dstPort == 443) && !ipDec.UninspectedCIDRAllow {
			h.policy.RecordEvent(NetworkEvent{
				Direction: "egress",
				Protocol:  "udp",
				Target:    dstIP.String(),
				Port:      dstPort,
				Allowed:   false,
				Reason:    "UDP/QUIC on port 80/443 denied while inspect_sni is enabled",
			})
			return false
		}
	}

	select {
	case h.udpSem <- struct{}{}:
	default:
		if releaseFakeIP != nil {
			releaseFakeIP()
		}
		target := dstIP.String()
		if isFakeIP {
			target = domain
		}
		h.policy.RecordEvent(NetworkEvent{
			Direction: "egress",
			Protocol:  "udp",
			Target:    target,
			Port:      dstPort,
			Allowed:   false,
			Reason:    "UDP egress flow limit reached",
		})
		return false
	}

	var wq waiter.Queue
	ep, tcpErr := r.CreateEndpoint(&wq)
	if tcpErr != nil {
		if releaseFakeIP != nil {
			releaseFakeIP()
		}
		<-h.udpSem
		return true
	}
	guestConn := gonet.NewUDPConn(&wq, ep)

	go func() {
		defer func() { <-h.udpSem }()
		if releaseFakeIP != nil {
			defer releaseFakeIP()
		}
		defer guestConn.Close()

		flowCtx, flowCancel := context.WithCancel(h.baseCtx)
		defer flowCancel()

		flow := &activeFlow{
			proto:  "udp",
			domain: domain,
			port:   dstPort,
			cancel: flowCancel,
		}
		if !isFakeIP {
			flow.dstIP = dstIP
		}
		flow.attachConn(guestConn)
		if !h.registerFlow(flow) {
			return
		}
		defer h.unregisterFlow(flow)
		defer flow.closeFlow()

		var upstream net.Conn
		var resolvedIP netip.Addr
		var reason string
		var err error

		if isFakeIP {
			upstream, resolvedIP, reason, err = h.dialDomainSafe(flowCtx, flow, "udp", domain, dstPort, false, "")
		} else {
			if !h.probeNAT64Prefixes(flowCtx, []netip.Addr{dstIP}) && needsNAT64Probe(dstIP) {
				err = errors.New("NAT64 prefix discovery failed")
				reason = err.Error()
			} else {
				dec := h.policy.EvaluateIP(dstIP, "udp", dstPort)
				if !dec.Allowed {
					err = errors.New(dec.Reason)
					reason = dec.Reason
				} else if h.policy.InspectSNI() && !dec.UninspectedCIDRAllow && (dstPort == 80 || dstPort == 443) {
					reason = "UDP/QUIC on port 80/443 denied while inspect_sni is enabled"
					err = errors.New(reason)
				} else {
					dialCtx, cancel := context.WithTimeout(flowCtx, h.upstreamDialTimeout)
					upstream, err = h.dialCtx(dialCtx, "udp", net.JoinHostPort(dstIP.String(), strconv.Itoa(int(dstPort))))
					cancel()
					resolvedIP = dstIP
					reason = dec.Reason
				}
			}
		}
		if err != nil {
			target := dstIP.String()
			if isFakeIP {
				target = domain
			}
			h.policy.RecordEvent(NetworkEvent{
				Direction: "egress",
				Protocol:  "udp",
				Target:    target,
				Port:      dstPort,
				Allowed:   false,
				Reason:    reason,
			})
			return
		}
		defer upstream.Close()

		flow.setDstIP(resolvedIP)
		if !flow.attachConn(upstream) || !h.isFlowAllowed(flow) {
			return
		}

		target := resolvedIP.String()
		if isFakeIP {
			target = domain
		}
		h.policy.RecordEvent(NetworkEvent{
			Direction: "egress",
			Protocol:  "udp",
			Target:    target,
			Port:      dstPort,
			Allowed:   true,
			Reason:    reason,
		})

		proxyUDPSession(guestConn, upstream, udpIdleTimeout)
	}()
	return true
}

// acceptGuestTCP completes a gVisor TCP forwarder handshake and returns the
// accepted *gonet.TCPConn.
func acceptGuestTCP(r *tcp.ForwarderRequest, complete func(bool)) (*gonet.TCPConn, bool) {
	var wq waiter.Queue
	ep, tcpErr := r.CreateEndpoint(&wq)
	if tcpErr != nil {
		complete(true)
		return nil, false
	}
	complete(false)
	return gonet.NewTCPConn(&wq, ep), true
}

// spliceBidirectional copies data in both directions between a and b, using
// half-close (CloseWrite) on clean EOF and closing both ends immediately on
// any relay error so the peer copy does not stall holding a flow slot.
func spliceBidirectional(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)

	copyOne := func(dst, src net.Conn) {
		defer wg.Done()
		if _, err := io.Copy(dst, src); err != nil {
			_ = dst.Close()
			_ = src.Close()
			return
		}
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
	}

	go copyOne(b, a)
	go copyOne(a, b)
	wg.Wait()
	_ = a.Close()
	_ = b.Close()
}

// proxyUDPSession relays datagrams bidirectionally until idle timeout or close.
func proxyUDPSession(a, b net.Conn, idle time.Duration) {
	var wg sync.WaitGroup
	wg.Add(2)

	pump := func(dst, src net.Conn) {
		defer wg.Done()
		buf := make([]byte, 65535)
		for {
			_ = src.SetReadDeadline(time.Now().Add(idle))
			n, err := src.Read(buf)
			if n > 0 {
				deadline := time.Now().Add(idle)
				_ = dst.SetReadDeadline(deadline)
				_ = dst.SetWriteDeadline(deadline)
				if _, werr := dst.Write(buf[:n]); werr != nil {
					break
				}
			}
			if err != nil {
				break
			}
		}
		_ = dst.Close()
		_ = src.Close()
	}

	go pump(b, a)
	go pump(a, b)
	wg.Wait()
}

func tcpipAddrToNetip(addr tcpip.Address) (netip.Addr, bool) {
	s := addr.AsSlice()
	ip, ok := netip.AddrFromSlice(s)
	if !ok {
		return netip.Addr{}, false
	}
	return ip.Unmap(), true
}

func ipv4Broadcast(p netip.Prefix) netip.Addr {
	addr := p.Masked().Addr().As4()
	hostMask := ^uint32(0) >> p.Bits()
	val := binary.BigEndian.Uint32(addr[:]) | hostMask
	var out [4]byte
	binary.BigEndian.PutUint32(out[:], val)
	return netip.AddrFrom4(out)
}

func installTCPUDPForwarders(s *stack.Stack, egress *EgressHandler) {
	tcpFwd := tcp.NewForwarder(s, 0, 1024, egress.HandleTCP)
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	udpFwd := udp.NewForwarder(s, egress.HandleUDP)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)
}
