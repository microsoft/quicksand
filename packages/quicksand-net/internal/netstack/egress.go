package netstack

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"slices"
	"strconv"
	"strings"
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
	udpPollInterval                  = 5 * time.Second
	defaultUDPIdleTimeout            = 30 * time.Second
	defaultTCPIdleTimeout            = 0 // Disabled by default (matches SLIRP); bounded by MaxTCPFlows + keepalives + policy revocation.
	httpKeepAliveTimeout             = 60 * time.Second
	httpRequestBodyIdleTimeout       = 30 * time.Second
	defaultHTTPResponseHeaderTimeout = 0 // Disabled by default so slow/long-poll plain HTTP is not aborted; bounded by MaxTCPFlows + policy revocation.
	defaultHTTPTruncatedUploadGrace  = 500 * time.Millisecond
	httpResponseBodyIdleTimeout      = 60 * time.Second
	httpExpectContinueTimeout        = 1 * time.Second
	defaultUpstreamDialTimeout       = 15 * time.Second
	defaultHappyEyeballsDelay        = 250 * time.Millisecond
	maxConcurrentTCPDials            = 4
	defaultTLSHandshakeTimeout       = 30 * time.Second
	maxHTTPResponseHeaderBytes       = 64 * 1024
	maxHTTPInterimResponses          = 8
	nat64ProbeTimeout                = 2 * time.Second
	nat64ProbeSuccessTTL             = 5 * time.Minute
	nat64ProbeErrTTL                 = 10 * time.Second
)

type nat64ProbeCall struct {
	done  chan struct{}
	known bool
}

// DialContextFunc dials an upstream network address (injectable in tests).
type DialContextFunc func(ctx context.Context, network, addr string) (net.Conn, error)

type guestFwdKey struct {
	ip   netip.Addr
	port uint16
}

type pendingDial struct {
	ip     netip.Addr
	cancel context.CancelFunc
}

type activeFlow struct {
	id        uint64
	proto     string // "tcp" or "udp"
	domain    string // non-empty for fake-IP domain flows
	inspected bool   // true when L7 SNI/Host inspection is enforced on this flow
	dstPort   uint16

	mu            sync.Mutex
	l7Host        string     // inspected TLS SNI or current HTTP Host, if any
	dstIP         netip.Addr // resolved upstream IP (for domain) or direct dstIP (may be invalid while resolving)
	nextPendingID uint64
	pendingDials  map[uint64]pendingDial // in-flight Happy Eyeballs candidate dials
	dialCancel    context.CancelFunc
	guestConn     io.Closer
	upConn        io.Closer
	revoked       bool
}

func (f *activeFlow) setL7Host(host string) {
	f.mu.Lock()
	f.l7Host = host
	f.mu.Unlock()
}

func (f *activeFlow) setDstIP(ip netip.Addr) {
	f.mu.Lock()
	f.dstIP = ip
	f.mu.Unlock()
}

func (f *activeFlow) getState() (string, netip.Addr) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.l7Host, f.dstIP
}

func (f *activeFlow) isRevoked() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.revoked
}

func (f *activeFlow) addPendingDial(ip netip.Addr, cancel context.CancelFunc) (uint64, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.revoked {
		return 0, false
	}
	f.nextPendingID++
	id := f.nextPendingID
	if f.pendingDials == nil {
		f.pendingDials = make(map[uint64]pendingDial, maxConcurrentTCPDials)
	}
	f.pendingDials[id] = pendingDial{ip: ip, cancel: cancel}
	return id, true
}

func (f *activeFlow) removePendingDial(id uint64) {
	f.mu.Lock()
	delete(f.pendingDials, id)
	f.mu.Unlock()
}

func (f *activeFlow) snapshotPendingDials() []pendingDial {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.pendingDials) == 0 {
		return nil
	}
	out := make([]pendingDial, 0, len(f.pendingDials))
	for _, pd := range f.pendingDials {
		out = append(out, pd)
	}
	return out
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

// attachUpstream binds the connected upstream socket and resolved IP to f.
// Returns false (and closes up) if f was already revoked while dialing.
func (f *activeFlow) attachUpstream(up io.Closer, ip netip.Addr) bool {
	f.mu.Lock()
	if f.revoked {
		f.mu.Unlock()
		_ = up.Close()
		return false
	}
	f.upConn = up
	f.dstIP = ip
	f.mu.Unlock()
	return true
}

// attachGuest binds the accepted guest socket to f.
// Returns false (and closes gc) if f was already revoked before accept completed.
func (f *activeFlow) attachGuest(gc io.Closer) bool {
	f.mu.Lock()
	if f.revoked {
		f.mu.Unlock()
		_ = gc.Close()
		return false
	}
	f.guestConn = gc
	f.mu.Unlock()
	return true
}

func (f *activeFlow) closeFlow() {
	f.mu.Lock()
	f.revoked = true
	cancel := f.dialCancel
	gc := f.guestConn
	uc := f.upConn
	var pendingCancels []context.CancelFunc
	for _, pd := range f.pendingDials {
		if pd.cancel != nil {
			pendingCancels = append(pendingCancels, pd.cancel)
		}
	}
	f.pendingDials = nil
	f.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	for _, pc := range pendingCancels {
		pc()
	}
	if gc != nil {
		_ = gc.Close()
	}
	if uc != nil {
		_ = uc.Close()
	}
}

// EgressHandler enforces egress policy on all guest-originated TCP and UDP flows
// and routes internal guest_forwards (SMB mount tunnel + Forward(Guest, Host)).
type EgressHandler struct {
	policy                    *PolicyEngine
	fakeIPs                   *FakeIPPool
	resolver                  HostResolver
	guestSubnet               netip.Prefix
	guestForwards             map[guestFwdKey]GuestForward
	dialCtx                   DialContextFunc
	upstreamDialTimeout       time.Duration
	happyEyeballsDelay        time.Duration
	tcpIdleTimeout            time.Duration
	expectContinueTimeout     time.Duration
	requestBodyIdleTimeout    time.Duration
	httpResponseHeaderTimeout time.Duration
	responseBodyIdleTimeout   time.Duration

	baseCtx    context.Context
	cancelBase context.CancelFunc

	tcpSem      chan struct{}
	udpSem      chan struct{}
	guestFwdSem chan struct{}
	smbFwdSem   chan struct{}

	flowsMu     sync.Mutex
	nextFlowID  uint64
	activeFlows map[uint64]*activeFlow

	nat64Mu        sync.Mutex
	nat64LastProbe time.Time
	nat64CacheTTL  time.Duration
	nat64Known     bool
	nat64Inflight  *nat64ProbeCall

	lastGuestFwdErrLog atomic.Int64
}

// EgressOptions configures resource limits and dial overrides for EgressHandler.
type EgressOptions struct {
	MaxTCPFlows            int
	MaxUDPFlows            int
	MaxGuestFwdFlows       int
	MaxSMBFwdFlows         int
	GuestSubnet            netip.Prefix
	DialContext            DialContextFunc
	UpstreamDialTimeout    time.Duration
	HappyEyeballsDelay     time.Duration
	TCPIdleTimeout         time.Duration
	ExpectContinueTimeout  time.Duration
	RequestBodyIdleTimeout time.Duration
	// HTTPResponseHeaderTimeout bounds how long an origin may stay silent before
	// sending response headers on inspected plain HTTP (0 = unbounded by default).
	// When 0, a guest TCP RST watcher aborts abandoned flows; however, if the
	// client half-closes (FIN) or pipelines more than maxInspectBytes (16 KiB)
	// of unread request data behind an in-flight request (preventing Peek from
	// observing a subsequent TCP RST), the proxy falls back to
	// ResponseBodyIdleTimeout as a bounded header deadline.
	HTTPResponseHeaderTimeout time.Duration
	// ResponseBodyIdleTimeout bounds silent stalls while streaming an inspected
	// HTTP response body (default 60s), and also serves as the degraded-watcher
	// header deadline when a client half-closes (FIN) or pipelined bytes fill
	// the 16 KiB inspection buffer.
	ResponseBodyIdleTimeout time.Duration
}

// NewEgressHandler constructs an EgressHandler with compiled guest-forward lookup
// and bounded per-sandbox flow concurrency limits.
func NewEgressHandler(
	policy *PolicyEngine,
	fakeIPs *FakeIPPool,
	resolver HostResolver,
	forwards []GuestForward,
	opts ...EgressOptions,
) *EgressHandler {
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	var opt EgressOptions
	if len(opts) > 0 {
		opt = opts[0]
	}
	if opt.MaxTCPFlows <= 0 {
		opt.MaxTCPFlows = DefaultMaxTCPEgressFlows
	}
	if opt.MaxUDPFlows <= 0 {
		opt.MaxUDPFlows = DefaultMaxUDPEgressFlows
	}
	if opt.MaxGuestFwdFlows <= 0 {
		opt.MaxGuestFwdFlows = DefaultMaxGuestFwdFlows
	}
	if opt.MaxSMBFwdFlows <= 0 {
		opt.MaxSMBFwdFlows = DefaultMaxSMBFwdFlows
	}
	expectTimeout := opt.ExpectContinueTimeout
	if expectTimeout <= 0 {
		expectTimeout = httpExpectContinueTimeout
	}
	reqBodyIdleTimeout := opt.RequestBodyIdleTimeout
	if reqBodyIdleTimeout <= 0 {
		reqBodyIdleTimeout = httpRequestBodyIdleTimeout
	}
	respHeaderTimeout := opt.HTTPResponseHeaderTimeout
	if respHeaderTimeout <= 0 {
		respHeaderTimeout = defaultHTTPResponseHeaderTimeout
	}
	bodyIdleTimeout := opt.ResponseBodyIdleTimeout
	if bodyIdleTimeout <= 0 {
		bodyIdleTimeout = httpResponseBodyIdleTimeout
	}
	upstreamDialTimeout := opt.UpstreamDialTimeout
	if upstreamDialTimeout <= 0 {
		upstreamDialTimeout = defaultUpstreamDialTimeout
	}
	happyEyeballsDelay := opt.HappyEyeballsDelay
	if happyEyeballsDelay <= 0 {
		happyEyeballsDelay = defaultHappyEyeballsDelay
	}
	tcpIdleTimeout := opt.TCPIdleTimeout
	if tcpIdleTimeout <= 0 {
		tcpIdleTimeout = defaultTCPIdleTimeout
	}
	guestSubnet := opt.GuestSubnet
	if !guestSubnet.IsValid() {
		if defaultIP, err := netip.ParseAddr(DefaultGuestIP); err == nil {
			guestSubnet = netip.PrefixFrom(defaultIP, DefaultSubnetBits).Masked()
		}
	} else {
		guestSubnet = guestSubnet.Masked()
	}
	dialFn := opt.DialContext
	if dialFn == nil {
		d := &net.Dialer{Timeout: upstreamDialTimeout, KeepAlive: 30 * time.Second}
		dialFn = d.DialContext
	}

	fwdMap := make(map[guestFwdKey]GuestForward, len(forwards))
	for _, f := range forwards {
		if ip, err := netip.ParseAddr(f.GuestIP); err == nil {
			fwdMap[guestFwdKey{ip: ip.Unmap(), port: f.GuestPort}] = f
		}
	}
	baseCtx, cancelBase := context.WithCancel(context.Background())
	return &EgressHandler{
		policy:                    policy,
		fakeIPs:                   fakeIPs,
		resolver:                  resolver,
		guestSubnet:               guestSubnet,
		guestForwards:             fwdMap,
		dialCtx:                   dialFn,
		upstreamDialTimeout:       upstreamDialTimeout,
		happyEyeballsDelay:        happyEyeballsDelay,
		tcpIdleTimeout:            tcpIdleTimeout,
		expectContinueTimeout:     expectTimeout,
		requestBodyIdleTimeout:    reqBodyIdleTimeout,
		httpResponseHeaderTimeout: respHeaderTimeout,
		responseBodyIdleTimeout:   bodyIdleTimeout,
		baseCtx:                   baseCtx,
		cancelBase:                cancelBase,
		tcpSem:                    make(chan struct{}, opt.MaxTCPFlows),
		udpSem:                    make(chan struct{}, opt.MaxUDPFlows),
		guestFwdSem:               make(chan struct{}, opt.MaxGuestFwdFlows),
		smbFwdSem:                 make(chan struct{}, opt.MaxSMBFwdFlows),
		activeFlows:               make(map[uint64]*activeFlow),
	}
}

// needsNAT64Probe reports whether ip could be a DNS64/NAT64-synthesized IPv6
// address under a non-well-known prefix (including global, ULA fc00::/7, and
// RFC 8215 local-use 64:ff9b:1::/48 prefixes) that requires RFC 7050 discovery
// to detect embedded private or host-loopback IPv4 destinations.
func needsNAT64Probe(ip netip.Addr) bool {
	if !ip.IsValid() || !ip.Is6() || ip.Is4In6() {
		return false
	}
	if IsHostLoopbackOrUnspecified(ip) || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return false
	}
	return true
}

// probeNAT64Prefixes runs RFC 7050 discovery (ipv4only.arpa.) when candidates
// include at least one non-built-in-loopback IPv6 unicast address (including
// global, ULA, and RFC 8215 local-use prefixes) so translated private and
// host-loopback IPv6 addresses are classified accurately even under
// block_private=false (e.g. NetworkPolicy.FULL).
// Uses lock-free singleflight so slow host DNS never blocks nat64Mu or unrelated
// flows, revalidating active flows once in the publishing goroutine whenever
// newly learned prefixes change policy classification. Returns known=false on
// inconclusive discovery (transient failure/timeout/cancellation) so callers can
// fail closed on IPv6 candidates requiring NAT64 classification.
func (h *EgressHandler) probeNAT64Prefixes(ctx context.Context, candidates []netip.Addr) (known bool) {
	needsProbe := false
	for _, ip := range candidates {
		if needsNAT64Probe(ip) {
			needsProbe = true
			break
		}
	}
	if !needsProbe {
		return true
	}

	h.nat64Mu.Lock()
	if !h.nat64LastProbe.IsZero() && time.Since(h.nat64LastProbe) < h.nat64CacheTTL {
		cachedKnown := h.nat64Known
		h.nat64Mu.Unlock()
		return cachedKnown
	}
	call := h.nat64Inflight
	if call == nil {
		call = &nat64ProbeCall{done: make(chan struct{})}
		h.nat64Inflight = call
		h.nat64Mu.Unlock()

		go func() {
			probeCtx, cancel := context.WithTimeout(h.baseCtx, nat64ProbeTimeout)
			probeAddrs, err := h.resolver.LookupIPAddr(probeCtx, "ipv4only.arpa.")
			cancel()

			var chg, ok bool
			if err == nil {
				chg = h.policy.SetDiscoveredNAT64Prefixes(DiscoverRFC7050Prefixes(probeAddrs))
				ok = true
			} else {
				var dnsErr *net.DNSError
				if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
					chg = h.policy.SetDiscoveredNAT64Prefixes(nil)
					ok = true
				}
			}

			h.nat64Mu.Lock()
			if h.baseCtx.Err() == nil {
				h.nat64LastProbe = time.Now()
				h.nat64Known = ok
				if ok {
					h.nat64CacheTTL = nat64ProbeSuccessTTL
				} else {
					h.nat64CacheTTL = nat64ProbeErrTTL
				}
			}
			call.known = ok
			if h.nat64Inflight == call {
				h.nat64Inflight = nil
			}
			h.nat64Mu.Unlock()

			// Revalidate active flows once in the publishing goroutine so newly
			// discovered prefixes take effect even if every caller cancelled
			// before the probe completed.
			if chg && h.baseCtx.Err() == nil {
				h.revokeDisallowedWithoutProbe(true)
			}
			close(call.done)
		}()
	} else {
		h.nat64Mu.Unlock()
	}

	select {
	case <-call.done:
		return call.known
	case <-ctx.Done():
		return false
	}
}

// ensureNAT64Discovery probes RFC 7050 (ipv4only.arpa.) when candidates include
// IPv6 addresses that could embed IPv4 via a network-specific NAT64 prefix
// (RFC 6052). When newly learned prefixes change classification, the publishing
// probe goroutine re-evaluates existing active flows before publishing completion.
// Returns true when NAT64 state is known (including a confirmed negative lookup),
// or false when discovery was inconclusive.
func (h *EgressHandler) ensureNAT64Discovery(ctx context.Context, candidates []netip.Addr) bool {
	return h.probeNAT64Prefixes(ctx, candidates)
}

func (h *EgressHandler) registerFlow(f *activeFlow) func() {
	h.flowsMu.Lock()
	h.nextFlowID++
	f.id = h.nextFlowID
	h.activeFlows[f.id] = f
	h.flowsMu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			h.flowsMu.Lock()
			delete(h.activeFlows, f.id)
			h.flowsMu.Unlock()
		})
	}
}

// isGuestSubnetCandidate reports whether ip (or an embedded IPv4 address via
// NAT64/6to4/Teredo/IPv4-compatible IPv6) falls inside the reserved virtual
// guest subnet. Non-forwarded traffic must never reach the host dialer for
// addresses in this range, even when block_private is disabled.
func (h *EgressHandler) isGuestSubnetCandidate(ip netip.Addr) bool {
	if !ip.IsValid() || !h.guestSubnet.IsValid() {
		return false
	}
	return h.policy.IsAddrInSubnetOrNAT64(ip, h.guestSubnet)
}

// isFlowCandidateIPAllowed evaluates whether flow f is currently permitted to
// connect to concrete upstream IP ip under the active policy.
func (h *EgressHandler) isFlowCandidateIPAllowed(f *activeFlow, ip netip.Addr) bool {
	l7Host, _ := f.getState()
	if ip.IsValid() && h.isGuestSubnetCandidate(ip) {
		return false
	}
	if f.domain != "" {
		dec := h.policy.EvaluateDomainAndIP(f.domain, ip, f.proto, f.dstPort)
		if !dec.Allowed {
			return false
		}
		if h.policy.InspectSNI() && !dec.UninspectedCIDRAllow {
			if f.proto == "udp" && (f.dstPort == 443 || f.dstPort == 80) {
				return false
			}
			if f.proto == "tcp" && (f.dstPort == 443 || f.dstPort == 80) {
				if !f.inspected || l7Host != f.domain {
					return false
				}
			}
		}
		return true
	}

	ipDec := h.policy.EvaluateIP(ip, f.proto, f.dstPort)
	if !ipDec.Allowed {
		return false
	}
	if h.policy.HasPrecedingDomainDeny(f.proto, f.dstPort, ipDec.RuleIndex) {
		if f.proto != "tcp" || !h.policy.InspectSNI() || (f.dstPort != 80 && f.dstPort != 443) {
			return false
		}
		if !f.inspected || l7Host == "" {
			return false
		}
		if !h.policy.EvaluateDirectIPWithHost(ip, l7Host, f.proto, f.dstPort).Allowed {
			return false
		}
	}
	return true
}

// isFlowAllowed re-evaluates an existing or pending flow against the current policy.
func (h *EgressHandler) isFlowAllowed(f *activeFlow) bool {
	l7Host, dstIP := f.getState()

	if dstIP.IsValid() {
		return h.isFlowCandidateIPAllowed(f, dstIP)
	}

	if f.domain != "" {
		// DNS resolution or candidate dialing is still in flight (no final IP committed yet).
		domDec := h.policy.EvaluateDomain(f.domain, f.proto, f.dstPort)
		if !domDec.Allowed && !domDec.HasEarlierCIDRAllow {
			return false
		}
		if h.policy.InspectSNI() && !domDec.HasUninspectedCIDRAllow {
			if f.proto == "udp" && (f.dstPort == 443 || f.dstPort == 80) {
				return false
			}
			if f.proto == "tcp" && (f.dstPort == 443 || f.dstPort == 80) {
				if !f.inspected || l7Host != f.domain {
					return false
				}
			}
		}
		return true
	}

	return h.isFlowCandidateIPAllowed(f, dstIP)
}

// RevokeDisallowed closes every active or pending-dial egress TCP/UDP flow that is
// no longer permitted by the active policy (called atomically after policy updates).
// If active IPv6 flows exist that could be NAT64-synthesized (including global, ULA,
// and local-use prefixes), refreshes RFC 7050 NAT64 prefix discovery first so
// translated private or loopback IPv6 flows are revoked immediately.
func (h *EgressHandler) RevokeDisallowed() {
	h.flowsMu.Lock()
	var ipv6Candidates []netip.Addr
	for _, f := range h.activeFlows {
		_, dstIP := f.getState()
		if needsNAT64Probe(dstIP) {
			ipv6Candidates = append(ipv6Candidates, dstIP)
		}
		for _, pd := range f.snapshotPendingDials() {
			if needsNAT64Probe(pd.ip) {
				ipv6Candidates = append(ipv6Candidates, pd.ip)
			}
		}
	}
	h.flowsMu.Unlock()
	nat64Known := true
	if len(ipv6Candidates) > 0 {
		nat64Known = h.probeNAT64Prefixes(h.baseCtx, ipv6Candidates)
	}
	h.revokeDisallowedWithoutProbe(nat64Known)
}

func (h *EgressHandler) revokeDisallowedWithoutProbe(nat64Known bool) {
	h.flowsMu.Lock()
	snapshot := make([]*activeFlow, 0, len(h.activeFlows))
	for _, f := range h.activeFlows {
		snapshot = append(snapshot, f)
	}
	h.flowsMu.Unlock()

	for _, f := range snapshot {
		if !nat64Known {
			_, dstIP := f.getState()
			if needsNAT64Probe(dstIP) {
				f.closeFlow()
				continue
			}
		}
		if !h.isFlowAllowed(f) {
			f.closeFlow()
			continue
		}
		for _, pd := range f.snapshotPendingDials() {
			if (!nat64Known && needsNAT64Probe(pd.ip)) || !h.isFlowCandidateIPAllowed(f, pd.ip) {
				if pd.cancel != nil {
					pd.cancel()
				}
			}
		}
	}
}

// CloseAll terminates all active and pending egress flows during shutdown.
func (h *EgressHandler) CloseAll() {
	h.cancelBase()
	h.flowsMu.Lock()
	snapshot := make([]*activeFlow, 0, len(h.activeFlows))
	for _, f := range h.activeFlows {
		snapshot = append(snapshot, f)
	}
	h.flowsMu.Unlock()

	for _, f := range snapshot {
		f.closeFlow()
	}
}

func isInternalSMBForward(fwd GuestForward, dstIP netip.Addr, dstPort uint16) bool {
	return fwd.Internal || (dstIP.String() == DefaultSMBIP && dstPort == DefaultSMBPort)
}

// HandleTCP is the gVisor tcp.Forwarder callback for every guest TCP SYN.
func (h *EgressHandler) HandleTCP(r *tcp.ForwarderRequest) {
	id := r.ID()
	dstIP, ok := tcpipAddrToNetip(id.LocalAddress)
	if !ok {
		r.Complete(true)
		return
	}
	dstPort := id.LocalPort

	// 1. Internal guest_forward pinhole (SMB 10.0.2.100:445 or Forward(Guest, Host)).
	// Internal SMB mounts get a dedicated flow semaphore so busy user forwards cannot
	// starve host-guest filesystem mounts, and capacity drops are audited.
	if fwd, isFwd := h.guestForwards[guestFwdKey{ip: dstIP, port: dstPort}]; isFwd {
		sem := h.guestFwdSem
		limitReason := "guest forward flow limit reached"
		if isInternalSMBForward(fwd, dstIP, dstPort) {
			sem = h.smbFwdSem
			limitReason = "SMB forward flow limit reached"
		}
		select {
		case sem <- struct{}{}:
			h.proxyGuestForward(r, dstIP, fwd, func() { <-sem })
		default:
			h.policy.RecordEvent(NetworkEvent{
				Direction: "egress",
				Protocol:  "tcp",
				Target:    dstIP.String(),
				Port:      dstPort,
				Allowed:   false,
				Reason:    limitReason,
			})
			r.Complete(true)
		}
		return
	}

	// 1b. Fail closed for any other destination in the guest virtual subnet
	// (including gateway 10.0.2.2 and IPv6 transition/NAT64 encodings) so traffic
	// never leaks onto the host's real network even under NetworkPolicy.FULL.
	if h.isGuestSubnetCandidate(dstIP) {
		h.policy.RecordEvent(NetworkEvent{
			Direction: "egress",
			Protocol:  "tcp",
			Target:    dstIP.String(),
			Port:      dstPort,
			Allowed:   false,
			Reason:    "guest virtual subnet destination is not a registered forward (use Forward(Guest, Host))",
		})
		r.Complete(true)
		return
	}

	// Enforce per-sandbox TCP egress concurrency budget before admitting the flow.
	select {
	case h.tcpSem <- struct{}{}:
	default:
		h.policy.RecordEvent(NetworkEvent{
			Direction: "egress",
			Protocol:  "tcp",
			Target:    dstIP.String(),
			Port:      dstPort,
			Allowed:   false,
			Reason:    "egress TCP flow limit reached",
		})
		r.Complete(true)
		return
	}

	releaseSem := func() { <-h.tcpSem }

	// 2. Fake-IP domain connection (guest resolved an allowed domain via 10.0.2.3).
	if IsFakeIP(dstIP) {
		domain, releaseLease, found := h.fakeIPs.Acquire(dstIP)
		if !found {
			releaseSem()
			h.policy.RecordEvent(NetworkEvent{
				Direction: "egress",
				Protocol:  "tcp",
				Target:    dstIP.String(),
				Port:      dstPort,
				Allowed:   false,
				Reason:    "unknown synthetic IP",
			})
			r.Complete(true)
			return
		}
		dec := h.policy.EvaluateDomain(domain, "tcp", dstPort)
		if !dec.Allowed && !dec.HasEarlierCIDRAllow {
			releaseLease()
			releaseSem()
			h.policy.RecordEvent(NetworkEvent{
				Direction: "egress",
				Protocol:  "tcp",
				Target:    domain,
				Port:      dstPort,
				Allowed:   false,
				Reason:    dec.Reason,
			})
			r.Complete(true)
			return
		}
		h.proxyDomainTCP(r, domain, dstPort, dec, releaseLease, releaseSem)
		return
	}

	// 3. Direct raw-IP connection (bypassed DNS).
	dec := h.policy.EvaluateIP(dstIP, "tcp", dstPort)
	if !dec.Allowed {
		releaseSem()
		h.policy.RecordEvent(NetworkEvent{
			Direction: "egress",
			Protocol:  "tcp",
			Target:    dstIP.String(),
			Port:      dstPort,
			Allowed:   false,
			Reason:    dec.Reason,
		})
		r.Complete(true)
		return
	}

	// When a domain deny rule applicable to (tcp, dstPort) precedes the matched
	// CIDR allow rule (or default_egress), raw-IP connections cannot bypass it:
	// ports 80/443 require strict L7 Host/SNI verification, and unclassifiable
	// ports are denied unless preceded by an explicit CIDR allow rule.
	requireL7 := h.policy.HasPrecedingDomainDeny("tcp", dstPort, dec.RuleIndex)
	if requireL7 && (!h.policy.InspectSNI() || (dstPort != 80 && dstPort != 443)) {
		releaseSem()
		h.policy.RecordEvent(NetworkEvent{
			Direction: "egress",
			Protocol:  "tcp",
			Target:    dstIP.String(),
			Port:      dstPort,
			Allowed:   false,
			Reason:    "direct IP blocked while preceding domain deny rules apply (add an earlier explicit CIDR allow rule)",
		})
		r.Complete(true)
		return
	}

	h.proxyDirectTCP(r, dstIP, dstPort, dec.Reason, requireL7, releaseSem)
}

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

func (h *EgressHandler) proxyGuestForward(r *tcp.ForwarderRequest, dstIP netip.Addr, fwd GuestForward, releaseSem func()) {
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

		// Dial the host target BEFORE completing the guest TCP handshake so a
		// refused/unreachable host service sends TCP RST instead of falsely
		// completing guest connect().
		var upstream net.Conn
		var err error
		var target string
		fwdCtx, fwdCancel := context.WithTimeout(h.baseCtx, h.upstreamDialTimeout)
		if strings.HasPrefix(fwd.HostAddr, "unix:") {
			target = fwd.HostAddr
			upstream, err = h.dialCtx(fwdCtx, "unix", strings.TrimPrefix(fwd.HostAddr, "unix:"))
		} else {
			target = net.JoinHostPort(fwd.HostAddr, strconv.Itoa(int(fwd.HostPort)))
			upstream, err = h.dialCtx(fwdCtx, "tcp", target)
		}
		fwdCancel()
		if err != nil {
			h.logGuestFwdDialErr(fwd.GuestIP, fwd.GuestPort, target, err)
			return
		}
		defer upstream.Close()
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
		}

		guestConn, ok := acceptGuestTCP(r, complete)
		if !ok {
			return
		}
		defer guestConn.Close()
		if !isInternalSMBForward(fwd, dstIP, fwd.GuestPort) {
			h.policy.RecordEvent(NetworkEvent{
				Direction: "egress",
				Protocol:  "tcp",
				Target:    dstIP.String(),
				Port:      fwd.GuestPort,
				Allowed:   true,
				Reason:    "guest forward allowed",
			})
		}
		spliceBidirectional(guestConn, upstream)
	}()
}

func (h *EgressHandler) logGuestFwdDialErr(guestIP string, guestPort uint16, target string, err error) {
	now := time.Now().UnixNano()
	prev := h.lastGuestFwdErrLog.Load()
	if prev != 0 && now-prev < int64(time.Second) {
		return
	}
	if h.lastGuestFwdErrLog.CompareAndSwap(prev, now) {
		log.Printf("quicksand-net: guest forward %s:%d -> %s dial failed: %v", guestIP, guestPort, target, err)
	}
}

func (h *EgressHandler) proxyDirectTCP(
	r *tcp.ForwarderRequest,
	dstIP netip.Addr,
	dstPort uint16,
	allowReason string,
	requireL7 bool,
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

		target := net.JoinHostPort(dstIP.String(), strconv.Itoa(int(dstPort)))

		// Uninspected direct-IP TCP: dial upstream BEFORE completing the guest
		// TCP handshake so refused/unreachable ports return TCP RST instead of
		// reporting connect() success to the guest.
		if !requireL7 {
			dialCtx, dialCancel := context.WithCancel(h.baseCtx)
			defer dialCancel()

			flow := &activeFlow{
				proto:      "tcp",
				dstIP:      dstIP,
				dstPort:    dstPort,
				dialCancel: dialCancel,
			}
			unreg := h.registerFlow(flow)
			defer unreg()

			if !h.isFlowAllowed(flow) {
				h.policy.RecordEvent(NetworkEvent{
					Direction: "egress",
					Protocol:  "tcp",
					Target:    dstIP.String(),
					Port:      dstPort,
					Allowed:   false,
					Reason:    "revoked by concurrent policy update",
				})
				return
			}

			attemptCtx, cancelAttempt := context.WithTimeout(dialCtx, h.upstreamDialTimeout)
			upstream, err := h.dialCtx(attemptCtx, "tcp", target)
			cancelAttempt()
			if err != nil {
				reason := fmt.Sprintf("dial failed: %v", err)
				if dialCtx.Err() != nil {
					reason = "revoked by concurrent policy update"
				}
				h.policy.RecordEvent(NetworkEvent{
					Direction: "egress",
					Protocol:  "tcp",
					Target:    dstIP.String(),
					Port:      dstPort,
					Allowed:   false,
					Reason:    reason,
				})
				return
			}
			defer upstream.Close()

			if !flow.attachUpstream(upstream, dstIP) || !h.isFlowAllowed(flow) {
				h.policy.RecordEvent(NetworkEvent{
					Direction: "egress",
					Protocol:  "tcp",
					Target:    dstIP.String(),
					Port:      dstPort,
					Allowed:   false,
					Reason:    "revoked by concurrent policy update",
				})
				return
			}

			guestConn, ok := acceptGuestTCP(r, complete)
			if !ok {
				return
			}
			defer guestConn.Close()
			if !flow.attachGuest(guestConn) || !h.isFlowAllowed(flow) {
				h.policy.RecordEvent(NetworkEvent{
					Direction: "egress",
					Protocol:  "tcp",
					Target:    dstIP.String(),
					Port:      dstPort,
					Allowed:   false,
					Reason:    "revoked by concurrent policy update",
				})
				return
			}

			h.policy.RecordEvent(NetworkEvent{
				Direction: "egress",
				Protocol:  "tcp",
				Target:    dstIP.String(),
				Port:      dstPort,
				Allowed:   true,
				Reason:    allowReason,
			})
			spliceBidirectionalWithIdle(guestConn, upstream, h.tcpIdleTimeout)
			return
		}

		// Inspected direct-IP TCP (port 80/443 under preceding domain-deny rules):
		// accept first so the guest transmits HTTP Host or TLS ClientHello.
		guestConn, ok := acceptGuestTCP(r, complete)
		if !ok {
			return
		}
		defer guestConn.Close()

		if dstPort == 80 {
			h.proxyInspectedHTTP(guestConn, "", dstIP, dstPort, allowReason)
			return
		}

		var ch1Rec, ch1Tail []byte
		var l7Host string
		var ch1HasEarlyData bool
		inspected := false
		if dstPort == 443 {
			var sni string
			var err error
			ch1Rec, ch1Tail, sni, ch1HasEarlyData, err = readTLSClientHelloSplit(guestConn, maxInspectBytes, inspectReadTimeout, false, false)
			if err != nil {
				h.policy.RecordEvent(NetworkEvent{
					Direction: "egress",
					Protocol:  "tcp",
					Target:    dstIP.String(),
					Port:      dstPort,
					Allowed:   false,
					Reason:    fmt.Sprintf("TLS SNI inspection failed closed: %v", err),
				})
				return
			}
			l7Dec := h.policy.EvaluateDirectIPWithHost(dstIP, sni, "tcp", dstPort)
			if !l7Dec.Allowed {
				h.policy.RecordEvent(NetworkEvent{
					Direction: "egress",
					Protocol:  "tcp",
					Target:    sni,
					Port:      dstPort,
					Allowed:   false,
					Reason:    fmt.Sprintf("direct-IP SNI denied (%s): %s", sni, l7Dec.Reason),
				})
				return
			}
			l7Host = sni
			inspected = true
		}

		dialCtx, dialCancel := context.WithCancel(h.baseCtx)
		defer dialCancel()

		flow := &activeFlow{
			proto:      "tcp",
			inspected:  inspected,
			l7Host:     l7Host,
			dstIP:      dstIP,
			dstPort:    dstPort,
			dialCancel: dialCancel,
			guestConn:  guestConn,
		}
		unreg := h.registerFlow(flow)
		defer unreg()

		if !h.isFlowAllowed(flow) {
			h.policy.RecordEvent(NetworkEvent{
				Direction: "egress",
				Protocol:  "tcp",
				Target:    dstIP.String(),
				Port:      dstPort,
				Allowed:   false,
				Reason:    "revoked by concurrent policy update",
			})
			return
		}

		attemptCtx, cancelAttempt := context.WithTimeout(dialCtx, h.upstreamDialTimeout)
		upstream, err := h.dialCtx(attemptCtx, "tcp", target)
		cancelAttempt()
		if err != nil {
			reason := fmt.Sprintf("dial failed: %v", err)
			if dialCtx.Err() != nil {
				reason = "revoked by concurrent policy update"
			}
			h.policy.RecordEvent(NetworkEvent{
				Direction: "egress",
				Protocol:  "tcp",
				Target:    dstIP.String(),
				Port:      dstPort,
				Allowed:   false,
				Reason:    reason,
			})
			return
		}
		defer upstream.Close()

		if !flow.attachUpstream(upstream, dstIP) || !h.isFlowAllowed(flow) {
			h.policy.RecordEvent(NetworkEvent{
				Direction: "egress",
				Protocol:  "tcp",
				Target:    dstIP.String(),
				Port:      dstPort,
				Allowed:   false,
				Reason:    "revoked by concurrent policy update",
			})
			return
		}

		var guestNext net.Conn = guestConn
		var upstreamNext net.Conn = upstream
		if inspected {
			var inspectReason string
			var splice, allowed bool
			guestNext, upstreamNext, inspectReason, splice, allowed = h.inspectTLSHandshake(guestConn, upstream, ch1Rec, ch1Tail, l7Host, ch1HasEarlyData)
			if !allowed {
				h.policy.RecordEvent(NetworkEvent{
					Direction: "egress",
					Protocol:  "tcp",
					Target:    dstIP.String(),
					Port:      dstPort,
					Allowed:   false,
					Reason:    inspectReason,
				})
				return
			}
			eventReason := allowReason
			if inspectReason != "" {
				eventReason = fmt.Sprintf("%s (%s)", allowReason, inspectReason)
			}
			h.policy.RecordEvent(NetworkEvent{
				Direction: "egress",
				Protocol:  "tcp",
				Target:    dstIP.String(),
				Port:      dstPort,
				Allowed:   true,
				Reason:    eventReason,
			})
			if !splice {
				return
			}
		} else {
			h.policy.RecordEvent(NetworkEvent{
				Direction: "egress",
				Protocol:  "tcp",
				Target:    dstIP.String(),
				Port:      dstPort,
				Allowed:   true,
				Reason:    allowReason,
			})
		}
		spliceBidirectionalWithIdle(guestNext, upstreamNext, h.tcpIdleTimeout)
	}()
}

func (h *EgressHandler) proxyDomainTCP(
	r *tcp.ForwarderRequest,
	domain string,
	port uint16,
	dec Decision,
	releaseLease func(),
	releaseSem func(),
) {
	go func() {
		defer releaseSem()
		defer releaseLease()
		completed := false
		complete := func(reset bool) {
			if !completed {
				completed = true
				r.Complete(reset)
			}
		}
		defer complete(true)

		needsL7 := h.policy.InspectSNI() && (port == 80 || port == 443)

		// Uninspected domain TCP (NetworkPolicy.FULL or non-80/443 ports): resolve
		// and dial upstream BEFORE completing the guest TCP handshake so refused
		// ports return TCP RST instead of a false connect() success.
		if !needsL7 {
			dialCtx, dialCancel := context.WithCancel(h.baseCtx)
			defer dialCancel()

			flow := &activeFlow{
				proto:      "tcp",
				domain:     domain,
				dstPort:    port,
				dialCancel: dialCancel,
			}
			unreg := h.registerFlow(flow)
			defer unreg()

			if !h.isFlowAllowed(flow) {
				h.policy.RecordEvent(NetworkEvent{
					Direction: "egress",
					Protocol:  "tcp",
					Target:    domain,
					Port:      port,
					Allowed:   false,
					Reason:    "revoked by concurrent policy update",
				})
				return
			}

			upstream, resolvedIP, dialReason, err := h.dialDomainSafe(dialCtx, flow, "tcp", domain, port, false, "")
			if err != nil {
				h.policy.RecordEvent(NetworkEvent{
					Direction: "egress",
					Protocol:  "tcp",
					Target:    domain,
					Port:      port,
					Allowed:   false,
					Reason:    dialReason,
				})
				return
			}
			defer upstream.Close()

			if !flow.attachUpstream(upstream, resolvedIP) || !h.isFlowAllowed(flow) {
				h.policy.RecordEvent(NetworkEvent{
					Direction: "egress",
					Protocol:  "tcp",
					Target:    domain,
					Port:      port,
					Allowed:   false,
					Reason:    "revoked by concurrent policy update",
				})
				return
			}

			guestConn, ok := acceptGuestTCP(r, complete)
			if !ok {
				return
			}
			defer guestConn.Close()
			if !flow.attachGuest(guestConn) || !h.isFlowAllowed(flow) {
				h.policy.RecordEvent(NetworkEvent{
					Direction: "egress",
					Protocol:  "tcp",
					Target:    domain,
					Port:      port,
					Allowed:   false,
					Reason:    "revoked by concurrent policy update",
				})
				return
			}

			if dialReason != "" {
				dec.Reason = dialReason
			}
			h.policy.RecordEvent(NetworkEvent{
				Direction: "egress",
				Protocol:  "tcp",
				Target:    domain,
				Port:      port,
				Allowed:   true,
				Reason:    dec.Reason,
			})
			spliceBidirectionalWithIdle(guestConn, upstream, h.tcpIdleTimeout)
			return
		}

		// When inspect_sni is enabled on port 80/443 AND an explicit CIDR allow
		// rule can match before (or on, for a mixed domain+CIDR rule) the matched
		// domain rule without being preceded by a domain deny, resolve candidates
		// first BEFORE completing the guest handshake. If a resolved IP is authorized
		// by that uninspected CIDR allow rule, dial before accepting the guest
		// socket (matching literal-IP behavior). Candidates that require L7
		// inspection still fall through to strict HTTP Host / TLS SNI inspection below.
		if dec.HasUninspectedCIDRAllow {
			if handled := h.tryDialExplicitCIDRDomainTCP(r, complete, domain, port); handled {
				return
			}
		}

		guestConn, ok := acceptGuestTCP(r, complete)
		if !ok {
			return
		}
		defer guestConn.Close()

		// On HTTP port 80 with inspect_sni enabled, inspect EVERY HTTP/1.x request on
		// the connection (blocking keep-alive Host switching, duplicate Host, absolute-form
		// mismatch, HTTP Upgrades, CONNECT tunneling, and HTTP/2 prior-knowledge bypasses).
		if port == 80 {
			h.proxyInspectedHTTP(guestConn, domain, netip.Addr{}, port, dec.Reason)
			return
		}

		var ch1Rec, ch1Tail []byte
		var l7Host string
		var ch1HasEarlyData bool
		inspected := false

		// On HTTPS port 443 with inspect_sni enabled, read the complete TLS ClientHello
		// across TCP segments and TLS handshake records and require exact SNI == domain.
		// Fail closed on missing SNI, non-TLS bytes, truncation, or timeout.
		if port == 443 {
			var sni string
			var err error
			ch1Rec, ch1Tail, sni, ch1HasEarlyData, err = readTLSClientHelloSplit(guestConn, maxInspectBytes, inspectReadTimeout, false, false)
			if err != nil {
				h.policy.RecordEvent(NetworkEvent{
					Direction: "egress",
					Protocol:  "tcp",
					Target:    domain,
					Port:      port,
					Allowed:   false,
					Reason:    fmt.Sprintf("TLS SNI inspection failed closed: %v", err),
				})
				return
			}
			if sni != domain {
				h.policy.RecordEvent(NetworkEvent{
					Direction: "egress",
					Protocol:  "tcp",
					Target:    sni,
					Port:      port,
					Allowed:   false,
					Reason:    fmt.Sprintf("SNI mismatch: client sent %q on synthetic IP bound to %q", sni, domain),
				})
				return
			}
			l7Host = sni
			inspected = true
		}

		dialCtx, dialCancel := context.WithCancel(h.baseCtx)
		defer dialCancel()

		flow := &activeFlow{
			proto:      "tcp",
			domain:     domain,
			inspected:  inspected,
			l7Host:     l7Host,
			dstPort:    port,
			dialCancel: dialCancel,
			guestConn:  guestConn,
		}
		unreg := h.registerFlow(flow)
		defer unreg()

		if !h.isFlowAllowed(flow) {
			h.policy.RecordEvent(NetworkEvent{
				Direction: "egress",
				Protocol:  "tcp",
				Target:    domain,
				Port:      port,
				Allowed:   false,
				Reason:    "revoked by concurrent policy update",
			})
			return
		}

		// Resolve on host (using absolute FQDN) and re-validate candidate IPs against
		// the current policy right before every dial attempt (preventing DNS rebinding
		// and stale dials after policy revocation).
		upstream, resolvedIP, dialReason, err := h.dialDomainSafe(dialCtx, flow, "tcp", domain, port, inspected, l7Host)
		if err != nil {
			h.policy.RecordEvent(NetworkEvent{
				Direction: "egress",
				Protocol:  "tcp",
				Target:    domain,
				Port:      port,
				Allowed:   false,
				Reason:    dialReason,
			})
			return
		}
		defer upstream.Close()

		if !flow.attachUpstream(upstream, resolvedIP) || !h.isFlowAllowed(flow) {
			h.policy.RecordEvent(NetworkEvent{
				Direction: "egress",
				Protocol:  "tcp",
				Target:    domain,
				Port:      port,
				Allowed:   false,
				Reason:    "revoked by concurrent policy update",
			})
			return
		}

		if dialReason != "" {
			dec.Reason = dialReason
		}
		var guestNext net.Conn = guestConn
		var upstreamNext net.Conn = upstream
		if inspected {
			var inspectReason string
			var splice, allowed bool
			guestNext, upstreamNext, inspectReason, splice, allowed = h.inspectTLSHandshake(guestConn, upstream, ch1Rec, ch1Tail, l7Host, ch1HasEarlyData)
			if !allowed {
				h.policy.RecordEvent(NetworkEvent{
					Direction: "egress",
					Protocol:  "tcp",
					Target:    domain,
					Port:      port,
					Allowed:   false,
					Reason:    inspectReason,
				})
				return
			}
			eventReason := dec.Reason
			if inspectReason != "" {
				eventReason = fmt.Sprintf("%s (%s)", dec.Reason, inspectReason)
			}
			h.policy.RecordEvent(NetworkEvent{
				Direction: "egress",
				Protocol:  "tcp",
				Target:    domain,
				Port:      port,
				Allowed:   true,
				Reason:    eventReason,
			})
			if !splice {
				return
			}
		} else {
			h.policy.RecordEvent(NetworkEvent{
				Direction: "egress",
				Protocol:  "tcp",
				Target:    domain,
				Port:      port,
				Allowed:   true,
				Reason:    dec.Reason,
			})
		}
		spliceBidirectionalWithIdle(guestNext, upstreamNext, h.tcpIdleTimeout)
	}()
}

// inspectTLSHandshake forwards the already-validated first ClientHello (ch1Rec)
// to upstream and inspects the server's first handshake record for a TLS 1.3
// HelloRetryRequest (RFC 8446 §4.1.3). On HRR, it forwards the HRR flight to
// the guest, reads and validates ClientHello2 (skipping an optional RFC 8446 §D.4
// ChangeCipherSpec and, when ch1HasEarlyData is true, any RFC 8446 §4.2.10
// 0-RTT application_data records discarded after HRR), requires ClientHello2's
// SNI to match expectedSNI, and rejects any unexpected second HRR before
// returning wrapped connections for transparent splicing.
func (h *EgressHandler) inspectTLSHandshake(
	guestConn net.Conn,
	upstream net.Conn,
	ch1Rec []byte,
	ch1Tail []byte,
	expectedSNI string,
	ch1HasEarlyData bool,
) (guestNext net.Conn, upstreamNext net.Conn, reason string, splice bool, allowed bool) {
	serverTimeout := h.tcpIdleTimeout
	if serverTimeout <= 0 {
		serverTimeout = defaultTLSHandshakeTimeout
	}
	writeAll := func(c net.Conn, data []byte, timeout time.Duration) error {
		if len(data) == 0 {
			return nil
		}
		if timeout > 0 {
			_ = c.SetWriteDeadline(time.Now().Add(timeout))
			defer func() { _ = c.SetWriteDeadline(time.Time{}) }()
		}
		for len(data) > 0 {
			n, err := c.Write(data)
			data = data[n:]
			if err != nil {
				return err
			}
		}
		return nil
	}

	// Watch guestConn for TCP resets while blocked waiting for upstream
	// ServerHello flights. Pipelined guest bytes (e.g. 0-RTT early_data) are
	// buffered up to maxTLSServerInspectBytes and replayed in order, and a
	// guest half-close (io.EOF) stops watching without aborting upstream.
	startGuestResetWatcher := func() func() ([]byte, bool) {
		var stopFlag atomic.Bool
		var guestReset atomic.Bool
		done := make(chan struct{})
		var peeked []byte
		go func() {
			defer close(done)
			var tmp [4096]byte
			for !stopFlag.Load() && len(peeked) < maxTLSServerInspectBytes {
				chunk := min(len(tmp), maxTLSServerInspectBytes-len(peeked))
				n, rerr := guestConn.Read(tmp[:chunk])
				if n > 0 {
					peeked = append(peeked, tmp[:n]...)
				}
				if rerr != nil {
					if stopFlag.Load() || isNetTimeout(rerr) || errors.Is(rerr, io.EOF) {
						return
					}
					guestReset.Store(true)
					_ = upstream.Close()
					return
				}
			}
		}()
		return func() ([]byte, bool) {
			stopFlag.Store(true)
			select {
			case <-done:
			default:
				_ = guestConn.SetReadDeadline(time.Now())
				<-done
				_ = guestConn.SetReadDeadline(time.Time{})
			}
			return peeked, guestReset.Load()
		}
	}

	if err := writeAll(upstream, ch1Rec, serverTimeout); err != nil {
		return nil, nil, fmt.Sprintf("TLS ClientHello1 upstream write failed: %v", err), false, true
	}

	stopWatch1 := startGuestResetWatcher()
	serverFlight, serverTail, isHRR, rerr := readTLSServerFlightForHRR(upstream, maxTLSServerInspectBytes, serverTimeout, false)
	peeked1, reset1 := stopWatch1()
	guestTail1 := concatBytes(ch1Tail, peeked1)

	if isHRR && rerr != nil {
		return nil, nil, fmt.Sprintf("TLS HelloRetryRequest inspection failed closed: %v", rerr), false, false
	}
	if reset1 {
		return nil, nil, "TLS ServerHello inspection aborted: guest connection reset", false, true
	}
	if !isHRR {
		if rerr != nil {
			if len(serverFlight) > 0 {
				_ = writeAll(guestConn, serverFlight, inspectReadTimeout)
			}
			return nil, nil, fmt.Sprintf("TLS ServerHello inspection ended before splice: %v", rerr), false, true
		}
		return wrapPrefixedConn(guestConn, guestTail1), wrapPrefixedConn(upstream, serverFlight), "", true, true
	}

	// Forward the HRR flight to the guest, then inspect ClientHello2 before any
	// byte of ClientHello2 reaches upstream.
	if err := writeAll(guestConn, serverFlight, inspectReadTimeout); err != nil {
		return nil, nil, fmt.Sprintf("TLS HelloRetryRequest forwarding failed: %v", err), false, false
	}

	guestWithTail := wrapPrefixedConn(guestConn, guestTail1)
	ch2Rec, ch2Tail, sni2, _, cerr := readTLSClientHelloSplit(guestWithTail, maxInspectBytes, inspectReadTimeout, true, ch1HasEarlyData)
	if cerr != nil {
		return nil, nil, fmt.Sprintf("TLS HRR ClientHello2 inspection failed closed: %v", cerr), false, false
	}
	if sni2 != expectedSNI {
		return nil, nil, fmt.Sprintf("TLS HRR SNI mismatch: ClientHello2 sent %q, expected %q", sni2, expectedSNI), false, false
	}
	postCH2Tail := extractPrefixedTail(guestWithTail, ch2Tail)

	if err := writeAll(upstream, ch2Rec, serverTimeout); err != nil {
		return nil, nil, fmt.Sprintf("TLS ClientHello2 upstream write failed: %v", err), false, true
	}

	// RFC 8446 §4.1.4 forbids a second HelloRetryRequest; fail closed if seen.
	upstreamWithTail := wrapPrefixedConn(upstream, serverTail)
	stopWatch2 := startGuestResetWatcher()
	server2Flight, _, isHRR2, rerr2 := readTLSServerFlightForHRR(upstreamWithTail, maxTLSServerInspectBytes, serverTimeout, true)
	peeked2, reset2 := stopWatch2()
	if isHRR2 {
		return nil, nil, "unexpected second TLS HelloRetryRequest rejected", false, false
	}
	if reset2 {
		return nil, nil, "TLS post-HRR ServerHello inspection aborted: guest connection reset", false, true
	}
	if rerr2 != nil {
		if len(server2Flight) > 0 {
			_ = writeAll(guestConn, server2Flight, inspectReadTimeout)
		}
		return nil, nil, fmt.Sprintf("TLS post-HRR ServerHello inspection ended before splice: %v", rerr2), false, true
	}
	finalGuestTail := concatBytes(postCH2Tail, peeked2)
	return wrapPrefixedConn(guestConn, finalGuestTail), wrapPrefixedConn(upstreamWithTail, server2Flight), "", true, true
}

func concatBytes(a, b []byte) []byte {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
	out := make([]byte, 0, len(a)+len(b))
	out = append(out, a...)
	out = append(out, b...)
	return out
}

func extractPrefixedTail(c net.Conn, leading []byte) []byte {
	var extra []byte
	if pc, ok := c.(*prefixedConn); ok {
		extra = pc.prefix
		pc.prefix = nil
	}
	return concatBytes(leading, extra)
}

func wrapPrefixedConn(c net.Conn, prefix []byte) net.Conn {
	if len(prefix) == 0 {
		return c
	}
	return &prefixedConn{Conn: c, prefix: prefix}
}

// tryDialExplicitCIDRDomainTCP checks whether domain resolves to a candidate IP
// authorized by an explicit CIDR allow rule (which exempts the flow from L7
// TLS/HTTP inspection) before completing the guest handshake.
// Returns true if the connection has been fully handled (spliced or terminally
// denied/failed), or false if a domain-authorized candidate remains and should
// proceed to guest accept + L7 inspection.
func (h *EgressHandler) tryDialExplicitCIDRDomainTCP(
	r *tcp.ForwarderRequest,
	complete func(bool),
	domain string,
	port uint16,
) bool {
	dialCtx, dialCancel := context.WithCancel(h.baseCtx)
	defer dialCancel()

	flow := &activeFlow{
		proto:      "tcp",
		domain:     domain,
		dstPort:    port,
		dialCancel: dialCancel,
	}
	unreg := h.registerFlow(flow)
	defer unreg()

	if !h.isFlowAllowed(flow) {
		h.policy.RecordEvent(NetworkEvent{
			Direction: "egress",
			Protocol:  "tcp",
			Target:    domain,
			Port:      port,
			Allowed:   false,
			Reason:    "revoked by concurrent policy update",
		})
		return true
	}

	lookupCtx, lookupCancel := context.WithTimeout(dialCtx, 5*time.Second)
	addrs, err := h.resolver.LookupIPAddr(lookupCtx, toFQDN(domain))
	lookupCancel()
	if err != nil {
		reason := fmt.Sprintf("host DNS lookup failed: %v", err)
		if dialCtx.Err() != nil {
			reason = "revoked by concurrent policy update"
		}
		h.policy.RecordEvent(NetworkEvent{
			Direction: "egress",
			Protocol:  "tcp",
			Target:    domain,
			Port:      port,
			Allowed:   false,
			Reason:    reason,
		})
		return true
	}

	resolvedCandidates := make([]dialCandidate, 0, len(addrs))
	resolvedAddrs := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		ip, ok := netip.AddrFromSlice(a.IP)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		zone := ""
		if ip.Is6() {
			zone = a.Zone
		}
		resolvedCandidates = append(resolvedCandidates, dialCandidate{ip: ip, zone: zone})
		resolvedAddrs = append(resolvedAddrs, ip)
	}

	attemptCtx, cancelAttempt := context.WithTimeout(dialCtx, h.upstreamDialTimeout)
	defer cancelAttempt()
	nat64Known := h.ensureNAT64Discovery(attemptCtx, resolvedAddrs)
	if dialCtx.Err() != nil {
		h.policy.RecordEvent(NetworkEvent{
			Direction: "egress",
			Protocol:  "tcp",
			Target:    domain,
			Port:      port,
			Allowed:   false,
			Reason:    "revoked by concurrent policy update",
		})
		return true
	}

	var cidrCandidates []dialCandidate
	hasDomainCandidate := false
	var blockedReason string
	for _, cand := range resolvedCandidates {
		if !nat64Known && needsNAT64Probe(cand.ip) {
			blockedReason = "NAT64 prefix discovery failed (ipv4only.arpa.)"
			continue
		}
		if h.isGuestSubnetCandidate(cand.ip) {
			blockedReason = "resolved IP falls inside reserved guest virtual subnet"
			continue
		}
		candDec := h.policy.EvaluateDomainAndIP(domain, cand.ip, "tcp", port)
		if !candDec.Allowed {
			blockedReason = candDec.Reason
			continue
		}
		if candDec.UninspectedCIDRAllow {
			cidrCandidates = append(cidrCandidates, cand)
		} else {
			hasDomainCandidate = true
		}
	}
	cidrCandidates = interleaveAddressFamilies(cidrCandidates)

	upstream, chosenIP, allowReason, _, revoked, lastDialErr := h.dialCandidatesTCP(
		dialCtx,
		attemptCtx,
		flow,
		cidrCandidates,
		port,
		func(cand dialCandidate) (string, bool) {
			if !h.ensureNAT64Discovery(attemptCtx, []netip.Addr{cand.ip}) && needsNAT64Probe(cand.ip) {
				blockedReason = "NAT64 prefix discovery failed (ipv4only.arpa.)"
				return "", false
			}
			if h.isGuestSubnetCandidate(cand.ip) {
				blockedReason = "resolved IP falls inside reserved guest virtual subnet"
				return "", false
			}
			liveDec := h.policy.EvaluateDomainAndIP(domain, cand.ip, "tcp", port)
			if !liveDec.Allowed || !liveDec.UninspectedCIDRAllow {
				if liveDec.Allowed {
					hasDomainCandidate = true
				} else {
					blockedReason = liveDec.Reason
				}
				return "", false
			}
			return liveDec.Reason, true
		},
	)
	if revoked {
		h.policy.RecordEvent(NetworkEvent{
			Direction: "egress",
			Protocol:  "tcp",
			Target:    domain,
			Port:      port,
			Allowed:   false,
			Reason:    "revoked by concurrent policy update",
		})
		return true
	}
	if upstream != nil {
		cancelAttempt()
		defer upstream.Close()
		if !flow.attachUpstream(upstream, chosenIP) || !h.isFlowAllowed(flow) {
			h.policy.RecordEvent(NetworkEvent{
				Direction: "egress",
				Protocol:  "tcp",
				Target:    domain,
				Port:      port,
				Allowed:   false,
				Reason:    "revoked by concurrent policy update",
			})
			return true
		}
		guestConn, ok := acceptGuestTCP(r, complete)
		if !ok {
			return true
		}
		defer guestConn.Close()
		if !flow.attachGuest(guestConn) || !h.isFlowAllowed(flow) {
			h.policy.RecordEvent(NetworkEvent{
				Direction: "egress",
				Protocol:  "tcp",
				Target:    domain,
				Port:      port,
				Allowed:   false,
				Reason:    "revoked by concurrent policy update",
			})
			return true
		}
		h.policy.RecordEvent(NetworkEvent{
			Direction: "egress",
			Protocol:  "tcp",
			Target:    domain,
			Port:      port,
			Allowed:   true,
			Reason:    allowReason,
		})
		spliceBidirectionalWithIdle(guestConn, upstream, h.tcpIdleTimeout)
		return true
	}

	// If any domain-authorized candidate remains, let the caller inspect TLS/HTTP
	// and dial under strict L7 inspection.
	if hasDomainCandidate {
		return false
	}

	reason := blockedReason
	if lastDialErr != nil {
		reason = fmt.Sprintf("dial failed: %v", lastDialErr)
	} else if reason == "" {
		reason = "no allowed upstream IPs"
	}
	h.policy.RecordEvent(NetworkEvent{
		Direction: "egress",
		Protocol:  "tcp",
		Target:    domain,
		Port:      port,
		Allowed:   false,
		Reason:    reason,
	})
	return true
}

// proxyInspectedHTTP enforces strict per-request HTTP/1.x Host validation across
// persistent (keep-alive) and pipelined connections on port 80, both for fake-IP
// domain flows (expectedDomain != "") and direct-IP flows under domain-deny policies.
func (h *EgressHandler) proxyInspectedHTTP(
	guestConn net.Conn,
	expectedDomain string,
	directIP netip.Addr,
	dstPort uint16,
	allowReason string,
) {
	guestStream := &replayReader{r: guestConn}
	guestBR := bufio.NewReaderSize(guestStream, maxInspectBytes)

	target := expectedDomain
	if target == "" {
		target = directIP.String()
	}

	var resolvedIP netip.Addr
	validateHost := func(host string) bool {
		if expectedDomain != "" {
			if host != expectedDomain {
				h.policy.RecordEvent(NetworkEvent{
					Direction: "egress",
					Protocol:  "tcp",
					Target:    host,
					Port:      dstPort,
					Allowed:   false,
					Reason:    fmt.Sprintf("HTTP Host mismatch: client sent %q on synthetic IP bound to %q", host, expectedDomain),
				})
				return false
			}
			// Re-verify policy on both initial and keep-alive requests (honoring
			// earlier CIDR allow rules once resolvedIP is known, or before dial).
			if resolvedIP.IsValid() {
				dec := h.policy.EvaluateDomainAndIP(expectedDomain, resolvedIP, "tcp", dstPort)
				if !dec.Allowed {
					h.policy.RecordEvent(NetworkEvent{
						Direction: "egress",
						Protocol:  "tcp",
						Target:    expectedDomain,
						Port:      dstPort,
						Allowed:   false,
						Reason:    dec.Reason,
					})
					return false
				}
				return true
			}
			dec := h.policy.EvaluateDomain(expectedDomain, "tcp", dstPort)
			if !dec.Allowed && !dec.HasEarlierCIDRAllow {
				h.policy.RecordEvent(NetworkEvent{
					Direction: "egress",
					Protocol:  "tcp",
					Target:    expectedDomain,
					Port:      dstPort,
					Allowed:   false,
					Reason:    dec.Reason,
				})
				return false
			}
			return true
		}
		l7Dec := h.policy.EvaluateDirectIPWithHost(directIP, host, "tcp", dstPort)
		if !l7Dec.Allowed {
			h.policy.RecordEvent(NetworkEvent{
				Direction: "egress",
				Protocol:  "tcp",
				Target:    host,
				Port:      dstPort,
				Allowed:   false,
				Reason:    fmt.Sprintf("HTTP Host denied (%s): %s", host, l7Dec.Reason),
			})
			return false
		}
		return true
	}

	// Read and validate Request #1 BEFORE dialing upstream.
	rawHdr, firstHost, firstAuthority, err := readHTTPRequestHeaderBlockWithAuthority(guestConn, guestBR, maxInspectBytes, inspectReadTimeout)
	if err != nil {
		if !errors.Is(err, io.EOF) {
			h.policy.RecordEvent(NetworkEvent{
				Direction: "egress",
				Protocol:  "tcp",
				Target:    target,
				Port:      dstPort,
				Allowed:   false,
				Reason:    fmt.Sprintf("HTTP Host inspection failed closed: %v", err),
			})
		}
		return
	}
	if !validateHost(firstHost) {
		return
	}

	dialCtx, dialCancel := context.WithCancel(h.baseCtx)
	defer dialCancel()

	flow := &activeFlow{
		proto:      "tcp",
		domain:     expectedDomain,
		inspected:  true,
		l7Host:     firstHost,
		dstIP:      directIP,
		dstPort:    dstPort,
		dialCancel: dialCancel,
		guestConn:  guestConn,
	}
	unreg := h.registerFlow(flow)
	defer unreg()

	if !h.isFlowAllowed(flow) {
		h.policy.RecordEvent(NetworkEvent{
			Direction: "egress",
			Protocol:  "tcp",
			Target:    target,
			Port:      dstPort,
			Allowed:   false,
			Reason:    "revoked by concurrent policy update",
		})
		return
	}

	var upstream net.Conn
	if expectedDomain != "" {
		var dialReason string
		upstream, resolvedIP, dialReason, err = h.dialDomainSafe(dialCtx, flow, "tcp", expectedDomain, dstPort, true, firstHost)
		if err != nil {
			h.policy.RecordEvent(NetworkEvent{
				Direction: "egress",
				Protocol:  "tcp",
				Target:    expectedDomain,
				Port:      dstPort,
				Allowed:   false,
				Reason:    dialReason,
			})
			return
		}
		if dialReason != "" {
			allowReason = dialReason
		}
	} else {
		resolvedIP = directIP
		dialTarget := net.JoinHostPort(directIP.String(), strconv.Itoa(int(dstPort)))
		attemptCtx, cancelAttempt := context.WithTimeout(dialCtx, h.upstreamDialTimeout)
		upstream, err = h.dialCtx(attemptCtx, "tcp", dialTarget)
		cancelAttempt()
		if err != nil {
			reason := fmt.Sprintf("dial failed: %v", err)
			if dialCtx.Err() != nil {
				reason = "revoked by concurrent policy update"
			}
			h.policy.RecordEvent(NetworkEvent{
				Direction: "egress",
				Protocol:  "tcp",
				Target:    directIP.String(),
				Port:      dstPort,
				Allowed:   false,
				Reason:    reason,
			})
			return
		}
	}
	defer upstream.Close()

	if !flow.attachUpstream(upstream, resolvedIP) || !h.isFlowAllowed(flow) {
		h.policy.RecordEvent(NetworkEvent{
			Direction: "egress",
			Protocol:  "tcp",
			Target:    target,
			Port:      dstPort,
			Allowed:   false,
			Reason:    "revoked by concurrent policy update",
		})
		return
	}

	h.policy.RecordEvent(NetworkEvent{
		Direction: "egress",
		Protocol:  "tcp",
		Target:    target,
		Port:      dstPort,
		Allowed:   true,
		Reason:    allowReason,
	})

	upstreamStream := &replayReader{r: upstream}
	upstreamBR := bufio.NewReaderSize(upstreamStream, maxHTTPResponseHeaderBytes)

	readBoundedResp := func(req *http.Request) ([]byte, *http.Response, error) {
		rawRespHdr, err := ReadHTTPResponseHeaderBlock(upstream, upstreamBR, maxHTTPResponseHeaderBytes, 0)
		if err != nil {
			return nil, nil, err
		}
		pushBackToReader(upstreamStream, upstreamBR, rawRespHdr)
		resp, err := http.ReadResponse(upstreamBR, req)
		if err != nil {
			return nil, nil, err
		}
		// Reject invalid status codes (< 100 or > 599 per RFC 9110 §15) before
		// dispatch so the reader and consumer goroutines never disagree on
		// interim vs final classification (Go's http.ReadResponse accepts e.g.
		// "099" and "600").
		if resp.StatusCode < 100 || resp.StatusCode > 599 {
			_ = upstream.Close()
			_ = resp.Body.Close()
			return nil, nil, fmt.Errorf("invalid upstream HTTP status code %d", resp.StatusCode)
		}
		return rawRespHdr, resp, nil
	}

	curHdr := rawHdr
	curHost := firstHost
	curAuthority := firstAuthority

	for {
		// Push the validated header block back onto the persistent guestStream so
		// http.ReadRequest reads headers + body from the single guestBR without
		// discarding any pipelined bytes belonging to a subsequent request.
		pushBackToReader(guestStream, guestBR, curHdr)
		req, err := http.ReadRequest(guestBR)
		if err != nil {
			return
		}

		// Defense-in-depth: confirm net/http.ReadRequest agrees with our strict
		// ASCII authority check, then pin req.Host (and req.URL.Host if present)
		// to the exact validated ASCII authority so both req.Write and
		// writeCanonicalHTTPRequestHeaders serialize the authorized host verbatim.
		parsedReqHost, _, hostErr := parseAuthorityHost(req.Host)
		if hostErr != nil || parsedReqHost != curHost {
			h.policy.RecordEvent(NetworkEvent{
				Direction: "egress",
				Protocol:  "tcp",
				Target:    target,
				Port:      dstPort,
				Allowed:   false,
				Reason:    "HTTP Host canonicalization mismatch",
			})
			return
		}
		req.Host = curAuthority
		if req.URL != nil && req.URL.Host != "" {
			parsedURLHost, canonURLAuth, urlHostErr := parseAuthorityHost(req.URL.Host)
			if urlHostErr != nil || parsedURLHost != curHost {
				h.policy.RecordEvent(NetworkEvent{
					Direction: "egress",
					Protocol:  "tcp",
					Target:    target,
					Port:      dstPort,
					Allowed:   false,
					Reason:    "HTTP target host canonicalization mismatch",
				})
				return
			}
			req.URL.Host = canonURLAuth
			if req.URL.Scheme != "" {
				req.Host = canonURLAuth
			}
		}

		// Reject HTTP protocol upgrades (such as h2c) under inspect_sni so
		// upgraded multiplexed streams cannot bypass per-request Host checks.
		// Do not call req.Body.Close() on terminal abort paths: Go's net/http
		// drains unread body bytes on persistent connections, which can hang
		// waiting for a client that never sends a body.
		if req.Header.Get("Upgrade") != "" {
			h.policy.RecordEvent(NetworkEvent{
				Direction: "egress",
				Protocol:  "tcp",
				Target:    target,
				Port:      dstPort,
				Allowed:   false,
				Reason:    "HTTP Upgrade rejected while inspect_sni is enabled",
			})
			return
		}

		// Preserve omitted User-Agent rather than injecting Go-http-client/1.1.
		if _, hasUA := req.Header["User-Agent"]; !hasUA {
			req.Header["User-Agent"] = nil
		}

		expectContinue := req.ProtoAtLeast(1, 1) &&
			hasExpect100Continue(req.Header) &&
			(req.ContentLength > 0 || len(req.TransferEncoding) > 0)

		uploadDone := make(chan error, 1)
		bodyStarted := false
		uploadFinished := false
		var uploadErr error
		var uploadCanceled atomic.Bool
		var uploadTimedOut atomic.Bool
		var expectTimer *time.Timer
		var expectCh <-chan time.Time
		sentContinue := false

		// Enforce rolling idle deadlines on both request-body reads from the
		// guest and upstream writes so a stalled upload cannot pin the TCP flow
		// slot indefinitely without capping healthy streaming uploads.
		if req.Body != nil && req.Body != http.NoBody && h.requestBodyIdleTimeout > 0 {
			req.Body = &idleDeadlineBody{
				ReadCloser: req.Body,
				conn:       guestConn,
				timeout:    h.requestBodyIdleTimeout,
				canceled:   &uploadCanceled,
				timedOut:   &uploadTimedOut,
			}
		}
		upWriter := io.Writer(upstream)
		if h.requestBodyIdleTimeout > 0 {
			upWriter = &idleDeadlineWriter{
				conn:     upstream,
				timeout:  h.requestBodyIdleTimeout,
				timedOut: &uploadTimedOut,
			}
		}

		if expectContinue {
			// Serialize canonical Go-parsed request headers (never replaying raw
			// client bytes) so upstream framing always matches writeHTTPRequestBody.
			if err := writeCanonicalHTTPRequestHeaders(upWriter, req); err != nil {
				return
			}
			_ = upstream.SetWriteDeadline(time.Time{})
			expectTimer = time.NewTimer(h.expectContinueTimeout)
			expectCh = expectTimer.C
		} else {
			bodyStarted = true
			go func() {
				var err error
				if req.ProtoMajor == 1 && req.ProtoMinor == 0 && len(req.TransferEncoding) == 0 {
					// Preserve HTTP/1.0 on the wire (http.Request.Write unconditionally
					// upgrades requests to HTTP/1.1, which can elicit chunked replies).
					err = writeCanonicalHTTPRequest(upWriter, req)
				} else {
					err = req.Write(upWriter)
				}
				_ = guestConn.SetReadDeadline(time.Time{})
				_ = upstream.SetWriteDeadline(time.Time{})
				uploadDone <- err
			}()
		}

		// Read upstream responses concurrently with the request upload so:
		//  - early final rejections (e.g. 413) on ordinary uploads are delivered
		//    even if the origin closes before consuming the request body, and
		//  - late 100 Continue responses arriving after expectContinueTimeout are
		//    handled without deadlocking or duplicating 100 Continue to the client.
		type respMsg struct {
			rawHdr []byte
			resp   *http.Response
			err    error
		}
		respCh := make(chan respMsg)
		nextRespCh := make(chan struct{})
		readerDone := make(chan struct{})
		nextRespClosed := false

		go func() {
			defer close(readerDone)
			for {
				rawHdr, r, rerr := readBoundedResp(req)
				select {
				case respCh <- respMsg{rawHdr: rawHdr, resp: r, err: rerr}:
				case <-nextRespCh:
					if r != nil {
						_ = upstream.Close()
						_ = r.Body.Close()
					}
					return
				}
				if rerr != nil || !isInterimHTTPStatus(r.StatusCode) {
					return
				}
				if _, ok := <-nextRespCh; !ok {
					return
				}
			}
		}()

		var respTimer *time.Timer
		var respTimeoutCh <-chan time.Time

		var guestAborted atomic.Bool
		var stopPeek atomic.Bool
		var peekDone chan struct{}
		guestAbortCh := make(chan struct{}, 1)
		watcherDegradedCh := make(chan struct{}, 1)

		// When no request upload is reading guestBR, watch for immediate guest TCP
		// resets (RST) both while waiting for the first final response headers and
		// while streaming the response body, without treating a legitimate half-close
		// (FIN/EOF) or pipelined next request as a disconnect.
		//
		// Always peek past any already-buffered pipelined request bytes
		// (guestBR.Buffered()+1) so Peek blocks on guestConn.Read instead of
		// returning immediately from buffered data. If guestBR fills up with
		// pipelined bytes (leaving no room to probe guestConn without consuming the
		// stream), signal watcherDegradedCh so the header wait arms a bounded timer.
		startGuestResetWatcher := func() {
			if peekDone != nil {
				return
			}
			peekDone = make(chan struct{})
			go func() {
				defer close(peekDone)
				for !stopPeek.Load() {
					want := guestBR.Buffered() + 1
					if want > guestBR.Size() {
						select {
						case watcherDegradedCh <- struct{}{}:
						default:
						}
						return
					}
					_, perr := guestBR.Peek(want)
					if perr == nil {
						continue
					}
					if stopPeek.Load() || isNetTimeout(perr) {
						return
					}
					if errors.Is(perr, io.EOF) || errors.Is(perr, bufio.ErrBufferFull) {
						select {
						case watcherDegradedCh <- struct{}{}:
						default:
						}
						return
					}
					guestAborted.Store(true)
					_ = upstream.Close()
					select {
					case guestAbortCh <- struct{}{}:
					default:
					}
					return
				}
			}()
		}
		stopGuestResetWatcher := func() {
			if peekDone == nil {
				return
			}
			stopPeek.Store(true)
			_ = guestConn.SetReadDeadline(time.Now())
			<-peekDone
			_ = guestConn.SetReadDeadline(time.Time{})
			peekDone = nil
		}

		abortConn := func() {
			if expectTimer != nil {
				expectTimer.Stop()
			}
			if respTimer != nil {
				respTimer.Stop()
			}
			stopPeek.Store(true)
			uploadCanceled.Store(true)
			_ = upstream.Close()
			_ = guestConn.Close()
			if !nextRespClosed {
				close(nextRespCh)
				nextRespClosed = true
			}
			<-readerDone
			if bodyStarted && !uploadFinished {
				<-uploadDone
				uploadFinished = true
			}
			if peekDone != nil {
				<-peekDone
				peekDone = nil
			}
		}

		var uploadCh <-chan error
		if bodyStarted {
			uploadCh = uploadDone
		}
		interimCount := 0
		var finalResp *http.Response

		for finalResp == nil {
			select {
			case uerr := <-uploadCh:
				uploadFinished = true
				uploadErr = uerr
				uploadCh = nil
				if uploadTimedOut.Load() || (uerr != nil && isNetTimeout(uerr)) {
					// Stalled guest upload or stalled upstream write: abort
					// immediately to reclaim both sockets and the TCP flow slot.
					abortConn()
					return
				}
				// Start watching for a guest TCP reset immediately once the upload
				// goroutine is done with guestBR so an abandoned request waiting on
				// a silent origin (with default zero header timeout) does not hold
				// its upstream socket and TCP flow slot indefinitely.
				startGuestResetWatcher()
				if uerr != nil {
					// Truncated or failed request body (e.g. guest half-closed before
					// completing Content-Length, or malformed chunked framing). Signal
					// write-side EOF to the origin so it does not wait indefinitely for
					// remaining body bytes, and bound the wait for any early final error
					// response (e.g. 400/413) even when HTTPResponseHeaderTimeout is zero.
					if cw, ok := upstream.(interface{ CloseWrite() error }); ok {
						_ = cw.CloseWrite()
					}
					grace := defaultHTTPTruncatedUploadGrace
					if h.httpResponseHeaderTimeout > 0 && h.httpResponseHeaderTimeout < grace {
						grace = h.httpResponseHeaderTimeout
					}
					respTimer = time.NewTimer(grace)
					respTimeoutCh = respTimer.C
				} else if h.httpResponseHeaderTimeout > 0 {
					// Optionally bound how long the origin may remain silent after a
					// healthy upload completes when HTTPResponseHeaderTimeout is set.
					respTimer = time.NewTimer(h.httpResponseHeaderTimeout)
					respTimeoutCh = respTimer.C
				}
			case <-guestAbortCh:
				abortConn()
				return
			case <-watcherDegradedCh:
				watcherDegradedCh = nil
				if respTimer == nil {
					fallback := h.responseBodyIdleTimeout
					if fallback <= 0 {
						fallback = httpKeepAliveTimeout
					}
					respTimer = time.NewTimer(fallback)
					respTimeoutCh = respTimer.C
				}
			case <-respTimeoutCh:
				abortConn()
				return
			case <-expectCh:
				expectCh = nil
				if !sentContinue {
					// Unblock a guest waiting for 100 Continue when the origin is
					// slow or ignores Expect: 100-continue; suppress any late real
					// 100 Continue subsequently returned by the origin.
					if werr := h.writeBoundedToGuest(guestConn, []byte("HTTP/1.1 100 Continue\r\n\r\n")); werr != nil {
						abortConn()
						return
					}
					sentContinue = true
				}
				if !bodyStarted {
					bodyStarted = true
					uploadCh = uploadDone
					go func() {
						err := writeHTTPRequestBody(upWriter, req)
						_ = guestConn.SetReadDeadline(time.Time{})
						_ = upstream.SetWriteDeadline(time.Time{})
						uploadDone <- err
					}()
				}
			case msg := <-respCh:
				if msg.err != nil {
					abortConn()
					return
				}
				r := msg.resp
				if r.StatusCode == http.StatusSwitchingProtocols {
					h.policy.RecordEvent(NetworkEvent{
						Direction: "egress",
						Protocol:  "tcp",
						Target:    target,
						Port:      dstPort,
						Allowed:   false,
						Reason:    "upstream 101 Switching Protocols rejected while inspect_sni is enabled",
					})
					abortConn()
					_ = r.Body.Close()
					return
				}
				if isInterimHTTPStatus(r.StatusCode) {
					interimCount++
					if interimCount > maxHTTPInterimResponses {
						abortConn()
						_ = r.Body.Close()
						return
					}
					// RFC 9110 §15.2 prohibits sending 1xx informational responses to
					// HTTP/1.0 clients; consume them and wait for the final response.
					isDuplicateContinue := r.StatusCode == http.StatusContinue && sentContinue
					if req.ProtoAtLeast(1, 1) && !isDuplicateContinue {
						if werr := h.writeBoundedToGuest(guestConn, msg.rawHdr); werr != nil {
							abortConn()
							_ = r.Body.Close()
							return
						}
						if r.StatusCode == http.StatusContinue {
							sentContinue = true
						}
					}
					_ = r.Body.Close()
					if r.StatusCode == http.StatusContinue {
						if expectTimer != nil {
							expectTimer.Stop()
							expectCh = nil
						}
						if !bodyStarted {
							bodyStarted = true
							uploadCh = uploadDone
							go func() {
								err := writeHTTPRequestBody(upWriter, req)
								_ = guestConn.SetReadDeadline(time.Time{})
								_ = upstream.SetWriteDeadline(time.Time{})
								uploadDone <- err
							}()
						}
					}
					nextRespCh <- struct{}{}
					continue
				}
				if expectTimer != nil {
					expectTimer.Stop()
					expectCh = nil
				}
				if respTimer != nil {
					respTimer.Stop()
					respTimeoutCh = nil
				}
				finalResp = r
			}
		}

		<-readerDone
		if bodyStarted && !uploadFinished {
			select {
			case uploadErr = <-uploadDone:
				uploadFinished = true
			default:
			}
		}
		// Protect against both abandoned streaming clients and origins that stall
		// mid-body after headers:
		//  1. abortOnWriteErrWriter closes upstream immediately on downstream write failure.
		//  2. idleDeadlineBody enforces a rolling read idle timeout on upstream body reads
		//     so a stalled origin cannot hold the socket and TCP flow slot indefinitely
		//     (including when the guest closed cleanly with TCP FIN).
		//  3. When no request upload is reading guestBR, a Peek(1) watcher detects immediate
		//     guest TCP resets (RST) while preserving half-closed (FIN/EOF) and pipelined clients.
		if finalResp.Body != nil && finalResp.Body != http.NoBody && h.responseBodyIdleTimeout > 0 {
			finalResp.Body = &idleDeadlineBody{
				ReadCloser: finalResp.Body,
				conn:       upstream,
				timeout:    h.responseBodyIdleTimeout,
			}
		}
		if uploadFinished {
			startGuestResetWatcher()
		}

		if req.ProtoMajor == 1 && req.ProtoMinor == 0 && len(finalResp.TransferEncoding) > 0 {
			// HTTP/1.0 clients do not support Transfer-Encoding: chunked (RFC 9112 §6.1).
			// Go's http.ReadResponse has already decoded finalResp.Body, so clearing
			// TransferEncoding and switching to close-delimited HTTP/1.0 delivers raw
			// decoded bytes without raw chunk framing.
			finalResp.TransferEncoding = nil
			finalResp.Header.Del("Transfer-Encoding")
			finalResp.Trailer = nil
			finalResp.Header.Del("Trailer")
			finalResp.Header.Del("Connection")
			finalResp.ContentLength = -1
			finalResp.Close = true
			finalResp.Proto = "HTTP/1.0"
			finalResp.ProtoMajor = 1
			finalResp.ProtoMinor = 0
		}

		downstreamErr := false
		var guestWriter io.Writer = guestConn
		if h.responseBodyIdleTimeout > 0 {
			guestWriter = &idleDeadlineWriter{
				conn:    guestConn,
				timeout: h.responseBodyIdleTimeout,
			}
		}
		dstWriter := &abortOnWriteErrWriter{
			w: guestWriter,
			onError: func() {
				downstreamErr = true
				_ = upstream.Close()
			},
		}
		writeErr := finalResp.Write(dstWriter)
		_ = guestConn.SetWriteDeadline(time.Time{})
		_ = upstream.SetReadDeadline(time.Time{})
		stopGuestResetWatcher()
		if writeErr != nil || downstreamErr || guestAborted.Load() {
			_ = upstream.Close()
		}
		_ = finalResp.Body.Close()

		wantClose := writeErr != nil ||
			downstreamErr ||
			guestAborted.Load() ||
			req.Close ||
			finalResp.Close ||
			strings.EqualFold(req.Header.Get("Connection"), "close") ||
			!bodyStarted ||
			(uploadFinished && uploadErr != nil)

		if bodyStarted && !uploadFinished {
			if !wantClose && finalResp.StatusCode < 400 {
				grace := time.NewTimer(50 * time.Millisecond)
				select {
				case uploadErr = <-uploadDone:
					uploadFinished = true
				case <-grace.C:
					wantClose = true
				}
				grace.Stop()
			} else {
				wantClose = true
			}
		}
		if uploadFinished && uploadErr != nil {
			wantClose = true
		}

		if wantClose {
			if writeErr == nil && !guestAborted.Load() {
				if cw, ok := guestConn.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
				}
			}
			if bodyStarted && !uploadFinished {
				// Cancel any stalled upload without draining unread guest bytes.
				uploadCanceled.Store(true)
				_ = guestConn.SetReadDeadline(time.Now())
				_ = upstream.Close()
				<-uploadDone
				uploadFinished = true
			}
			return
		}

		// Upload completed cleanly (body already at EOF) and keep-alive is safe.
		_ = req.Body.Close()

		// Keep-alive / pipelining: read and validate the next request on this
		// connection before forwarding a single byte to upstream.
		nextHdr, nextHost, nextAuthority, err := readHTTPRequestHeaderBlockWithAuthority(guestConn, guestBR, maxInspectBytes, httpKeepAliveTimeout)
		if err != nil {
			if !errors.Is(err, io.EOF) {
				h.policy.RecordEvent(NetworkEvent{
					Direction: "egress",
					Protocol:  "tcp",
					Target:    target,
					Port:      dstPort,
					Allowed:   false,
					Reason:    fmt.Sprintf("HTTP keep-alive Host inspection failed closed: %v", err),
				})
			}
			return
		}
		if !validateHost(nextHost) {
			return
		}
		flow.setL7Host(nextHost)
		if !h.isFlowAllowed(flow) {
			return
		}
		curHdr = nextHdr
		curHost = nextHost
		curAuthority = nextAuthority
	}
}

func isInterimHTTPStatus(code int) bool {
	return code >= 100 && code < 200 && code != http.StatusSwitchingProtocols
}

func isNetTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

type idleDeadlineBody struct {
	io.ReadCloser
	conn     net.Conn
	timeout  time.Duration
	canceled *atomic.Bool
	timedOut *atomic.Bool
}

func (b *idleDeadlineBody) Read(p []byte) (int, error) {
	if b.canceled != nil && b.canceled.Load() {
		return 0, net.ErrClosed
	}
	if b.timeout > 0 {
		_ = b.conn.SetReadDeadline(time.Now().Add(b.timeout))
	}
	if b.canceled != nil && b.canceled.Load() {
		_ = b.conn.SetReadDeadline(time.Now())
		return 0, net.ErrClosed
	}
	n, err := b.ReadCloser.Read(p)
	if err != nil && isNetTimeout(err) && b.timedOut != nil {
		b.timedOut.Store(true)
	}
	return n, err
}

func (b *idleDeadlineBody) Close() error {
	// Skip draining unread request-body bytes inside net/http's (*body).Close()
	// when the upload already timed out or was canceled.
	if (b.canceled != nil && b.canceled.Load()) || (b.timedOut != nil && b.timedOut.Load()) {
		return nil
	}
	return b.ReadCloser.Close()
}

type idleDeadlineWriter struct {
	conn     net.Conn
	timeout  time.Duration
	timedOut *atomic.Bool
}

func (w *idleDeadlineWriter) Write(p []byte) (int, error) {
	if w.timeout > 0 {
		_ = w.conn.SetWriteDeadline(time.Now().Add(w.timeout))
	}
	n, err := w.conn.Write(p)
	if err != nil && isNetTimeout(err) && w.timedOut != nil {
		w.timedOut.Store(true)
	}
	return n, err
}

type abortOnWriteErrWriter struct {
	w       io.Writer
	onError func()
	once    sync.Once
}

func (a *abortOnWriteErrWriter) Write(p []byte) (int, error) {
	n, err := a.w.Write(p)
	if err != nil {
		a.once.Do(a.onError)
	}
	return n, err
}

func hasExpect100Continue(h http.Header) bool {
	for _, v := range h.Values("Expect") {
		if strings.EqualFold(strings.TrimSpace(v), "100-continue") {
			return true
		}
	}
	return false
}

func writeCanonicalHTTPRequest(w io.Writer, req *http.Request) error {
	if err := writeCanonicalHTTPRequestHeaders(w, req); err != nil {
		return err
	}
	return writeHTTPRequestBody(w, req)
}

func writeCanonicalHTTPRequestHeaders(w io.Writer, req *http.Request) error {
	var buf bytes.Buffer
	reqURI := ""
	if req.RequestURI == "*" {
		reqURI = "*"
	} else if req.URL != nil {
		reqURI = req.URL.RequestURI()
	}
	if reqURI == "" {
		reqURI = "/"
	}
	fmt.Fprintf(&buf, "%s %s HTTP/%d.%d\r\n", req.Method, reqURI, req.ProtoMajor, req.ProtoMinor)
	host := req.Host
	if host == "" && req.URL != nil {
		host = req.URL.Host
	}
	if host != "" {
		fmt.Fprintf(&buf, "Host: %s\r\n", host)
	}
	if len(req.TransferEncoding) > 0 && strings.EqualFold(req.TransferEncoding[0], "chunked") {
		buf.WriteString("Transfer-Encoding: chunked\r\n")
		if len(req.Trailer) > 0 {
			trailerKeys := make([]string, 0, len(req.Trailer))
			for k := range req.Trailer {
				trailerKeys = append(trailerKeys, k)
			}
			slices.Sort(trailerKeys)
			fmt.Fprintf(&buf, "Trailer: %s\r\n", strings.Join(trailerKeys, ", "))
		}
	} else if req.ContentLength > 0 || (req.ContentLength == 0 && len(req.Header["Content-Length"]) > 0) {
		fmt.Fprintf(&buf, "Content-Length: %d\r\n", req.ContentLength)
	}
	exclude := map[string]bool{
		"Host":              true,
		"Transfer-Encoding": true,
		"Content-Length":    true,
		"Trailer":           true,
	}
	if err := req.Header.WriteSubset(&buf, exclude); err != nil {
		return err
	}
	buf.WriteString("\r\n")
	_, err := w.Write(buf.Bytes())
	return err
}

func writeHTTPRequestBody(w io.Writer, req *http.Request) error {
	if len(req.TransferEncoding) > 0 && strings.EqualFold(req.TransferEncoding[0], "chunked") {
		cw := httputil.NewChunkedWriter(w)
		if _, err := io.Copy(cw, req.Body); err != nil {
			return err
		}
		if err := cw.Close(); err != nil {
			return err
		}
		if len(req.Trailer) > 0 {
			if err := req.Trailer.Write(w); err != nil {
				return err
			}
		}
		_, err := io.WriteString(w, "\r\n")
		return err
	}
	if req.ContentLength > 0 {
		_, err := io.CopyN(w, req.Body, req.ContentLength)
		return err
	}
	return nil
}

// handleUDPPacket gates guest-originated UDP packets before udp.Forwarder
// clones pkt, so UDP flow-limit overflow is dropped silently without leaking
// packet references or emitting ICMP Port Unreachable (ECONNREFUSED).
func (h *EgressHandler) handleUDPPacket(
	udpFwd *udp.Forwarder,
	id stack.TransportEndpointID,
	pkt *stack.PacketBuffer,
) bool {
	dstIP, ok := tcpipAddrToNetip(id.LocalAddress)
	if !ok {
		return false
	}
	// Fail closed for destinations in the guest virtual subnet (including
	// gateway 10.0.2.2 and IPv6 transition/NAT64 encodings) so traffic never
	// leaks onto the host's real network even under NetworkPolicy.FULL.
	// (DNS on 10.0.2.3:53 is handled by the dedicated DNS listener first.)
	if h.isGuestSubnetCandidate(dstIP) {
		h.policy.RecordEvent(NetworkEvent{
			Direction: "egress",
			Protocol:  "udp",
			Target:    dstIP.String(),
			Port:      id.LocalPort,
			Allowed:   false,
			Reason:    "guest virtual subnet destination is not a registered forward",
		})
		return false
	}
	select {
	case h.udpSem <- struct{}{}:
	default:
		h.policy.RecordEvent(NetworkEvent{
			Direction: "egress",
			Protocol:  "udp",
			Target:    dstIP.String(),
			Port:      id.LocalPort,
			Allowed:   false,
			Reason:    "egress UDP flow limit reached",
		})
		return true
	}
	return udpFwd.HandlePacket(id, pkt)
}

func (h *EgressHandler) handleUDPWithAcquiredSlot(r *udp.ForwarderRequest) bool {
	releaseSem := func() { <-h.udpSem }
	id := r.ID()
	dstIP, ok := tcpipAddrToNetip(id.LocalAddress)
	if !ok {
		releaseSem()
		return false
	}
	dstPort := id.LocalPort

	var domain string
	var targetAddr string
	var reason string
	var releaseLease func()

	if IsFakeIP(dstIP) {
		var found bool
		domain, releaseLease, found = h.fakeIPs.Acquire(dstIP)
		if !found {
			releaseSem()
			h.policy.RecordEvent(NetworkEvent{
				Direction: "egress",
				Protocol:  "udp",
				Target:    dstIP.String(),
				Port:      dstPort,
				Allowed:   false,
				Reason:    "unknown synthetic IP",
			})
			return false
		}
		dec := h.policy.EvaluateDomain(domain, "udp", dstPort)
		if !dec.Allowed && !dec.HasEarlierCIDRAllow {
			releaseLease()
			releaseSem()
			h.policy.RecordEvent(NetworkEvent{
				Direction: "egress",
				Protocol:  "udp",
				Target:    domain,
				Port:      dstPort,
				Allowed:   false,
				Reason:    dec.Reason,
			})
			return false
		}
		// QUIC (UDP/443) and UDP/80 cannot be SNI/Host-inspected without QUIC Initial
		// decryption; deny them when inspect_sni is enabled unless an explicit CIDR
		// allow rule without a preceding domain deny permits the resolved candidate IP.
		if h.policy.InspectSNI() && (dstPort == 443 || dstPort == 80) && !dec.HasUninspectedCIDRAllow {
			releaseLease()
			releaseSem()
			h.policy.RecordEvent(NetworkEvent{
				Direction: "egress",
				Protocol:  "udp",
				Target:    domain,
				Port:      dstPort,
				Allowed:   false,
				Reason:    "UDP/QUIC on port 80/443 denied while inspect_sni is enabled (use TCP)",
			})
			return false
		}
		reason = dec.Reason
	} else {
		dec := h.policy.EvaluateIP(dstIP, "udp", dstPort)
		if !dec.Allowed {
			releaseSem()
			h.policy.RecordEvent(NetworkEvent{
				Direction: "egress",
				Protocol:  "udp",
				Target:    dstIP.String(),
				Port:      dstPort,
				Allowed:   false,
				Reason:    dec.Reason,
			})
			return false
		}
		if h.policy.HasPrecedingDomainDeny("udp", dstPort, dec.RuleIndex) {
			releaseSem()
			h.policy.RecordEvent(NetworkEvent{
				Direction: "egress",
				Protocol:  "udp",
				Target:    dstIP.String(),
				Port:      dstPort,
				Allowed:   false,
				Reason:    "direct-IP UDP blocked while preceding domain deny rules apply (add an earlier explicit CIDR allow rule)",
			})
			return false
		}
		targetAddr = net.JoinHostPort(dstIP.String(), strconv.Itoa(int(dstPort)))
		reason = dec.Reason
	}

	var wq waiter.Queue
	ep, tcpErr := r.CreateEndpoint(&wq)
	if tcpErr != nil {
		if releaseLease != nil {
			releaseLease()
		}
		releaseSem()
		return false
	}
	guestConn := gonet.NewUDPConn(&wq, ep)

	go func() {
		defer releaseSem()
		if releaseLease != nil {
			defer releaseLease()
		}
		defer guestConn.Close()

		dialCtx, dialCancel := context.WithCancel(h.baseCtx)
		defer dialCancel()

		var initialIP netip.Addr
		if domain == "" {
			initialIP = dstIP
		}
		flow := &activeFlow{
			proto:      "udp",
			domain:     domain,
			dstIP:      initialIP,
			dstPort:    dstPort,
			dialCancel: dialCancel,
			guestConn:  guestConn,
		}
		unreg := h.registerFlow(flow)
		defer unreg()

		target := domain
		if target == "" {
			target = dstIP.String()
		}

		if !h.isFlowAllowed(flow) {
			h.policy.RecordEvent(NetworkEvent{
				Direction: "egress",
				Protocol:  "udp",
				Target:    target,
				Port:      dstPort,
				Allowed:   false,
				Reason:    "revoked by concurrent policy update",
			})
			return
		}

		var upstream net.Conn
		var resolvedIP netip.Addr
		var err error
		if domain != "" {
			var dialReason string
			upstream, resolvedIP, dialReason, err = h.dialDomainSafe(dialCtx, flow, "udp", domain, dstPort, false, "")
			if err != nil {
				h.policy.RecordEvent(NetworkEvent{
					Direction: "egress",
					Protocol:  "udp",
					Target:    domain,
					Port:      dstPort,
					Allowed:   false,
					Reason:    dialReason,
				})
				return
			}
			if dialReason != "" {
				reason = dialReason
			}
		} else {
			resolvedIP = dstIP
			attemptCtx, cancelAttempt := context.WithTimeout(dialCtx, h.upstreamDialTimeout)
			upstream, err = h.dialCtx(attemptCtx, "udp", targetAddr)
			cancelAttempt()
			if err != nil {
				denyReason := fmt.Sprintf("dial failed: %v", err)
				if dialCtx.Err() != nil {
					denyReason = "revoked by concurrent policy update"
				}
				h.policy.RecordEvent(NetworkEvent{
					Direction: "egress",
					Protocol:  "udp",
					Target:    target,
					Port:      dstPort,
					Allowed:   false,
					Reason:    denyReason,
				})
				return
			}
		}
		defer upstream.Close()

		if !flow.attachUpstream(upstream, resolvedIP) || !h.isFlowAllowed(flow) {
			h.policy.RecordEvent(NetworkEvent{
				Direction: "egress",
				Protocol:  "udp",
				Target:    target,
				Port:      dstPort,
				Allowed:   false,
				Reason:    "revoked by concurrent policy update",
			})
			return
		}

		h.policy.RecordEvent(NetworkEvent{
			Direction: "egress",
			Protocol:  "udp",
			Target:    target,
			Port:      dstPort,
			Allowed:   true,
			Reason:    reason,
		})
		proxyUDPFlow(guestConn, upstream, defaultUDPIdleTimeout)
	}()
	return true
}

type dialCandidate struct {
	ip   netip.Addr // unmapped, unzoned IP for policy/CIDR/NAT64/flow checks
	zone string     // optional IPv6 interface zone (e.g. "en0") preserved for dialing
}

func (c dialCandidate) dialHost() string {
	if c.zone != "" && c.ip.Is6() {
		return c.ip.WithZone(c.zone).String()
	}
	return c.ip.String()
}

// interleaveAddressFamilies reorders candidates so IPv4 and IPv6 addresses
// alternate (preserving relative order within each family and starting with
// candidates[0]'s family) so a long block of unreachable addresses in one
// family cannot starve reachable candidates in the other family.
func interleaveAddressFamilies(candidates []dialCandidate) []dialCandidate {
	if len(candidates) <= 2 {
		return candidates
	}
	var v4, v6 []dialCandidate
	for _, c := range candidates {
		if c.ip.Is4() {
			v4 = append(v4, c)
		} else {
			v6 = append(v6, c)
		}
	}
	if len(v4) == 0 || len(v6) == 0 {
		return candidates
	}
	first, second := v4, v6
	if !candidates[0].ip.Is4() {
		first, second = v6, v4
	}
	out := make([]dialCandidate, 0, len(candidates))
	i, j := 0, 0
	for i < len(first) || j < len(second) {
		if i < len(first) {
			out = append(out, first[i])
			i++
		}
		if j < len(second) {
			out = append(out, second[j])
			j++
		}
	}
	return out
}

// candidateDialContext derives a per-candidate sub-deadline within attemptCtx
// by evenly dividing remaining budget across remaining candidates, ensuring
// stalled initial addresses never starve tail candidates even when DNS returns
// many A/AAAA records while fast failures return unused budget to later ones.
func candidateDialContext(
	attemptCtx context.Context,
	remaining int,
) (context.Context, context.CancelFunc) {
	if remaining <= 1 {
		return context.WithCancel(attemptCtx)
	}
	dl, ok := attemptCtx.Deadline()
	if !ok {
		return context.WithCancel(attemptCtx)
	}
	rem := time.Until(dl)
	if rem <= 0 {
		return context.WithCancel(attemptCtx)
	}
	share := rem / time.Duration(remaining)
	if share <= 0 {
		share = time.Millisecond
	}
	if share >= rem {
		return context.WithCancel(attemptCtx)
	}
	return context.WithTimeout(attemptCtx, share)
}

// dialDomainSafe resolves domain via the host resolver (as an absolute FQDN so OS search
// domains do not rewrite it), re-authorizes domain, inspection requirements, and each
// candidate IP against the live PolicyEngine right before every dial attempt (preventing
// DNS rebinding and post-revocation dials), and dials the first permitted IP directly.
func (h *EgressHandler) dialDomainSafe(
	ctx context.Context,
	flow *activeFlow,
	network string,
	domain string,
	port uint16,
	inspected bool,
	l7Host string,
) (net.Conn, netip.Addr, string, error) {
	lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	addrs, err := h.resolver.LookupIPAddr(lookupCtx, toFQDN(domain))
	if err != nil {
		if ctx.Err() != nil {
			return nil, netip.Addr{}, "revoked by concurrent policy update", ctx.Err()
		}
		return nil, netip.Addr{}, fmt.Sprintf("host DNS lookup failed: %v", err), err
	}
	if len(addrs) == 0 {
		return nil, netip.Addr{}, "host DNS returned no addresses", fmt.Errorf("no addresses for %s", domain)
	}

	candidates := make([]dialCandidate, 0, len(addrs))
	candidateIPs := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		ip, ok := netip.AddrFromSlice(a.IP)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		zone := ""
		if ip.Is6() {
			zone = a.Zone
		}
		candidates = append(candidates, dialCandidate{ip: ip, zone: zone})
		candidateIPs = append(candidateIPs, ip)
	}
	if len(candidates) == 0 {
		return nil, netip.Addr{}, "no allowed upstream IPs", fmt.Errorf("no usable addresses for %s", domain)
	}

	attemptCtx, cancelAttempt := context.WithTimeout(ctx, h.upstreamDialTimeout)
	defer cancelAttempt()
	nat64Known := h.ensureNAT64Discovery(attemptCtx, candidateIPs)
	if ctx.Err() != nil {
		return nil, netip.Addr{}, "revoked by concurrent policy update", ctx.Err()
	}

	checkCandidate := func(ip netip.Addr, knownNAT64 bool) (Decision, string, bool) {
		if !knownNAT64 && needsNAT64Probe(ip) {
			return Decision{}, "NAT64 prefix discovery failed (ipv4only.arpa.)", false
		}
		if h.isGuestSubnetCandidate(ip) {
			return Decision{}, "resolved IP falls inside reserved guest virtual subnet", false
		}
		dec := h.policy.EvaluateDomainAndIP(domain, ip, network, port)
		if !dec.Allowed {
			return Decision{}, dec.Reason, false
		}
		if h.policy.InspectSNI() && !dec.UninspectedCIDRAllow {
			if network == "udp" && (port == 443 || port == 80) {
				return Decision{}, "UDP/QUIC on port 80/443 denied while inspect_sni is enabled (use TCP)", false
			}
			if network == "tcp" && (port == 443 || port == 80) && (!inspected || l7Host != domain) {
				return Decision{}, "revoked: inspect_sni enabled for uninspected flow", false
			}
		}
		return dec, "", true
	}

	// Pre-filter permitted candidates so the shared upstreamDialTimeout budget
	// is divided only across candidates that are actually eligible to dial.
	var blockedReason string
	permitted := make([]dialCandidate, 0, len(candidates))
	for _, cand := range candidates {
		if _, reason, ok := checkCandidate(cand.ip, nat64Known); ok {
			permitted = append(permitted, cand)
		} else {
			blockedReason = reason
		}
	}
	permitted = interleaveAddressFamilies(permitted)

	if network == "tcp" {
		conn, chosenIP, allowReason, attempted, revoked, lastErr := h.dialCandidatesTCP(
			ctx,
			attemptCtx,
			flow,
			permitted,
			port,
			func(cand dialCandidate) (string, bool) {
				candNAT64Known := h.ensureNAT64Discovery(attemptCtx, []netip.Addr{cand.ip})
				dec, reason, ok := checkCandidate(cand.ip, candNAT64Known)
				if !ok {
					blockedReason = reason
					return "", false
				}
				return dec.Reason, true
			},
		)
		if revoked {
			if ctx.Err() != nil {
				return nil, netip.Addr{}, "revoked by concurrent policy update", ctx.Err()
			}
			return nil, netip.Addr{}, "revoked by concurrent policy update", errors.New("revoked by concurrent policy update")
		}
		if conn != nil {
			return conn, chosenIP, allowReason, nil
		}
		if !attempted {
			if lastErr != nil {
				return nil, netip.Addr{}, fmt.Sprintf("dial failed: %v", lastErr), lastErr
			}
			if blockedReason == "" {
				blockedReason = "no allowed upstream IPs"
			}
			return nil, netip.Addr{}, blockedReason, fmt.Errorf("%s", blockedReason)
		}
		if lastErr == nil {
			lastErr = errors.New("all dial candidates failed")
		}
		return nil, netip.Addr{}, fmt.Sprintf("dial failed: %v", lastErr), lastErr
	}

	var lastErr error
	attempted := false
	portStr := strconv.Itoa(int(port))
	for idx, cand := range permitted {
		if ctx.Err() != nil {
			return nil, netip.Addr{}, "revoked by concurrent policy update", ctx.Err()
		}
		if attemptCtx.Err() != nil {
			lastErr = attemptCtx.Err()
			break
		}
		candNAT64Known := h.ensureNAT64Discovery(attemptCtx, []netip.Addr{cand.ip})
		if ctx.Err() != nil {
			return nil, netip.Addr{}, "revoked by concurrent policy update", ctx.Err()
		}
		if attemptCtx.Err() != nil {
			lastErr = attemptCtx.Err()
			break
		}
		dec, reason, ok := checkCandidate(cand.ip, candNAT64Known)
		if !ok {
			blockedReason = reason
			continue
		}
		// Publish the candidate IP to the registered flow BEFORE dialing so a
		// concurrent CIDR-only policy update immediately sees dstIP in isFlowAllowed
		// and cancels ctx before the handshake completes.
		flow.setDstIP(cand.ip)
		if !h.isFlowAllowed(flow) || ctx.Err() != nil {
			return nil, netip.Addr{}, "revoked by concurrent policy update", errors.New("revoked by concurrent policy update")
		}
		attempted = true
		candCtx, cancelCand := candidateDialContext(attemptCtx, len(permitted)-idx)
		conn, err := h.dialCtx(candCtx, network, net.JoinHostPort(cand.dialHost(), portStr))
		cancelCand()
		if err == nil {
			return conn, cand.ip, dec.Reason, nil
		}
		if ctx.Err() != nil {
			_ = err
			return nil, netip.Addr{}, "revoked by concurrent policy update", ctx.Err()
		}
		lastErr = err
		if attemptCtx.Err() != nil {
			break
		}
	}
	if !attempted {
		if lastErr != nil {
			return nil, netip.Addr{}, fmt.Sprintf("dial failed: %v", lastErr), lastErr
		}
		if blockedReason == "" {
			blockedReason = "no allowed upstream IPs"
		}
		return nil, netip.Addr{}, blockedReason, fmt.Errorf("%s", blockedReason)
	}
	if lastErr == nil {
		lastErr = errors.New("all dial candidates failed")
	}
	return nil, netip.Addr{}, fmt.Sprintf("dial failed: %v", lastErr), lastErr
}

type tcpDialResult struct {
	cand   dialCandidate
	reason string
	conn   net.Conn
	err    error
}

// dialCandidatesTCP dials family-interleaved TCP candidates using RFC 8305
// Happy Eyeballs staggering so a silently blackholed address family (e.g. IPv6)
// promptly falls back to the other family instead of consuming half the dial
// timeout, while preserving per-candidate live policy checks, concurrent
// revocation, bounded concurrency, and immediate cleanup of losing connections.
func (h *EgressHandler) dialCandidatesTCP(
	ctx context.Context,
	attemptCtx context.Context,
	flow *activeFlow,
	candidates []dialCandidate,
	port uint16,
	authorize func(cand dialCandidate) (reason string, ok bool),
) (net.Conn, netip.Addr, string, bool, bool, error) {
	if len(candidates) == 0 {
		return nil, netip.Addr{}, "", false, false, nil
	}

	stagger := h.happyEyeballsDelay
	if stagger <= 0 {
		stagger = defaultHappyEyeballsDelay
	}
	if dl, ok := attemptCtx.Deadline(); ok && len(candidates) > 1 {
		if rem := time.Until(dl); rem > 0 {
			if maxStagger := rem / time.Duration(len(candidates)); maxStagger < stagger {
				stagger = max(maxStagger, time.Millisecond)
			}
		}
	}

	raceCtx, cancelRace := context.WithCancel(attemptCtx)
	resCh := make(chan tcpDialResult, len(candidates))
	var winMu sync.Mutex
	finished := false
	finishAndDrain := func() {
		winMu.Lock()
		finished = true
		winMu.Unlock()
		cancelRace()
		for {
			select {
			case r := <-resCh:
				if r.conn != nil {
					_ = r.conn.Close()
				}
			default:
				return
			}
		}
	}
	defer finishAndDrain()

	portStr := strconv.Itoa(int(port))
	nextIdx := 0
	inFlight := 0
	attempted := false
	var lastErr error

	launchNext := func() (launched bool, revoked bool) {
		for nextIdx < len(candidates) {
			if ctx.Err() != nil {
				return false, true
			}
			if attemptCtx.Err() != nil {
				lastErr = attemptCtx.Err()
				return false, false
			}
			cand := candidates[nextIdx]
			remaining := len(candidates) - nextIdx
			nextIdx++

			reason, ok := authorize(cand)
			if ctx.Err() != nil {
				return false, true
			}
			if attemptCtx.Err() != nil {
				lastErr = attemptCtx.Err()
				return false, false
			}
			if !ok {
				continue
			}

			candCtx, cancelCand := candidateDialContext(raceCtx, remaining)
			var dialID uint64
			if flow != nil {
				var registered bool
				dialID, registered = flow.addPendingDial(cand.ip, cancelCand)
				if !registered {
					cancelCand()
					return false, true
				}
				if ctx.Err() != nil || flow.isRevoked() {
					flow.removePendingDial(dialID)
					cancelCand()
					return false, true
				}
				if !h.isFlowCandidateIPAllowed(flow, cand.ip) {
					flow.removePendingDial(dialID)
					cancelCand()
					if ctx.Err() != nil || flow.isRevoked() {
						return false, true
					}
					continue
				}
			}

			attempted = true
			inFlight++
			go func(c dialCandidate, rsn string, dCtx context.Context, dCancel context.CancelFunc, dID uint64) {
				conn, err := h.dialCtx(dCtx, "tcp", net.JoinHostPort(c.dialHost(), portStr))
				dCancel()
				if flow != nil {
					flow.removePendingDial(dID)
				}
				winMu.Lock()
				if finished {
					winMu.Unlock()
					if conn != nil {
						_ = conn.Close()
					}
					return
				}
				resCh <- tcpDialResult{cand: c, reason: rsn, conn: conn, err: err}
				winMu.Unlock()
			}(cand, reason, candCtx, cancelCand, dialID)
			return true, false
		}
		return false, false
	}

	revokedErr := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return errors.New("revoked by concurrent policy update")
	}

	if _, revoked := launchNext(); revoked {
		return nil, netip.Addr{}, "", attempted, true, revokedErr()
	}

	var staggerTimer *time.Timer
	var staggerCh <-chan time.Time
	stopStagger := func() {
		if staggerTimer != nil {
			staggerTimer.Stop()
			staggerTimer = nil
		}
		staggerCh = nil
	}
	defer stopStagger()

	for inFlight > 0 {
		if nextIdx < len(candidates) && inFlight < maxConcurrentTCPDials && staggerCh == nil {
			staggerTimer = time.NewTimer(stagger)
			staggerCh = staggerTimer.C
		} else if nextIdx >= len(candidates) || inFlight >= maxConcurrentTCPDials {
			stopStagger()
		}

		select {
		case <-ctx.Done():
			return nil, netip.Addr{}, "", attempted, true, revokedErr()
		case res := <-resCh:
			inFlight--
			if res.err == nil && res.conn != nil {
				if ctx.Err() != nil {
					_ = res.conn.Close()
					return nil, netip.Addr{}, "", attempted, true, revokedErr()
				}
				liveReason, ok := authorize(res.cand)
				if ctx.Err() != nil {
					_ = res.conn.Close()
					return nil, netip.Addr{}, "", attempted, true, revokedErr()
				}
				if !ok {
					_ = res.conn.Close()
					lastErr = errors.New("candidate revoked by concurrent policy update")
					if inFlight < maxConcurrentTCPDials && nextIdx < len(candidates) {
						stopStagger()
						if _, revoked := launchNext(); revoked {
							return nil, netip.Addr{}, "", attempted, true, revokedErr()
						}
					}
					continue
				}
				if flow != nil {
					if !flow.commitDialIP(res.cand.ip) {
						// closeFlow marked the flow revoked before cancel() completed.
						_ = res.conn.Close()
						return nil, netip.Addr{}, "", attempted, true, revokedErr()
					}
					if !h.isFlowAllowed(flow) || ctx.Err() != nil || flow.isRevoked() {
						_ = res.conn.Close()
						if ctx.Err() != nil || flow.isRevoked() {
							return nil, netip.Addr{}, "", attempted, true, revokedErr()
						}
						// Candidate became disallowed concurrently while dialing; clear
						// committed IP so remaining candidates can proceed if still permitted.
						flow.setDstIP(netip.Addr{})
						lastErr = errors.New("candidate revoked by concurrent policy update")
						if inFlight < maxConcurrentTCPDials && nextIdx < len(candidates) {
							stopStagger()
							if _, revoked := launchNext(); revoked {
								return nil, netip.Addr{}, "", attempted, true, revokedErr()
							}
						}
						continue
					}
				}
				if ctx.Err() != nil {
					_ = res.conn.Close()
					return nil, netip.Addr{}, "", attempted, true, revokedErr()
				}
				return res.conn, res.cand.ip, liveReason, attempted, false, nil
			}
			if ctx.Err() != nil {
				return nil, netip.Addr{}, "", attempted, true, revokedErr()
			}
			if res.err != nil {
				lastErr = res.err
			} else {
				lastErr = errors.New("dial returned nil connection")
			}
			// Fast error: start the next candidate immediately without waiting
			// for the Happy Eyeballs stagger timer.
			if inFlight < maxConcurrentTCPDials && nextIdx < len(candidates) {
				stopStagger()
				if _, revoked := launchNext(); revoked {
					return nil, netip.Addr{}, "", attempted, true, revokedErr()
				}
			}
		case <-staggerCh:
			staggerTimer = nil
			staggerCh = nil
			if ctx.Err() != nil {
				return nil, netip.Addr{}, "", attempted, true, revokedErr()
			}
			if _, revoked := launchNext(); revoked {
				return nil, netip.Addr{}, "", attempted, true, revokedErr()
			}
		case <-attemptCtx.Done():
			if ctx.Err() != nil {
				return nil, netip.Addr{}, "", attempted, true, revokedErr()
			}
			lastErr = attemptCtx.Err()
			return nil, netip.Addr{}, "", attempted, false, lastErr
		}
	}

	if attempted && lastErr == nil {
		lastErr = errors.New("all dial candidates failed")
	}
	return nil, netip.Addr{}, "", attempted, false, lastErr
}

func (h *EgressHandler) writeBoundedToGuest(guestConn net.Conn, data []byte) error {
	w := &idleDeadlineWriter{
		conn:    guestConn,
		timeout: h.responseBodyIdleTimeout,
	}
	_, err := w.Write(data)
	_ = guestConn.SetWriteDeadline(time.Time{})
	return err
}

func tcpipAddrToNetip(addr tcpip.Address) (netip.Addr, bool) {
	if addr.Len() == 4 {
		return netip.AddrFrom4(addr.As4()), true
	}
	if addr.Len() == 16 {
		return netip.AddrFrom16(addr.As16()).Unmap(), true
	}
	return netip.Addr{}, false
}

func spliceBidirectional(a, b net.Conn) {
	spliceBidirectionalWithIdle(a, b, 0)
}

// spliceBidirectionalWithIdle relays TCP streams between a and b. When
// idleTimeout > 0, closes both endpoints if BOTH directions have been silent
// for idleTimeout (preserving active one-way and half-closed streams).
func spliceBidirectionalWithIdle(a, b net.Conn, idleTimeout time.Duration) {
	if idleTimeout <= 0 {
		var wg sync.WaitGroup
		wg.Add(2)
		copyHalf := func(dst, src net.Conn) {
			defer wg.Done()
			_, err := io.Copy(dst, src)
			if err != nil {
				_ = a.Close()
				_ = b.Close()
				return
			}
			if cw, ok := dst.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			} else {
				_ = dst.Close()
			}
		}
		go copyHalf(a, b)
		go copyHalf(b, a)
		wg.Wait()
		return
	}

	start := time.Now()
	var lastActivity atomic.Int64 // monotonic nanoseconds elapsed since start

	done := make(chan struct{})
	var watchWG sync.WaitGroup
	watchWG.Add(1)
	go func() {
		defer watchWG.Done()
		timer := time.NewTimer(idleTimeout)
		defer timer.Stop()
		for {
			select {
			case <-done:
				return
			case <-timer.C:
				elapsed := time.Since(start) - time.Duration(lastActivity.Load())
				if elapsed < 0 {
					elapsed = 0
				}
				if elapsed >= idleTimeout {
					_ = a.Close()
					_ = b.Close()
					return
				}
				timer.Reset(idleTimeout - elapsed)
			}
		}
	}()

	var wg sync.WaitGroup
	wg.Add(2)
	copyHalf := func(dst, src net.Conn) {
		defer wg.Done()
		buf := make([]byte, 32*1024)
		for {
			n, err := src.Read(buf)
			if n > 0 {
				lastActivity.Store(int64(time.Since(start)))
				nw, werr := dst.Write(buf[:n])
				if nw > 0 {
					lastActivity.Store(int64(time.Since(start)))
				}
				if werr != nil || nw != n {
					_ = a.Close()
					_ = b.Close()
					return
				}
			}
			if err != nil {
				if errors.Is(err, io.EOF) {
					if cw, ok := dst.(interface{ CloseWrite() error }); ok {
						_ = cw.CloseWrite()
					} else {
						_ = dst.Close()
					}
					return
				}
				_ = a.Close()
				_ = b.Close()
				return
			}
		}
	}
	go copyHalf(a, b)
	go copyHalf(b, a)
	wg.Wait()
	close(done)
	watchWG.Wait()
}

// proxyUDPFlow relays datagrams bidirectionally and expires the flow ONLY after
// BOTH directions have been silent for idleTimeout (preserving active one-way flows).
func proxyUDPFlow(guest, upstream net.Conn, idleTimeout time.Duration) {
	start := time.Now()
	var lastActivity atomic.Int64 // monotonic nanoseconds elapsed since start

	poll := udpPollInterval
	if idleTimeout < poll {
		poll = idleTimeout
	}

	var closeOnce sync.Once
	closeBoth := func() {
		closeOnce.Do(func() {
			_ = guest.Close()
			_ = upstream.Close()
		})
	}

	var wg sync.WaitGroup
	wg.Add(2)
	pump := func(dst, src net.Conn) {
		defer wg.Done()
		buf := make([]byte, 65535)
		for {
			_ = src.SetReadDeadline(time.Now().Add(poll))
			n, err := src.Read(buf)
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					if time.Since(start)-time.Duration(lastActivity.Load()) < idleTimeout {
						continue
					}
				}
				closeBoth()
				return
			}
			lastActivity.Store(int64(time.Since(start)))
			_ = dst.SetWriteDeadline(time.Now().Add(idleTimeout))
			if _, err := dst.Write(buf[:n]); err != nil {
				closeBoth()
				return
			}
			lastActivity.Store(int64(time.Since(start)))
		}
	}
	go pump(upstream, guest)
	go pump(guest, upstream)
	wg.Wait()
}

// RegisterForwarders installs TCP and UDP transport forwarders on s.
func (h *EgressHandler) RegisterForwarders(s *stack.Stack) {
	maxInFlight := max(1024, cap(h.tcpSem)+cap(h.guestFwdSem)+cap(h.smbFwdSem))
	tcpFwd := tcp.NewForwarder(s, 0, maxInFlight, h.HandleTCP)
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	udpFwd := udp.NewForwarder(s, h.handleUDPWithAcquiredSlot)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, func(id stack.TransportEndpointID, pkt *stack.PacketBuffer) bool {
		return h.handleUDPPacket(udpFwd, id, pkt)
	})
}
