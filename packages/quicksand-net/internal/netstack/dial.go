package netstack

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const errMissingL7InspectionReason = "missing required L7 SNI/Host inspection"

var errMissingL7Inspection = errors.New(errMissingL7InspectionReason)

type dialCandidate struct {
	ip   netip.Addr // unmapped, unzoned IP for policy/CIDR/NAT64 checks
	zone string     // optional IPv6 interface zone preserved for dialing
}

func (c dialCandidate) dialHost() string {
	if c.zone != "" && c.ip.Is6() {
		return c.ip.WithZone(c.zone).String()
	}
	return c.ip.String()
}

// needsNAT64Probe reports whether ip could be a DNS64/NAT64-synthesized IPv6
// address under a non-well-known prefix requiring RFC 7050 discovery.
func needsNAT64Probe(ip netip.Addr) bool {
	if !ip.IsValid() || !ip.Is6() || ip.Is4In6() {
		return false
	}
	return !IsHostLoopbackOrUnspecified(ip) && !ip.IsMulticast() && !ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast()
}

// probeNAT64Prefixes runs RFC 7050 discovery (ipv4only.arpa.) with lock-free
// singleflight caching whenever candidates include IPv6 unicast addresses that
// could embed private/loopback IPv4 via a network-specific NAT64 prefix.
func (h *EgressHandler) probeNAT64Prefixes(ctx context.Context, candidates []netip.Addr) bool {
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
		cached := h.nat64Known
		h.nat64Mu.Unlock()
		return cached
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

			var changed, ok bool
			if err == nil {
				changed = h.policy.SetDiscoveredNAT64Prefixes(DiscoverRFC7050Prefixes(probeAddrs))
				ok = true
			} else {
				var dnsErr *net.DNSError
				if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
					changed = h.policy.SetDiscoveredNAT64Prefixes(nil)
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

			if changed && h.baseCtx.Err() == nil {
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

// dialDomainSafe resolves domain and dials an authorized IP. In production it
// delegates resolution and RFC 6555 Happy Eyeballs directly to Go stdlib
// net.Dialer with a pre-connect ControlContext policy gate; when tests inject a
// custom DialContext or HostResolver it falls back to a simple sequential loop.
func (h *EgressHandler) dialDomainSafe(
	ctx context.Context,
	flow *activeFlow,
	proto string,
	domain string,
	port uint16,
	inspected bool,
	l7Host string,
) (net.Conn, netip.Addr, string, error) {
	var sawMissingL7 atomic.Bool
	authorizeIP := func(ip netip.Addr, nat64Known bool) (string, bool) {
		if !nat64Known && needsNAT64Probe(ip) {
			return "NAT64 prefix discovery failed for IPv6 candidate", false
		}
		if h.isGuestSubnetCandidate(ip) {
			return "resolved IP targets reserved guest virtual subnet", false
		}
		dec := h.policy.EvaluateDomainAndIP(domain, ip, proto, port)
		if !dec.Allowed {
			return dec.Reason, false
		}
		if h.policy.InspectSNI() && !dec.UninspectedCIDRAllow {
			if proto == "udp" && (port == 80 || port == 443) {
				return "UDP/QUIC on port 80/443 denied while inspect_sni is enabled", false
			}
			if proto == "tcp" && (port == 80 || port == 443) && (!inspected || l7Host != domain) {
				sawMissingL7.Store(true)
				return errMissingL7InspectionReason, false
			}
		}
		return dec.Reason, true
	}

	var (
		conn   net.Conn
		ip     netip.Addr
		reason string
		err    error
	)
	if h.useStdlibDialer {
		conn, ip, reason, err = h.dialDomainStdlib(ctx, flow, proto, domain, port, authorizeIP)
	} else {
		conn, ip, reason, err = h.dialDomainCustom(ctx, flow, proto, domain, port, authorizeIP)
	}
	if err != nil && sawMissingL7.Load() {
		err = fmt.Errorf("%w: %w", errMissingL7Inspection, err)
	}
	return conn, ip, reason, err
}

func (h *EgressHandler) dialDomainStdlib(
	ctx context.Context,
	flow *activeFlow,
	proto string,
	domain string,
	port uint16,
	authorizeIP func(netip.Addr, bool) (string, bool),
) (net.Conn, netip.Addr, string, error) {
	var denyMu sync.Mutex
	var lastDenyReason string
	var anyDenied, anyAllowed bool

	dialer := &net.Dialer{
		Timeout:   h.upstreamDialTimeout,
		KeepAlive: 30 * time.Second,
		ControlContext: func(cctx context.Context, _, address string, _ syscall.RawConn) error {
			if flow != nil && flow.isRevoked() {
				return errors.New("revoked by concurrent policy update")
			}
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return err
			}
			ip := ap.Addr().Unmap().WithZone("")
			nat64Known := h.probeNAT64Prefixes(cctx, []netip.Addr{ip})
			reason, ok := authorizeIP(ip, nat64Known)
			if !ok {
				denyMu.Lock()
				lastDenyReason = reason
				anyDenied = true
				denyMu.Unlock()
				return errors.New(reason)
			}
			denyMu.Lock()
			anyAllowed = true
			denyMu.Unlock()
			return nil
		},
	}

	target := net.JoinHostPort(toFQDN(domain), strconv.Itoa(int(port)))
	conn, err := dialer.DialContext(ctx, proto, target)
	if err != nil {
		if ctx.Err() != nil || (flow != nil && flow.isRevoked()) {
			return nil, netip.Addr{}, "revoked by concurrent policy update", err
		}
		denyMu.Lock()
		denied := anyDenied
		allowed := anyAllowed
		denyReason := lastDenyReason
		denyMu.Unlock()
		if denied && !allowed && denyReason != "" {
			return nil, netip.Addr{}, denyReason, err
		}
		return nil, netip.Addr{}, fmt.Sprintf("dial failed: %v", err), err
	}

	remoteIP := remoteAddrIP(conn.RemoteAddr())
	if !remoteIP.IsValid() {
		_ = conn.Close()
		return nil, netip.Addr{}, "invalid resolved remote address", errors.New("invalid remote address")
	}
	nat64Known := h.probeNAT64Prefixes(ctx, []netip.Addr{remoteIP})
	reason, ok := authorizeIP(remoteIP, nat64Known)
	if !ok || ctx.Err() != nil || (flow != nil && (!flow.commitDialIP(remoteIP) || !h.isFlowAllowed(flow))) {
		_ = conn.Close()
		if !ok {
			return nil, netip.Addr{}, reason, errors.New(reason)
		}
		return nil, netip.Addr{}, "revoked by concurrent policy update", errors.New("revoked")
	}
	return conn, remoteIP, reason, nil
}

func (h *EgressHandler) dialDomainCustom(
	ctx context.Context,
	flow *activeFlow,
	proto string,
	domain string,
	port uint16,
	authorizeIP func(netip.Addr, bool) (string, bool),
) (net.Conn, netip.Addr, string, error) {
	resolveCtx, cancelResolve := context.WithTimeout(ctx, 5*time.Second)
	addrs, err := h.resolver.LookupIPAddr(resolveCtx, toFQDN(domain))
	cancelResolve()
	if err != nil {
		if ctx.Err() != nil {
			return nil, netip.Addr{}, "revoked by concurrent policy update", ctx.Err()
		}
		return nil, netip.Addr{}, fmt.Sprintf("DNS resolution failed: %v", err), err
	}
	if len(addrs) == 0 {
		return nil, netip.Addr{}, "DNS returned no addresses", errors.New("no addresses")
	}

	candidates := make([]dialCandidate, 0, len(addrs))
	rawIPs := make([]netip.Addr, 0, len(addrs))
	seen := make(map[dialCandidate]struct{}, len(addrs))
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
		cand := dialCandidate{ip: ip, zone: zone}
		if _, dup := seen[cand]; dup {
			continue
		}
		seen[cand] = struct{}{}
		candidates = append(candidates, cand)
		rawIPs = append(rawIPs, ip)
	}

	nat64Known := h.probeNAT64Prefixes(ctx, rawIPs)

	var allowed []dialCandidate
	lastDenyReason := "all resolved IPs blocked by policy"
	for _, c := range candidates {
		if reason, ok := authorizeIP(c.ip, nat64Known); ok {
			allowed = append(allowed, c)
		} else {
			lastDenyReason = reason
		}
	}
	if len(allowed) == 0 {
		return nil, netip.Addr{}, lastDenyReason, errors.New(lastDenyReason)
	}

	var lastErr error
	for _, c := range allowed {
		reason, ok := authorizeIP(c.ip, nat64Known)
		if !ok {
			lastDenyReason = reason
			continue
		}
		target := net.JoinHostPort(c.dialHost(), strconv.Itoa(int(port)))
		attemptCtx, cancel := context.WithTimeout(ctx, h.upstreamDialTimeout)
		conn, dialErr := h.dialCtx(attemptCtx, proto, target)
		cancel()
		if dialErr != nil {
			lastErr = dialErr
			if ctx.Err() != nil || (flow != nil && flow.isRevoked()) {
				return nil, netip.Addr{}, "revoked by concurrent policy update", dialErr
			}
			continue
		}
		reason, ok = authorizeIP(c.ip, nat64Known)
		if ok && ctx.Err() == nil && (flow == nil || (flow.commitDialIP(c.ip) && h.isFlowAllowed(flow))) {
			return conn, c.ip, reason, nil
		}
		_ = conn.Close()
		if flow != nil && !flow.isRevoked() {
			flow.setDstIP(netip.Addr{})
		}
		if ctx.Err() != nil || (flow != nil && flow.isRevoked()) {
			return nil, netip.Addr{}, "revoked by concurrent policy update", errors.New("revoked")
		}
		lastErr = errors.New("candidate revoked by concurrent policy update")
	}

	if ctx.Err() != nil {
		return nil, netip.Addr{}, "revoked by concurrent policy update", ctx.Err()
	}
	if lastErr == nil {
		return nil, netip.Addr{}, lastDenyReason, errors.New(lastDenyReason)
	}
	return nil, netip.Addr{}, fmt.Sprintf("dial failed: %v", lastErr), lastErr
}
