package netstack

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"time"
)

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

// interleaveAddressFamilies alternates IPv4 and IPv6 candidates so unreachable
// addresses in one family cannot starve reachable candidates in the other.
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
	for i := 0; i < max(len(first), len(second)); i++ {
		if i < len(first) {
			out = append(out, first[i])
		}
		if i < len(second) {
			out = append(out, second[i])
		}
	}
	return out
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

// dialDomainSafe resolves domain via the host OS resolver, validates every
// candidate IP against PolicyEngine (SSRF/private/loopback/guest-subnet/NAT64),
// and dials authorized candidates using staggered dual-family racing.
func (h *EgressHandler) dialDomainSafe(
	ctx context.Context,
	flow *activeFlow,
	proto string,
	domain string,
	port uint16,
	inspected bool,
	l7Host string,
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

	rawCandidates := make([]dialCandidate, 0, len(addrs))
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
		rawCandidates = append(rawCandidates, cand)
		rawIPs = append(rawIPs, ip)
	}

	nat64Known := h.probeNAT64Prefixes(ctx, rawIPs)

	authorize := func(cand dialCandidate) (string, bool) {
		if !nat64Known && needsNAT64Probe(cand.ip) {
			return "NAT64 prefix discovery failed for IPv6 candidate", false
		}
		if h.isGuestSubnetCandidate(cand.ip) {
			return "resolved IP targets reserved guest virtual subnet", false
		}
		dec := h.policy.EvaluateDomainAndIP(domain, cand.ip, proto, port)
		if !dec.Allowed {
			return dec.Reason, false
		}
		if h.policy.InspectSNI() && !dec.UninspectedCIDRAllow {
			if proto == "udp" && (port == 80 || port == 443) {
				return "UDP/QUIC on port 80/443 denied while inspect_sni is enabled", false
			}
			if proto == "tcp" && (port == 80 || port == 443) && (!inspected || l7Host != domain) {
				return "missing required L7 SNI/Host inspection", false
			}
		}
		return dec.Reason, true
	}

	var allowed []dialCandidate
	lastDenyReason := "all resolved IPs blocked by policy"
	for _, c := range rawCandidates {
		if reason, ok := authorize(c); ok {
			allowed = append(allowed, c)
		} else {
			lastDenyReason = reason
		}
	}
	if len(allowed) == 0 {
		return nil, netip.Addr{}, lastDenyReason, errors.New(lastDenyReason)
	}

	allowed = interleaveAddressFamilies(allowed)
	if proto == "udp" {
		// UDP dial is local socket creation; iterate candidates directly.
		var lastErr error
		for _, c := range allowed {
			reason, ok := authorize(c)
			if !ok {
				lastDenyReason = reason
				continue
			}
			target := net.JoinHostPort(c.dialHost(), strconv.Itoa(int(port)))
			attemptCtx, cancel := context.WithTimeout(ctx, h.upstreamDialTimeout)
			conn, dialErr := h.dialCtx(attemptCtx, "udp", target)
			cancel()
			if dialErr == nil {
				return conn, c.ip, reason, nil
			}
			lastErr = dialErr
		}
		if ctx.Err() != nil {
			return nil, netip.Addr{}, "revoked by concurrent policy update", ctx.Err()
		}
		if lastErr == nil {
			return nil, netip.Addr{}, lastDenyReason, errors.New(lastDenyReason)
		}
		return nil, netip.Addr{}, fmt.Sprintf("dial failed: %v", lastErr), lastErr
	}

	return h.raceDialTCP(ctx, flow, allowed, port, authorize)
}

// raceDialTCP performs bounded, staggered dual-family TCP dialing over
// policy-authorized IP literals, cancelling losing dials immediately and
// re-checking live policy on the winning candidate before returning.
func (h *EgressHandler) raceDialTCP(
	ctx context.Context,
	flow *activeFlow,
	candidates []dialCandidate,
	port uint16,
	authorize func(dialCandidate) (string, bool),
) (net.Conn, netip.Addr, string, error) {
	raceCtx, cancelRace := context.WithTimeout(ctx, h.upstreamDialTimeout)
	defer cancelRace()

	type dialRes struct {
		cand dialCandidate
		conn net.Conn
		err  error
	}
	results := make(chan dialRes, len(candidates))

	nextIdx := 0
	inFlight := 0

	launchNext := func() bool {
		for nextIdx < len(candidates) {
			cand := candidates[nextIdx]
			nextIdx++
			if _, ok := authorize(cand); !ok {
				continue
			}
			candCtx, candCancel := context.WithCancel(raceCtx)
			var pendingID uint64
			if flow != nil {
				var ok bool
				pendingID, ok = flow.addPendingDial(cand.ip, candCancel)
				if !ok {
					candCancel()
					return false
				}
			}
			inFlight++
			target := net.JoinHostPort(cand.dialHost(), strconv.Itoa(int(port)))
			go func(c dialCandidate, id uint64, cctx context.Context, ccancel context.CancelFunc, addr string) {
				defer ccancel()
				if flow != nil {
					defer flow.removePendingDial(id)
				}
				conn, err := h.dialCtx(cctx, "tcp", addr)
				select {
				case results <- dialRes{cand: c, conn: conn, err: err}:
				case <-raceCtx.Done():
					if conn != nil {
						_ = conn.Close()
					}
				}
			}(cand, pendingID, candCtx, candCancel, target)
			return true
		}
		return true
	}

	if !launchNext() {
		return nil, netip.Addr{}, "revoked by concurrent policy update", errors.New("revoked")
	}

	var lastErr error
	for inFlight > 0 {
		var staggerCh <-chan time.Time
		var timer *time.Timer
		if inFlight < maxConcurrentTCPDials && nextIdx < len(candidates) {
			timer = time.NewTimer(h.happyEyeballsDelay)
			staggerCh = timer.C
		}

		select {
		case res := <-results:
			if timer != nil {
				timer.Stop()
			}
			inFlight--
			if res.err == nil && res.conn != nil {
				reason, ok := authorize(res.cand)
				if ok && ctx.Err() == nil && (flow == nil || (flow.commitDialIP(res.cand.ip) && h.isFlowAllowed(flow))) {
					return res.conn, res.cand.ip, reason, nil
				}
				_ = res.conn.Close()
				if flow != nil && !flow.isRevoked() {
					flow.setDstIP(netip.Addr{})
				}
				if ctx.Err() != nil || (flow != nil && flow.isRevoked()) {
					return nil, netip.Addr{}, "revoked by concurrent policy update", errors.New("revoked")
				}
				lastErr = errors.New("candidate revoked by concurrent policy update")
			} else if res.err != nil {
				lastErr = res.err
			}
			if inFlight < maxConcurrentTCPDials && nextIdx < len(candidates) {
				if !launchNext() {
					return nil, netip.Addr{}, "revoked by concurrent policy update", errors.New("revoked")
				}
			}
		case <-staggerCh:
			if !launchNext() {
				return nil, netip.Addr{}, "revoked by concurrent policy update", errors.New("revoked")
			}
		case <-raceCtx.Done():
			if timer != nil {
				timer.Stop()
			}
			if ctx.Err() != nil {
				return nil, netip.Addr{}, "revoked by concurrent policy update", ctx.Err()
			}
			return nil, netip.Addr{}, fmt.Sprintf("dial failed: %v", raceCtx.Err()), raceCtx.Err()
		}
	}

	if ctx.Err() != nil {
		return nil, netip.Addr{}, "revoked by concurrent policy update", ctx.Err()
	}
	if lastErr == nil {
		lastErr = errors.New("all dial candidates denied or failed")
	}
	return nil, netip.Addr{}, fmt.Sprintf("dial failed: %v", lastErr), lastErr
}
