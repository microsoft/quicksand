package netstack

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

type guestFwdKey struct {
	ip   netip.Addr
	port uint16
}

// EgressHandler enforces egress policy on all guest-originated TCP and UDP flows
// and routes internal guest_forwards (SMB mount tunnel + Forward(Guest, Host)).
type EgressHandler struct {
	policy        *PolicyEngine
	fakeIPs       *FakeIPPool
	resolver      HostResolver
	guestForwards map[guestFwdKey]GuestForward
	dialer        *net.Dialer
}

// NewEgressHandler constructs an EgressHandler with compiled guest-forward lookup.
func NewEgressHandler(
	policy *PolicyEngine,
	fakeIPs *FakeIPPool,
	resolver HostResolver,
	forwards []GuestForward,
) *EgressHandler {
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	fwdMap := make(map[guestFwdKey]GuestForward, len(forwards))
	for _, f := range forwards {
		if ip, err := netip.ParseAddr(f.GuestIP); err == nil {
			fwdMap[guestFwdKey{ip: ip.Unmap(), port: f.GuestPort}] = f
		}
	}
	return &EgressHandler{
		policy:        policy,
		fakeIPs:       fakeIPs,
		resolver:      resolver,
		guestForwards: fwdMap,
		dialer:        &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second},
	}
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
	if fwd, isFwd := h.guestForwards[guestFwdKey{ip: dstIP, port: dstPort}]; isFwd {
		h.proxyGuestForward(r, fwd)
		return
	}

	// 2. Fake-IP domain connection (guest resolved an allowed domain via 10.0.2.3).
	if IsFakeIP(dstIP) {
		domain, found := h.fakeIPs.Lookup(dstIP)
		if !found {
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
		if !dec.Allowed {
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
		h.proxyDomainTCP(r, domain, dstPort, dec.Reason)
		return
	}

	// 3. Direct raw-IP connection (bypassed DNS).
	dec := h.policy.EvaluateIP(dstIP, "tcp", dstPort)
	h.policy.RecordEvent(NetworkEvent{
		Direction: "egress",
		Protocol:  "tcp",
		Target:    dstIP.String(),
		Port:      dstPort,
		Allowed:   dec.Allowed,
		Reason:    dec.Reason,
	})
	if !dec.Allowed {
		r.Complete(true)
		return
	}
	h.proxyDirectTCP(r, net.JoinHostPort(dstIP.String(), strconv.Itoa(int(dstPort))))
}

func (h *EgressHandler) proxyGuestForward(r *tcp.ForwarderRequest, fwd GuestForward) {
	var wq waiter.Queue
	ep, tcpErr := r.CreateEndpoint(&wq)
	if tcpErr != nil {
		r.Complete(true)
		return
	}
	r.Complete(false)
	guestConn := gonet.NewTCPConn(&wq, ep)

	go func() {
		defer guestConn.Close()
		target := net.JoinHostPort(fwd.HostAddr, strconv.Itoa(int(fwd.HostPort)))
		upstream, err := h.dialer.Dial("tcp", target)
		if err != nil {
			return
		}
		defer upstream.Close()
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
		}
		spliceBidirectional(guestConn, upstream)
	}()
}

func (h *EgressHandler) proxyDirectTCP(r *tcp.ForwarderRequest, target string) {
	var wq waiter.Queue
	ep, tcpErr := r.CreateEndpoint(&wq)
	if tcpErr != nil {
		r.Complete(true)
		return
	}
	r.Complete(false)
	guestConn := gonet.NewTCPConn(&wq, ep)

	go func() {
		defer guestConn.Close()
		upstream, err := h.dialer.Dial("tcp", target)
		if err != nil {
			return
		}
		defer upstream.Close()
		spliceBidirectional(guestConn, upstream)
	}()
}

func (h *EgressHandler) proxyDomainTCP(r *tcp.ForwarderRequest, domain string, port uint16, allowReason string) {
	var wq waiter.Queue
	ep, tcpErr := r.CreateEndpoint(&wq)
	if tcpErr != nil {
		r.Complete(true)
		return
	}
	r.Complete(false)
	guestConn := gonet.NewTCPConn(&wq, ep)

	go func() {
		defer guestConn.Close()
		var clientReader net.Conn = guestConn

		// On HTTP/HTTPS ports, peek initial client bytes to verify TLS SNI or HTTP Host
		// matches policy before dialing upstream (defeats domain fronting on shared CDNs).
		// Only inspect well-known client-speaks-first ports (80, 443) so server-speaks-first
		// protocols like SSH/SMTP never deadlock.
		if h.policy.InspectSNI() && (port == 443 || port == 80) {
			peeked, err := peekClientInitial(guestConn, 4096, 2*time.Second)
			if err != nil && len(peeked) == 0 {
				return
			}
			if len(peeked) > 0 {
				var l7Host string
				var hasL7 bool
				if port == 443 {
					l7Host, hasL7 = ExtractTLSSNI(peeked)
				} else {
					l7Host, hasL7 = ExtractHTTPHost(peeked)
				}
				if hasL7 && l7Host != "" && l7Host != domain {
					l7Dec := h.policy.EvaluateDomain(l7Host, "tcp", port)
					if !l7Dec.Allowed {
						h.policy.RecordEvent(NetworkEvent{
							Direction: "egress",
							Protocol:  "tcp",
							Target:    l7Host,
							Port:      port,
							Allowed:   false,
							Reason:    fmt.Sprintf("SNI/Host mismatch (%s via %s): %s", l7Host, domain, l7Dec.Reason),
						})
						return
					}
				}
				clientReader = &prefixedConn{Conn: guestConn, prefix: peeked}
			}
		}

		// Resolve on host and validate every candidate IP right before dialing by IP
		// (eliminates DNS-rebinding TOCTOU and blocks private/IMDS SSRF).
		upstream, reason, err := h.dialDomainSafe(context.Background(), "tcp", domain, port)
		if err != nil {
			h.policy.RecordEvent(NetworkEvent{
				Direction: "egress",
				Protocol:  "tcp",
				Target:    domain,
				Port:      port,
				Allowed:   false,
				Reason:    reason,
			})
			return
		}
		defer upstream.Close()
		h.policy.RecordEvent(NetworkEvent{
			Direction: "egress",
			Protocol:  "tcp",
			Target:    domain,
			Port:      port,
			Allowed:   true,
			Reason:    allowReason,
		})
		spliceBidirectional(clientReader, upstream)
	}()
}

// HandleUDP is the gVisor udp.Forwarder callback for guest-originated UDP flows.
func (h *EgressHandler) HandleUDP(r *udp.ForwarderRequest) bool {
	id := r.ID()
	dstIP, ok := tcpipAddrToNetip(id.LocalAddress)
	if !ok {
		return false
	}
	dstPort := id.LocalPort

	var domain string
	var targetAddr string
	var reason string

	if IsFakeIP(dstIP) {
		var found bool
		domain, found = h.fakeIPs.Lookup(dstIP)
		if !found {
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
		if !dec.Allowed {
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
		reason = dec.Reason
	} else {
		dec := h.policy.EvaluateIP(dstIP, "udp", dstPort)
		h.policy.RecordEvent(NetworkEvent{
			Direction: "egress",
			Protocol:  "udp",
			Target:    dstIP.String(),
			Port:      dstPort,
			Allowed:   dec.Allowed,
			Reason:    dec.Reason,
		})
		if !dec.Allowed {
			return false
		}
		targetAddr = net.JoinHostPort(dstIP.String(), strconv.Itoa(int(dstPort)))
		reason = dec.Reason
	}

	var wq waiter.Queue
	ep, tcpErr := r.CreateEndpoint(&wq)
	if tcpErr != nil {
		return false
	}
	guestConn := gonet.NewUDPConn(&wq, ep)

	go func() {
		defer guestConn.Close()
		var upstream net.Conn
		var err error
		if domain != "" {
			var failReason string
			upstream, failReason, err = h.dialDomainSafe(context.Background(), "udp", domain, dstPort)
			if err != nil {
				h.policy.RecordEvent(NetworkEvent{
					Direction: "egress",
					Protocol:  "udp",
					Target:    domain,
					Port:      dstPort,
					Allowed:   false,
					Reason:    failReason,
				})
				return
			}
			h.policy.RecordEvent(NetworkEvent{
				Direction: "egress",
				Protocol:  "udp",
				Target:    domain,
				Port:      dstPort,
				Allowed:   true,
				Reason:    reason,
			})
		} else {
			upstream, err = h.dialer.Dial("udp", targetAddr)
			if err != nil {
				return
			}
		}
		defer upstream.Close()
		proxyUDPFlow(guestConn, upstream, 30*time.Second)
	}()
	return true
}

// dialDomainSafe resolves domain via the host resolver, checks every resolved IP against
// EvaluateResolvedIP, and dials the first permitted IP directly (preventing DNS rebinding).
func (h *EgressHandler) dialDomainSafe(
	ctx context.Context,
	network string,
	domain string,
	port uint16,
) (net.Conn, string, error) {
	lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	addrs, err := h.resolver.LookupIPAddr(lookupCtx, domain)
	if err != nil {
		return nil, fmt.Sprintf("host DNS lookup failed: %v", err), err
	}
	if len(addrs) == 0 {
		return nil, "host DNS returned no addresses", fmt.Errorf("no addresses for %s", domain)
	}

	var allowed []netip.Addr
	var blockedReason string
	for _, a := range addrs {
		ip, ok := netip.AddrFromSlice(a.IP)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		dec := h.policy.EvaluateResolvedIP(ip, network, port)
		if !dec.Allowed {
			blockedReason = dec.Reason
			continue
		}
		allowed = append(allowed, ip)
	}
	if len(allowed) == 0 {
		if blockedReason == "" {
			blockedReason = "no allowed upstream IPs"
		}
		return nil, blockedReason, fmt.Errorf("%s", blockedReason)
	}

	var lastErr error
	portStr := strconv.Itoa(int(port))
	for _, ip := range allowed {
		conn, err := h.dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), portStr))
		if err == nil {
			return conn, "", nil
		}
		lastErr = err
	}
	return nil, fmt.Sprintf("dial failed: %v", lastErr), lastErr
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
	var wg sync.WaitGroup
	wg.Add(2)
	copyHalf := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}
	go copyHalf(a, b)
	go copyHalf(b, a)
	wg.Wait()
}

func proxyUDPFlow(guest, upstream net.Conn, idleTimeout time.Duration) {
	var wg sync.WaitGroup
	wg.Add(2)
	pump := func(dst, src net.Conn) {
		defer wg.Done()
		buf := make([]byte, 65535)
		for {
			_ = src.SetReadDeadline(time.Now().Add(idleTimeout))
			n, err := src.Read(buf)
			if err != nil {
				_ = dst.Close()
				return
			}
			if _, err := dst.Write(buf[:n]); err != nil {
				_ = src.Close()
				return
			}
		}
	}
	go pump(upstream, guest)
	go pump(guest, upstream)
	wg.Wait()
}

// RegisterForwarders installs TCP and UDP transport forwarders on s.
func (h *EgressHandler) RegisterForwarders(s *stack.Stack) {
	tcpFwd := tcp.NewForwarder(s, 0, 1024, h.HandleTCP)
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	udpFwd := udp.NewForwarder(s, h.HandleUDP)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)
}
