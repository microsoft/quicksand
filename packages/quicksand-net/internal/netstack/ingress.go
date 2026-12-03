package netstack

import (
	"fmt"
	"net"
	"net/netip"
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

type activeIngress struct {
	spec      IngressSpec
	allowFrom []netip.Prefix
	closeFn   func() error
}

// IngressManager manages host-side TCP and UDP listeners that forward traffic into
// the guest via gVisor netstack while enforcing source-CIDR allow_from rules.
type IngressManager struct {
	stack   *stack.Stack
	nicID   tcpip.NICID
	guestIP netip.Addr
	policy  *PolicyEngine

	mu     sync.Mutex
	rules  map[string]*activeIngress
	nextID atomic.Uint64
}

// NewIngressManager constructs an IngressManager bound to s and default guestIP.
func NewIngressManager(s *stack.Stack, nicID tcpip.NICID, guestIP netip.Addr, policy *PolicyEngine) *IngressManager {
	return &IngressManager{
		stack:   s,
		nicID:   nicID,
		guestIP: guestIP,
		policy:  policy,
		rules:   make(map[string]*activeIngress),
	}
}

// Add starts a host listener for spec and registers it under a unique rule ID.
// When spec.HostPort is 0, the OS assigns an ephemeral port and the returned
// IngressSpec contains the actual bound HostPort.
func (m *IngressManager) Add(spec IngressSpec) (IngressSpec, error) {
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

	guestIP := m.guestIP
	if spec.GuestAddr != "" {
		parsed, err := netip.ParseAddr(spec.GuestAddr)
		if err != nil {
			return IngressSpec{}, fmt.Errorf("invalid guest_addr %q: %w", spec.GuestAddr, err)
		}
		guestIP = parsed.Unmap()
	}

	allowFrom := make([]netip.Prefix, 0, len(spec.AllowFrom))
	for _, raw := range spec.AllowFrom {
		p, err := parseCIDROrIP(raw)
		if err != nil {
			return IngressSpec{}, fmt.Errorf("ingress allow_from: %w", err)
		}
		allowFrom = append(allowFrom, p)
	}

	id := spec.ID
	if id == "" {
		id = fmt.Sprintf("ing-%d", m.nextID.Add(1))
	}

	m.mu.Lock()
	if _, exists := m.rules[id]; exists {
		m.mu.Unlock()
		return IngressSpec{}, fmt.Errorf("ingress rule id %q already exists", id)
	}
	m.mu.Unlock()

	spec.ID = id
	spec.Protocol = proto
	spec.HostAddr = hostAddr
	spec.GuestAddr = guestIP.String()

	bindAddr := net.JoinHostPort(hostAddr, strconv.Itoa(int(spec.HostPort)))

	var closeFn func() error
	if proto == "tcp" {
		ln, err := net.Listen("tcp", bindAddr)
		if err != nil {
			return IngressSpec{}, fmt.Errorf("listen tcp %s: %w", bindAddr, err)
		}
		if tcpAddr, ok := ln.Addr().(*net.TCPAddr); ok {
			spec.HostPort = uint16(tcpAddr.Port)
		}
		closeFn = ln.Close
		go m.serveTCP(ln, guestIP, spec.GuestPort, allowFrom)
	} else {
		pc, err := net.ListenPacket("udp", bindAddr)
		if err != nil {
			return IngressSpec{}, fmt.Errorf("listen udp %s: %w", bindAddr, err)
		}
		if udpAddr, ok := pc.LocalAddr().(*net.UDPAddr); ok {
			spec.HostPort = uint16(udpAddr.Port)
		}
		closeFn = pc.Close
		go m.serveUDP(pc, guestIP, spec.GuestPort, allowFrom)
	}

	m.mu.Lock()
	m.rules[id] = &activeIngress{
		spec:      spec,
		allowFrom: allowFrom,
		closeFn:   closeFn,
	}
	m.mu.Unlock()
	return spec, nil
}

// Remove stops and unregisters the ingress listener with the given id.
func (m *IngressManager) Remove(id string) error {
	m.mu.Lock()
	entry, ok := m.rules[id]
	if ok {
		delete(m.rules, id)
	}
	m.mu.Unlock()
	if !ok {
		return fmt.Errorf("ingress rule %q not found", id)
	}
	return entry.closeFn()
}

// List returns the specs of all active ingress listeners.
func (m *IngressManager) List() []IngressSpec {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]IngressSpec, 0, len(m.rules))
	for _, r := range m.rules {
		out = append(out, r.spec)
	}
	return out
}

// CloseAll tears down all active ingress listeners.
func (m *IngressManager) CloseAll() {
	m.mu.Lock()
	entries := make([]*activeIngress, 0, len(m.rules))
	for _, r := range m.rules {
		entries = append(entries, r)
	}
	m.rules = make(map[string]*activeIngress)
	m.mu.Unlock()

	for _, e := range entries {
		_ = e.closeFn()
	}
}

func (m *IngressManager) isSourceAllowed(remote net.Addr, allowFrom []netip.Prefix) (netip.Addr, bool) {
	var ip netip.Addr
	switch a := remote.(type) {
	case *net.TCPAddr:
		if parsed, ok := netip.AddrFromSlice(a.IP); ok {
			ip = parsed.Unmap()
		}
	case *net.UDPAddr:
		if parsed, ok := netip.AddrFromSlice(a.IP); ok {
			ip = parsed.Unmap()
		}
	default:
		host, _, err := net.SplitHostPort(remote.String())
		if err == nil {
			if parsed, err := netip.ParseAddr(host); err == nil {
				ip = parsed.Unmap()
			}
		}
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

func (m *IngressManager) serveTCP(ln net.Listener, guestIP netip.Addr, guestPort uint16, allowFrom []netip.Prefix) {
	target := tcpip.FullAddress{
		NIC:  m.nicID,
		Addr: tcpip.AddrFrom4(guestIP.As4()),
		Port: guestPort,
	}
	for {
		clientConn, err := ln.Accept()
		if err != nil {
			return
		}
		srcIP, allowed := m.isSourceAllowed(clientConn.RemoteAddr(), allowFrom)
		m.policy.RecordEvent(NetworkEvent{
			Direction: "ingress",
			Protocol:  "tcp",
			Source:    srcIP.String(),
			Target:    guestIP.String(),
			Port:      guestPort,
			Allowed:   allowed,
			Reason:    ingressReason(allowed),
		})
		if !allowed {
			_ = clientConn.Close()
			continue
		}
		go func(c net.Conn) {
			defer c.Close()
			guestConn, err := gonet.DialTCP(m.stack, target, ipv4.ProtocolNumber)
			if err != nil {
				return
			}
			defer guestConn.Close()
			spliceBidirectional(c, guestConn)
		}(clientConn)
	}
}

func (m *IngressManager) serveUDP(pc net.PacketConn, guestIP netip.Addr, guestPort uint16, allowFrom []netip.Prefix) {
	target := tcpip.FullAddress{
		NIC:  m.nicID,
		Addr: tcpip.AddrFrom4(guestIP.As4()),
		Port: guestPort,
	}
	type udpSession struct {
		guestConn *gonet.UDPConn
		lastSeen  time.Time
	}
	var mu sync.Mutex
	sessions := make(map[string]*udpSession)

	buf := make([]byte, 65535)
	for {
		n, peerAddr, err := pc.ReadFrom(buf)
		if err != nil {
			mu.Lock()
			for _, s := range sessions {
				_ = s.guestConn.Close()
			}
			mu.Unlock()
			return
		}
		srcIP, allowed := m.isSourceAllowed(peerAddr, allowFrom)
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
		key := peerAddr.String()
		mu.Lock()
		sess, exists := sessions[key]
		if !exists {
			gc, err := gonet.DialUDP(m.stack, nil, &target, ipv4.ProtocolNumber)
			if err != nil {
				mu.Unlock()
				continue
			}
			sess = &udpSession{guestConn: gc, lastSeen: time.Now()}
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
			go func(k string, peer net.Addr, c *gonet.UDPConn) {
				rbuf := make([]byte, 65535)
				for {
					_ = c.SetReadDeadline(time.Now().Add(30 * time.Second))
					rn, err := c.Read(rbuf)
					if err != nil {
						_ = c.Close()
						mu.Lock()
						delete(sessions, k)
						mu.Unlock()
						return
					}
					_, _ = pc.WriteTo(rbuf[:rn], peer)
				}
			}(key, peerAddr, gc)
		} else {
			sess.lastSeen = time.Now()
		}
		gc := sess.guestConn
		mu.Unlock()
		_, _ = gc.Write(buf[:n])
	}
}

func ingressReason(allowed bool) string {
	if allowed {
		return "ingress allowed"
	}
	return "ingress source CIDR denied"
}
