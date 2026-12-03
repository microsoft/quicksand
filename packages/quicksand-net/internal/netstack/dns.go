package netstack

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// HostResolver abstracts host DNS resolution for testability.
type HostResolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

const dnsTCPTimeout = 10 * time.Second

// DNSServer answers guest DNS queries on 10.0.2.3:53 (UDP + TCP), enforcing
// egress domain policy and returning synthetic 198.18.x.y A records.
type DNSServer struct {
	policy     *PolicyEngine
	fakeIPs    *FakeIPPool
	resolver   HostResolver
	udpConn    *gonet.UDPConn
	tcpLn      *gonet.TCPListener
	sem        chan struct{}
	cancel     context.CancelFunc
	tcpConnsMu sync.Mutex
	tcpConns   map[net.Conn]struct{}
	closed     bool
}

// StartDNSServer starts UDP and TCP DNS listeners inside s at dnsIP:53.
func StartDNSServer(
	s *stack.Stack,
	nicID tcpip.NICID,
	dnsIP netip.Addr,
	policy *PolicyEngine,
	fakeIPs *FakeIPPool,
	resolver HostResolver,
	maxWorkers int,
) (*DNSServer, error) {
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	if maxWorkers <= 0 {
		maxWorkers = DefaultMaxDNSWorkers
	}
	addr := tcpip.FullAddress{
		NIC:  nicID,
		Addr: tcpip.AddrFrom4(dnsIP.As4()),
		Port: 53,
	}

	udpConn, err := gonet.DialUDP(s, &addr, nil, ipv4.ProtocolNumber)
	if err != nil {
		return nil, err
	}
	tcpLn, err := gonet.ListenTCP(s, addr, ipv4.ProtocolNumber)
	if err != nil {
		_ = udpConn.Close()
		return nil, err
	}

	ctx, cancel := context.WithCancel(context.Background())
	srv := &DNSServer{
		policy:   policy,
		fakeIPs:  fakeIPs,
		resolver: resolver,
		udpConn:  udpConn,
		tcpLn:    tcpLn,
		sem:      make(chan struct{}, maxWorkers),
		cancel:   cancel,
		tcpConns: make(map[net.Conn]struct{}),
	}
	go srv.serveUDP(ctx)
	go srv.serveTCP(ctx)
	return srv, nil
}

// Close shuts down both DNS listeners and terminates active TCP DNS sessions.
func (d *DNSServer) Close() {
	d.cancel()
	if d.udpConn != nil {
		_ = d.udpConn.Close()
	}
	if d.tcpLn != nil {
		_ = d.tcpLn.Close()
	}
	d.tcpConnsMu.Lock()
	d.closed = true
	conns := make([]net.Conn, 0, len(d.tcpConns))
	for c := range d.tcpConns {
		conns = append(conns, c)
	}
	d.tcpConns = make(map[net.Conn]struct{})
	d.tcpConnsMu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func (d *DNSServer) serveUDP(ctx context.Context) {
	buf := make([]byte, 4096)
	for {
		n, remoteAddr, err := d.udpConn.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Printf("quicksand-net: dns udp read error: %v", err)
			return
		}
		query := make([]byte, n)
		copy(query, buf[:n])
		select {
		case d.sem <- struct{}{}:
			go func(q []byte, peer net.Addr) {
				defer func() { <-d.sem }()
				resp, err := d.HandleQuery(ctx, q)
				if err != nil || len(resp) == 0 {
					return
				}
				_, _ = d.udpConn.WriteTo(resp, peer)
			}(query, remoteAddr)
		default:
			// Concurrency limit reached; respond SERVFAIL without spawning an unbounded goroutine.
			if resp, err := buildDNSServFail(query); err == nil && len(resp) > 0 {
				_, _ = d.udpConn.WriteTo(resp, remoteAddr)
			}
		}
	}
}

func (d *DNSServer) serveTCP(ctx context.Context) {
	for {
		conn, err := d.tcpLn.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Printf("quicksand-net: dns tcp accept error: %v", err)
			return
		}
		select {
		case d.sem <- struct{}{}:
			go func(c net.Conn) {
				defer func() { <-d.sem }()
				d.handleTCPConn(ctx, c)
			}(conn)
		default:
			_ = conn.Close()
		}
	}
}

func (d *DNSServer) handleTCPConn(ctx context.Context, conn net.Conn) {
	d.tcpConnsMu.Lock()
	if d.closed {
		d.tcpConnsMu.Unlock()
		_ = conn.Close()
		return
	}
	d.tcpConns[conn] = struct{}{}
	d.tcpConnsMu.Unlock()

	defer func() {
		d.tcpConnsMu.Lock()
		delete(d.tcpConns, conn)
		d.tcpConnsMu.Unlock()
		_ = conn.Close()
	}()

	var lenBuf [2]byte
	for {
		_ = conn.SetReadDeadline(time.Now().Add(dnsTCPTimeout))
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return
		}
		msgLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if msgLen == 0 || msgLen > 65535 {
			return
		}
		query := make([]byte, msgLen)
		if _, err := io.ReadFull(conn, query); err != nil {
			return
		}
		resp, err := d.HandleQuery(ctx, query)
		if err != nil || len(resp) == 0 {
			return
		}
		binary.BigEndian.PutUint16(lenBuf[:], uint16(len(resp)))
		_ = conn.SetWriteDeadline(time.Now().Add(dnsTCPTimeout))
		if _, err := writeAll(conn, lenBuf[:], resp); err != nil {
			return
		}
	}
}

// HandleQuery processes a single raw DNS wire query and returns the raw wire response.
func (d *DNSServer) HandleQuery(ctx context.Context, raw []byte) ([]byte, error) {
	var p dnsmessage.Parser
	hdr, err := p.Start(raw)
	if err != nil {
		return nil, err
	}
	q, err := p.Question()
	if err != nil {
		return nil, err
	}

	domain := normalizeDomain(q.Name.String())
	dec := d.policy.EvaluateDNS(domain)
	d.policy.RecordEvent(NetworkEvent{
		Direction: "dns",
		Protocol:  q.Type.String(),
		Target:    domain,
		Port:      53,
		Allowed:   dec.Allowed,
		Reason:    dec.Reason,
	})

	if !dec.Allowed {
		return buildDNSResponse(hdr, q, dnsmessage.RCodeRefused, netip.Addr{})
	}

	// Guest network is IPv4-only; return empty NOERROR for non-A queries (AAAA, HTTPS, etc.)
	// after verifying domain policy (preventing DNS tunneling via TXT/AAAA/etc.).
	if q.Type != dnsmessage.TypeA {
		return buildDNSResponse(hdr, q, dnsmessage.RCodeSuccess, netip.Addr{})
	}

	// Verify the domain resolves on the host (honoring OS/VPN/split-DNS) using an
	// absolute FQDN (trailing root dot) so local search domains cannot silently rewrite it.
	lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addrs, err := d.resolver.LookupIPAddr(lookupCtx, toFQDN(domain))
	if err != nil {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			return buildDNSResponse(hdr, q, dnsmessage.RCodeNameError, netip.Addr{})
		}
		return buildDNSResponse(hdr, q, dnsmessage.RCodeServerFailure, netip.Addr{})
	}
	if len(addrs) == 0 {
		return buildDNSResponse(hdr, q, dnsmessage.RCodeNameError, netip.Addr{})
	}

	fakeIP, err := d.fakeIPs.Allocate(domain)
	if err != nil {
		return buildDNSResponse(hdr, q, dnsmessage.RCodeServerFailure, netip.Addr{})
	}
	return buildDNSResponse(hdr, q, dnsmessage.RCodeSuccess, fakeIP)
}

func buildDNSServFail(raw []byte) ([]byte, error) {
	var p dnsmessage.Parser
	hdr, err := p.Start(raw)
	if err != nil {
		return nil, err
	}
	q, err := p.Question()
	if err != nil {
		return nil, err
	}
	return buildDNSResponse(hdr, q, dnsmessage.RCodeServerFailure, netip.Addr{})
}

func buildDNSResponse(
	reqHdr dnsmessage.Header,
	q dnsmessage.Question,
	rcode dnsmessage.RCode,
	answerIP netip.Addr,
) ([]byte, error) {
	respHdr := dnsmessage.Header{
		ID:                 reqHdr.ID,
		Response:           true,
		RecursionDesired:   reqHdr.RecursionDesired,
		RecursionAvailable: true,
		RCode:              rcode,
	}
	b := dnsmessage.NewBuilder(nil, respHdr)
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(q); err != nil {
		return nil, err
	}
	if rcode == dnsmessage.RCodeSuccess && answerIP.IsValid() && answerIP.Is4() {
		if err := b.StartAnswers(); err != nil {
			return nil, err
		}
		if err := b.AResource(
			dnsmessage.ResourceHeader{
				Name:  q.Name,
				Type:  dnsmessage.TypeA,
				Class: dnsmessage.ClassINET,
				TTL:   FakeIPDNSTTLSeconds,
			},
			dnsmessage.AResource{A: answerIP.As4()},
		); err != nil {
			return nil, err
		}
	}
	return b.Finish()
}
