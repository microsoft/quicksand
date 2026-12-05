package netstack

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"strings"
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

// ExtendedHostResolver is optionally implemented by HostResolver (including
// *net.Resolver) to serve non-address records (SRV, TXT, MX, NS, CNAME, PTR)
// under unrestricted policies such as NetworkPolicy.FULL.
type ExtendedHostResolver interface {
	HostResolver
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
	LookupSRV(ctx context.Context, service, proto, name string) (string, []*net.SRV, error)
	LookupNS(ctx context.Context, name string) ([]*net.NS, error)
	LookupCNAME(ctx context.Context, host string) (string, error)
	LookupAddr(ctx context.Context, addr string) ([]string, error)
}

// RawTXTResolver is optionally implemented by a HostResolver to preserve
// individual RFC 1035 <character-string> boundaries inside each TXT RR instead
// of concatenating them into a single string.
type RawTXTResolver interface {
	LookupTXTSegments(ctx context.Context, name string) ([][]string, error)
}

// WireDNSResolver is optionally implemented by a HostResolver that queries
// upstream DNS over the wire, exposing per-record upstream TTLs and explicit
// wire NXDOMAIN responses for non-address records.
type WireDNSResolver interface {
	LookupWireNonAddress(ctx context.Context, name string, qtype dnsmessage.Type) (*wireDNSAnswer, error)
}

const (
	dnsTCPTimeout    = 10 * time.Second
	dnsUDPMaxPayload = 512
	dnsTCPMaxPayload = 65535
)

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
		resolver = defaultHostResolver()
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
				resp, err := d.handleQuery(ctx, q, dnsUDPMaxPayload)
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
		if len(resp) > dnsTCPMaxPayload {
			fallback, ferr := buildDNSServFail(query)
			if ferr != nil || len(fallback) == 0 || len(fallback) > dnsTCPMaxPayload {
				return
			}
			resp = fallback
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
	return d.handleQuery(ctx, raw, 0)
}

func (d *DNSServer) handleQuery(ctx context.Context, raw []byte, maxUDPBytes int) ([]byte, error) {
	var p dnsmessage.Parser
	hdr, err := p.Start(raw)
	if err != nil {
		return nil, err
	}
	if hdr.Response {
		// Ignore DNS response packets (QR=1) delivered to the guest-facing
		// listener so replies cannot trigger upstream lookups or reply loops.
		return nil, nil
	}
	if hdr.OpCode != 0 {
		d.policy.RecordEvent(NetworkEvent{
			Direction: "dns",
			Protocol:  fmt.Sprintf("opcode:%d", hdr.OpCode),
			Target:    "",
			Port:      53,
			Allowed:   false,
			Reason:    fmt.Sprintf("unsupported DNS opcode %d", hdr.OpCode),
		})
		return buildDNSHeaderError(hdr, dnsmessage.RCodeNotImplemented)
	}
	q, err := p.Question()
	if err != nil {
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			return buildDNSHeaderError(hdr, dnsmessage.RCodeFormatError)
		}
		return nil, err
	}
	if _, nextErr := p.Question(); !errors.Is(nextErr, dnsmessage.ErrSectionDone) {
		// RFC 9619: reject QUERY messages with QDCOUNT > 1 (or malformed extra
		// questions) with FORMERR and QDCOUNT=0 rather than answering only Q1.
		d.policy.RecordEvent(NetworkEvent{
			Direction: "dns",
			Protocol:  q.Type.String(),
			Target:    normalizeDomain(q.Name.String()),
			Port:      53,
			Allowed:   false,
			Reason:    "multiple DNS questions not supported",
		})
		return buildDNSHeaderError(hdr, dnsmessage.RCodeFormatError)
	}

	rawName := q.Name.String()
	domain := normalizeDomain(rawName)
	lookupFQDN := toFQDN(domain)
	if lookupFQDN == "" && rawName == "." {
		lookupFQDN = "."
	}
	auditTarget := domain
	if auditTarget == "" && rawName == "." {
		auditTarget = "."
	}

	// Only ClassINET (IN) queries are supported; reject CHAOS/HESIOD/etc.
	// before policy/host DNS dispatch to prevent non-IN probes leaking to host DNS.
	if q.Class != dnsmessage.ClassINET {
		d.policy.RecordEvent(NetworkEvent{
			Direction: "dns",
			Protocol:  q.Type.String(),
			Target:    auditTarget,
			Port:      53,
			Allowed:   false,
			Reason:    fmt.Sprintf("unsupported DNS class %s", q.Class),
		})
		return buildDNSResponse(hdr, q, dnsmessage.RCodeNotImplemented, netip.Addr{})
	}

	// Handle reverse lookups for synthetic Fake-IPs (198.18.0.0/15) locally
	// from the per-sandbox mapping before egress policy evaluation: these never
	// touch host DNS and should work under restricted allowlists/MOUNTS_ONLY.
	if q.Type == dnsmessage.TypePTR {
		if ipStr, ok := parseReverseDNSName(domain); ok {
			if ip, perr := netip.ParseAddr(ipStr); perr == nil && IsFakeIP(ip) {
				d.policy.RecordEvent(NetworkEvent{
					Direction: "dns",
					Protocol:  q.Type.String(),
					Target:    auditTarget,
					Port:      53,
					Allowed:   true,
					Reason:    "local fake-IP reverse lookup",
				})
				resp, err := buildFakeIPPTRResponse(hdr, q, d.fakeIPs, ip)
				if err != nil {
					return nil, err
				}
				if maxUDPBytes > 0 && len(resp) > maxUDPBytes {
					return buildTruncatedDNSResponse(hdr, q)
				}
				if maxUDPBytes == 0 && len(resp) > dnsTCPMaxPayload {
					return buildDNSResponse(hdr, q, dnsmessage.RCodeServerFailure, netip.Addr{})
				}
				return resp, nil
			}
		}
	}

	dec := d.policy.EvaluateDNS(domain)
	if !dec.Allowed {
		d.policy.RecordEvent(NetworkEvent{
			Direction: "dns",
			Protocol:  q.Type.String(),
			Target:    auditTarget,
			Port:      53,
			Allowed:   false,
			Reason:    dec.Reason,
		})
		return buildDNSResponse(hdr, q, dnsmessage.RCodeRefused, netip.Addr{})
	}

	// Guest network is IPv4-only: AAAA always returns empty NOERROR so guests
	// immediately use IPv4 instead of attempting unreachable IPv6 routes.
	if q.Type == dnsmessage.TypeAAAA {
		d.policy.RecordEvent(NetworkEvent{
			Direction: "dns",
			Protocol:  q.Type.String(),
			Target:    auditTarget,
			Port:      53,
			Allowed:   true,
			Reason:    dec.Reason,
		})
		return buildDNSResponse(hdr, q, dnsmessage.RCodeSuccess, netip.Addr{})
	}

	// Non-A records (SRV, TXT, MX, NS, CNAME, PTR): suppressed on restricted
	// policies to prevent DNS tunneling/exfiltration, and forwarded via the
	// host resolver under unrestricted policies such as NetworkPolicy.FULL.
	if q.Type != dnsmessage.TypeA {
		if !d.policy.AllowNonAddressDNS() {
			d.policy.RecordEvent(NetworkEvent{
				Direction: "dns",
				Protocol:  q.Type.String(),
				Target:    auditTarget,
				Port:      53,
				Allowed:   true,
				Reason:    dec.Reason,
			})
			return buildDNSResponse(hdr, q, dnsmessage.RCodeSuccess, netip.Addr{})
		}
		ext, ok := d.resolver.(ExtendedHostResolver)
		if !ok {
			d.policy.RecordEvent(NetworkEvent{
				Direction: "dns",
				Protocol:  q.Type.String(),
				Target:    auditTarget,
				Port:      53,
				Allowed:   true,
				Reason:    dec.Reason,
			})
			return buildDNSResponse(hdr, q, dnsmessage.RCodeSuccess, netip.Addr{})
		}
		// RFC 1034 §4.3.1: do not perform recursive upstream resolution when the
		// client explicitly cleared the Recursion Desired (RD) bit.
		if !hdr.RecursionDesired {
			d.policy.RecordEvent(NetworkEvent{
				Direction: "dns",
				Protocol:  q.Type.String(),
				Target:    auditTarget,
				Port:      53,
				Allowed:   false,
				Reason:    "non-recursive DNS query refused (RD=0)",
			})
			return buildDNSResponse(hdr, q, dnsmessage.RCodeRefused, netip.Addr{})
		}
		d.policy.RecordEvent(NetworkEvent{
			Direction: "dns",
			Protocol:  q.Type.String(),
			Target:    auditTarget,
			Port:      53,
			Allowed:   true,
			Reason:    dec.Reason,
		})
		resp, err := resolveNonAddressDNS(ctx, ext, hdr, q, domain, lookupFQDN)
		if err != nil {
			return nil, err
		}
		if maxUDPBytes > 0 && len(resp) > maxUDPBytes {
			return buildTruncatedDNSResponse(hdr, q)
		}
		if maxUDPBytes == 0 && len(resp) > dnsTCPMaxPayload {
			return buildDNSResponse(hdr, q, dnsmessage.RCodeServerFailure, netip.Addr{})
		}
		return resp, nil
	}

	// RFC 1034 §4.3.1: do not perform recursive upstream resolution when the
	// client explicitly cleared the Recursion Desired (RD) bit.
	if !hdr.RecursionDesired {
		d.policy.RecordEvent(NetworkEvent{
			Direction: "dns",
			Protocol:  q.Type.String(),
			Target:    auditTarget,
			Port:      53,
			Allowed:   false,
			Reason:    "non-recursive DNS query refused (RD=0)",
		})
		return buildDNSResponse(hdr, q, dnsmessage.RCodeRefused, netip.Addr{})
	}

	d.policy.RecordEvent(NetworkEvent{
		Direction: "dns",
		Protocol:  q.Type.String(),
		Target:    auditTarget,
		Port:      53,
		Allowed:   true,
		Reason:    dec.Reason,
	})

	// Verify the domain resolves on the host (honoring OS/VPN/split-DNS) using an
	// absolute FQDN (trailing root dot) so local search domains cannot silently rewrite it.
	// Note: Go's net.DNSError.IsNotFound conflates NXDOMAIN and NODATA (e.g. an existing
	// TXT/SRV-only name with no A/AAAA records). Return empty NOERROR (NODATA) rather than
	// NXDOMAIN so we never poison negative caches for existing non-address names.
	lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addrs, err := d.resolver.LookupIPAddr(lookupCtx, lookupFQDN)
	if err != nil {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			return buildDNSResponse(hdr, q, dnsmessage.RCodeSuccess, netip.Addr{})
		}
		return buildDNSResponse(hdr, q, dnsmessage.RCodeServerFailure, netip.Addr{})
	}
	if len(addrs) == 0 || domain == "" {
		return buildDNSResponse(hdr, q, dnsmessage.RCodeSuccess, netip.Addr{})
	}

	fakeIP, err := d.fakeIPs.Allocate(domain)
	if err != nil {
		return buildDNSResponse(hdr, q, dnsmessage.RCodeServerFailure, netip.Addr{})
	}
	return buildDNSResponse(hdr, q, dnsmessage.RCodeSuccess, fakeIP)
}

func resolveNonAddressDNS(
	ctx context.Context,
	ext ExtendedHostResolver,
	reqHdr dnsmessage.Header,
	q dnsmessage.Question,
	domain string,
	fqdn string,
) ([]byte, error) {
	lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	mapLookupErr := func(err error) ([]byte, error) {
		// Authoritative wire NXDOMAIN is preserved verbatim (including any
		// preceding CNAME chain per RFC 2308 §2.1) so guests distinguish a
		// nonexistent alias from a dangling CNAME target. Native net.Resolver
		// IsNotFound conflates NXDOMAIN and NODATA, so map it conservatively
		// to empty NOERROR.
		var nxErr *wireNXDOMAINError
		if errors.As(err, &nxErr) {
			if len(nxErr.cnameChain) > 0 || nxErr.authoritySOA != nil {
				return buildDNSNegativeResponse(
					reqHdr, q, dnsmessage.RCodeNameError, nxErr.cnameChain, nxErr.authoritySOA,
				)
			}
			return buildDNSResponse(reqHdr, q, dnsmessage.RCodeNameError, netip.Addr{})
		}
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			return buildDNSResponse(reqHdr, q, dnsmessage.RCodeSuccess, netip.Addr{})
		}
		return buildDNSResponse(reqHdr, q, dnsmessage.RCodeServerFailure, netip.Addr{})
	}

	startBuilder := func() (*dnsmessage.Builder, error) {
		respHdr := dnsmessage.Header{
			ID:                 reqHdr.ID,
			Response:           true,
			RecursionDesired:   reqHdr.RecursionDesired,
			RecursionAvailable: true,
			RCode:              dnsmessage.RCodeSuccess,
		}
		b := dnsmessage.NewBuilder(nil, respHdr)
		b.EnableCompression()
		if err := b.StartQuestions(); err != nil {
			return nil, err
		}
		if err := b.Question(q); err != nil {
			return nil, err
		}
		if err := b.StartAnswers(); err != nil {
			return nil, err
		}
		return &b, nil
	}

	// Native net.Resolver APIs do not expose upstream record TTLs; use TTL=0
	// so guests do not cache non-address answers longer than authoritative TTLs.
	// WireDNSResolver implementations supply exact per-record upstream TTLs.
	rrHdrOwnerTTL := func(owner dnsmessage.Name, t dnsmessage.Type, ttl uint32) dnsmessage.ResourceHeader {
		return dnsmessage.ResourceHeader{
			Name:  owner,
			Type:  t,
			Class: dnsmessage.ClassINET,
			TTL:   ttl,
		}
	}
	rrHdrTTL := func(t dnsmessage.Type, ttl uint32) dnsmessage.ResourceHeader {
		return rrHdrOwnerTTL(q.Name, t, ttl)
	}
	rrHdr := func(t dnsmessage.Type) dnsmessage.ResourceHeader {
		return rrHdrTTL(t, 0)
	}
	ttlAt := func(ttls []uint32, i int) uint32 {
		if i < len(ttls) {
			return ttls[i]
		}
		return 0
	}

	// Prefer direct wire queries when supported so upstream TTLs, arbitrary PTR
	// owner names (such as RFC 6763 DNS-SD browse queries), and explicit NXDOMAIN
	// responses are preserved faithfully for non-address records.
	if wireRes, ok := ext.(WireDNSResolver); ok {
		switch q.Type {
		case dnsmessage.TypeTXT, dnsmessage.TypeMX, dnsmessage.TypeSRV, dnsmessage.TypeNS, dnsmessage.TypeCNAME, dnsmessage.TypePTR:
			ans, err := wireRes.LookupWireNonAddress(lookupCtx, fqdn, q.Type)
			if err == nil && ans != nil {
				isNegative := ans.count(q.Type) == 0 ||
					(q.Type == dnsmessage.TypeCNAME && ans.CNAME != "" && normalizeDomain(ans.CNAME) == domain)
				if isNegative && (len(ans.CNAMEChain) > 0 || ans.AuthoritySOA != nil) {
					var chain []wireCNAMEHop
					if q.Type != dnsmessage.TypeCNAME {
						chain = ans.CNAMEChain
					}
					return buildDNSNegativeResponse(
						reqHdr, q, dnsmessage.RCodeSuccess, chain, ans.AuthoritySOA,
					)
				}
				b, err := startBuilder()
				if err != nil {
					return nil, err
				}
				recordOwner := q.Name
				if q.Type != dnsmessage.TypeCNAME && len(ans.CNAMEChain) > 0 {
					recordOwner, err = appendCNAMEChain(b, q.Name, ans.CNAMEChain)
					if err != nil {
						return nil, err
					}
				}
				switch q.Type {
				case dnsmessage.TypeTXT:
					for i, segs := range ans.TXT {
						if err := b.TXTResource(rrHdrOwnerTTL(recordOwner, dnsmessage.TypeTXT, ttlAt(ans.TXTTTL, i)), dnsmessage.TXTResource{
							TXT: normalizeTXTSegments(segs),
						}); err != nil {
							return nil, err
						}
					}
				case dnsmessage.TypeMX:
					for i, rec := range ans.MX {
						if rec == nil {
							continue
						}
						mxName, err := toDNSName(rec.Host)
						if err != nil {
							continue
						}
						if err := b.MXResource(rrHdrOwnerTTL(recordOwner, dnsmessage.TypeMX, ttlAt(ans.MXTTL, i)), dnsmessage.MXResource{
							Pref: rec.Pref,
							MX:   mxName,
						}); err != nil {
							return nil, err
						}
					}
				case dnsmessage.TypeSRV:
					for i, rec := range ans.SRV {
						if rec == nil {
							continue
						}
						targetName, err := toDNSName(rec.Target)
						if err != nil {
							continue
						}
						if err := b.SRVResource(rrHdrOwnerTTL(recordOwner, dnsmessage.TypeSRV, ttlAt(ans.SRVTTL, i)), dnsmessage.SRVResource{
							Priority: rec.Priority,
							Weight:   rec.Weight,
							Port:     rec.Port,
							Target:   targetName,
						}); err != nil {
							return nil, err
						}
					}
				case dnsmessage.TypeNS:
					for i, rec := range ans.NS {
						if rec == nil {
							continue
						}
						nsName, err := toDNSName(rec.Host)
						if err != nil {
							continue
						}
						if err := b.NSResource(rrHdrOwnerTTL(recordOwner, dnsmessage.TypeNS, ttlAt(ans.NSTTL, i)), dnsmessage.NSResource{
							NS: nsName,
						}); err != nil {
							return nil, err
						}
					}
				case dnsmessage.TypeCNAME:
					if ans.CNAME != "" && normalizeDomain(ans.CNAME) != domain {
						if cn, err := toDNSName(ans.CNAME); err == nil {
							if err := b.CNAMEResource(rrHdrTTL(dnsmessage.TypeCNAME, ans.CNAMETTL), dnsmessage.CNAMEResource{
								CNAME: cn,
							}); err != nil {
								return nil, err
							}
						}
					}
				case dnsmessage.TypePTR:
					for i, name := range ans.PTR {
						ptrName, err := toDNSName(name)
						if err != nil {
							continue
						}
						if err := b.PTRResource(rrHdrOwnerTTL(recordOwner, dnsmessage.TypePTR, ttlAt(ans.PTRTTL, i)), dnsmessage.PTRResource{
							PTR: ptrName,
						}); err != nil {
							return nil, err
						}
					}
				}
				return b.Finish()
			}
			if err != nil && !errors.Is(err, errWireUnsupportedType) {
				return mapLookupErr(err)
			}
		}
	}

	switch q.Type {
	case dnsmessage.TypeTXT:
		if rawTXT, ok := ext.(RawTXTResolver); ok {
			records, err := rawTXT.LookupTXTSegments(lookupCtx, fqdn)
			if err != nil {
				return mapLookupErr(err)
			}
			b, err := startBuilder()
			if err != nil {
				return nil, err
			}
			for _, segs := range records {
				if err := b.TXTResource(rrHdr(dnsmessage.TypeTXT), dnsmessage.TXTResource{
					TXT: normalizeTXTSegments(segs),
				}); err != nil {
					return nil, err
				}
			}
			return b.Finish()
		}
		records, err := ext.LookupTXT(lookupCtx, fqdn)
		if err != nil {
			return mapLookupErr(err)
		}
		b, err := startBuilder()
		if err != nil {
			return nil, err
		}
		for _, rec := range records {
			if err := b.TXTResource(rrHdr(dnsmessage.TypeTXT), dnsmessage.TXTResource{
				TXT: splitTXTStrings(rec),
			}); err != nil {
				return nil, err
			}
		}
		return b.Finish()

	case dnsmessage.TypeMX:
		records, err := ext.LookupMX(lookupCtx, fqdn)
		if err != nil {
			return mapLookupErr(err)
		}
		b, err := startBuilder()
		if err != nil {
			return nil, err
		}
		for _, rec := range records {
			if rec == nil {
				continue
			}
			mxName, err := toDNSName(rec.Host)
			if err != nil {
				continue
			}
			if err := b.MXResource(rrHdr(dnsmessage.TypeMX), dnsmessage.MXResource{
				Pref: rec.Pref,
				MX:   mxName,
			}); err != nil {
				return nil, err
			}
		}
		return b.Finish()

	case dnsmessage.TypeSRV:
		_, records, err := ext.LookupSRV(lookupCtx, "", "", fqdn)
		if err != nil {
			return mapLookupErr(err)
		}
		b, err := startBuilder()
		if err != nil {
			return nil, err
		}
		for _, rec := range records {
			if rec == nil {
				continue
			}
			targetName, err := toDNSName(rec.Target)
			if err != nil {
				continue
			}
			if err := b.SRVResource(rrHdr(dnsmessage.TypeSRV), dnsmessage.SRVResource{
				Priority: rec.Priority,
				Weight:   rec.Weight,
				Port:     rec.Port,
				Target:   targetName,
			}); err != nil {
				return nil, err
			}
		}
		return b.Finish()

	case dnsmessage.TypeNS:
		records, err := ext.LookupNS(lookupCtx, fqdn)
		if err != nil {
			return mapLookupErr(err)
		}
		b, err := startBuilder()
		if err != nil {
			return nil, err
		}
		for _, rec := range records {
			if rec == nil {
				continue
			}
			nsName, err := toDNSName(rec.Host)
			if err != nil {
				continue
			}
			if err := b.NSResource(rrHdr(dnsmessage.TypeNS), dnsmessage.NSResource{
				NS: nsName,
			}); err != nil {
				return nil, err
			}
		}
		return b.Finish()

	case dnsmessage.TypeCNAME:
		cname, err := ext.LookupCNAME(lookupCtx, fqdn)
		if err != nil {
			return mapLookupErr(err)
		}
		b, err := startBuilder()
		if err != nil {
			return nil, err
		}
		if normalizeDomain(cname) != domain {
			if cn, err := toDNSName(cname); err == nil {
				if err := b.CNAMEResource(rrHdr(dnsmessage.TypeCNAME), dnsmessage.CNAMEResource{
					CNAME: cn,
				}); err != nil {
					return nil, err
				}
			}
		}
		return b.Finish()

	case dnsmessage.TypePTR:
		ipStr, ok := parseReverseDNSName(domain)
		if !ok {
			// Fallback ExtendedHostResolver.LookupAddr only accepts IP strings;
			// return empty NOERROR rather than fabricating NXDOMAIN for valid
			// non-reverse PTR owner names (e.g. DNS-SD).
			return buildDNSResponse(reqHdr, q, dnsmessage.RCodeSuccess, netip.Addr{})
		}
		names, err := ext.LookupAddr(lookupCtx, ipStr)
		if err != nil {
			return mapLookupErr(err)
		}
		b, err := startBuilder()
		if err != nil {
			return nil, err
		}
		for _, name := range names {
			ptrName, err := toDNSName(name)
			if err != nil {
				continue
			}
			if err := b.PTRResource(rrHdr(dnsmessage.TypePTR), dnsmessage.PTRResource{
				PTR: ptrName,
			}); err != nil {
				return nil, err
			}
		}
		return b.Finish()

	default:
		return buildDNSResponse(reqHdr, q, dnsmessage.RCodeSuccess, netip.Addr{})
	}
}

func buildFakeIPPTRResponse(
	reqHdr dnsmessage.Header,
	q dnsmessage.Question,
	fakeIPs *FakeIPPool,
	ip netip.Addr,
) ([]byte, error) {
	mappedDomain, ttl, found := fakeIPs.LookupWithTTL(ip)
	if !found {
		return buildDNSResponse(reqHdr, q, dnsmessage.RCodeNameError, netip.Addr{})
	}
	ptrName, err := toDNSName(mappedDomain)
	if err != nil {
		return buildDNSResponse(reqHdr, q, dnsmessage.RCodeServerFailure, netip.Addr{})
	}
	respHdr := dnsmessage.Header{
		ID:                 reqHdr.ID,
		Response:           true,
		Authoritative:      true,
		RecursionDesired:   reqHdr.RecursionDesired,
		RecursionAvailable: true,
		RCode:              dnsmessage.RCodeSuccess,
	}
	b := dnsmessage.NewBuilder(nil, respHdr)
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(q); err != nil {
		return nil, err
	}
	if err := b.StartAnswers(); err != nil {
		return nil, err
	}
	if err := b.PTRResource(
		dnsmessage.ResourceHeader{
			Name:  q.Name,
			Type:  dnsmessage.TypePTR,
			Class: dnsmessage.ClassINET,
			TTL:   ttl,
		},
		dnsmessage.PTRResource{PTR: ptrName},
	); err != nil {
		return nil, err
	}
	return b.Finish()
}

func toDNSName(host string) (dnsmessage.Name, error) {
	host = strings.TrimSpace(host)
	if host == "" || host == "." {
		return dnsmessage.NewName(".")
	}
	if !strings.HasSuffix(host, ".") {
		host += "."
	}
	return dnsmessage.NewName(host)
}

func splitTXTStrings(s string) []string {
	if len(s) <= 255 {
		return []string{s}
	}
	chunks := make([]string, 0, (len(s)+254)/255)
	for len(s) > 255 {
		chunks = append(chunks, s[:255])
		s = s[255:]
	}
	if len(s) > 0 {
		chunks = append(chunks, s)
	}
	return chunks
}

// normalizeTXTSegments preserves distinct <character-string> boundaries inside a
// single TXT RR while splitting any individual oversized segment (>255 bytes).
func normalizeTXTSegments(segs []string) []string {
	if len(segs) == 0 {
		return []string{""}
	}
	out := make([]string, 0, len(segs))
	for _, s := range segs {
		out = append(out, splitTXTStrings(s)...)
	}
	return out
}

func parseReverseDNSName(domain string) (string, bool) {
	if strings.HasSuffix(domain, ".in-addr.arpa") {
		prefix := strings.TrimSuffix(domain, ".in-addr.arpa")
		parts := strings.Split(prefix, ".")
		if len(parts) != 4 {
			return "", false
		}
		ipStr := parts[3] + "." + parts[2] + "." + parts[1] + "." + parts[0]
		addr, err := netip.ParseAddr(ipStr)
		if err != nil || !addr.Is4() {
			return "", false
		}
		return addr.String(), true
	}
	if strings.HasSuffix(domain, ".ip6.arpa") {
		prefix := strings.TrimSuffix(domain, ".ip6.arpa")
		parts := strings.Split(prefix, ".")
		if len(parts) != 32 {
			return "", false
		}
		var sb strings.Builder
		sb.Grow(39)
		for i := 31; i >= 0; i-- {
			if len(parts[i]) != 1 {
				return "", false
			}
			sb.WriteString(parts[i])
			if i > 0 && i%4 == 0 {
				sb.WriteByte(':')
			}
		}
		addr, err := netip.ParseAddr(sb.String())
		if err != nil || !addr.Is6() {
			return "", false
		}
		return addr.String(), true
	}
	return "", false
}

func buildTruncatedDNSResponse(reqHdr dnsmessage.Header, q dnsmessage.Question) ([]byte, error) {
	respHdr := dnsmessage.Header{
		ID:                 reqHdr.ID,
		Response:           true,
		Truncated:          true,
		RecursionDesired:   reqHdr.RecursionDesired,
		RecursionAvailable: true,
		RCode:              dnsmessage.RCodeSuccess,
	}
	b := dnsmessage.NewBuilder(nil, respHdr)
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(q); err != nil {
		return nil, err
	}
	return b.Finish()
}

func buildDNSHeaderError(reqHdr dnsmessage.Header, rcode dnsmessage.RCode) ([]byte, error) {
	respHdr := dnsmessage.Header{
		ID:                 reqHdr.ID,
		Response:           true,
		OpCode:             reqHdr.OpCode,
		RecursionDesired:   reqHdr.RecursionDesired,
		RecursionAvailable: true,
		RCode:              rcode,
	}
	b := dnsmessage.NewBuilder(nil, respHdr)
	return b.Finish()
}

func buildDNSServFail(raw []byte) ([]byte, error) {
	var p dnsmessage.Parser
	hdr, err := p.Start(raw)
	if err != nil {
		return nil, err
	}
	if hdr.Response {
		return nil, nil
	}
	if hdr.OpCode != 0 {
		return buildDNSHeaderError(hdr, dnsmessage.RCodeServerFailure)
	}
	q, err := p.Question()
	if err != nil {
		return buildDNSHeaderError(hdr, dnsmessage.RCodeServerFailure)
	}
	if _, nextErr := p.Question(); !errors.Is(nextErr, dnsmessage.ErrSectionDone) {
		return buildDNSHeaderError(hdr, dnsmessage.RCodeServerFailure)
	}
	return buildDNSResponse(hdr, q, dnsmessage.RCodeServerFailure, netip.Addr{})
}

func appendCNAMEChain(b *dnsmessage.Builder, qname dnsmessage.Name, chain []wireCNAMEHop) (dnsmessage.Name, error) {
	lastTarget := qname
	for i, hop := range chain {
		ownerName := qname
		if i > 0 {
			var err error
			ownerName, err = toDNSName(hop.Owner)
			if err != nil {
				return dnsmessage.Name{}, err
			}
		}
		targetName, err := toDNSName(hop.Target)
		if err != nil {
			return dnsmessage.Name{}, err
		}
		if err := b.CNAMEResource(
			dnsmessage.ResourceHeader{
				Name:  ownerName,
				Type:  dnsmessage.TypeCNAME,
				Class: dnsmessage.ClassINET,
				TTL:   hop.TTL,
			},
			dnsmessage.CNAMEResource{CNAME: targetName},
		); err != nil {
			return dnsmessage.Name{}, err
		}
		lastTarget = targetName
	}
	return lastTarget, nil
}

func appendAuthoritySOA(b *dnsmessage.Builder, soa *wireSOA) error {
	if soa == nil {
		return nil
	}
	ownerName, err := toDNSName(soa.Name)
	if err != nil {
		return nil
	}
	nsName, err := toDNSName(soa.NS)
	if err != nil {
		return nil
	}
	mboxName, err := toDNSName(soa.MBox)
	if err != nil {
		return nil
	}
	if err := b.StartAuthorities(); err != nil {
		return err
	}
	return b.SOAResource(
		dnsmessage.ResourceHeader{
			Name:  ownerName,
			Type:  dnsmessage.TypeSOA,
			Class: dnsmessage.ClassINET,
			TTL:   soa.TTL,
		},
		dnsmessage.SOAResource{
			NS:      nsName,
			MBox:    mboxName,
			Serial:  soa.Serial,
			Refresh: soa.Refresh,
			Retry:   soa.Retry,
			Expire:  soa.Expire,
			MinTTL:  soa.MinTTL,
		},
	)
}

func buildDNSNegativeResponse(
	reqHdr dnsmessage.Header,
	q dnsmessage.Question,
	rcode dnsmessage.RCode,
	chain []wireCNAMEHop,
	soa *wireSOA,
) ([]byte, error) {
	respHdr := dnsmessage.Header{
		ID:                 reqHdr.ID,
		Response:           true,
		OpCode:             reqHdr.OpCode,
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
	if len(chain) > 0 {
		if err := b.StartAnswers(); err != nil {
			return nil, err
		}
		if _, err := appendCNAMEChain(&b, q.Name, chain); err != nil {
			return nil, err
		}
	}
	if err := appendAuthoritySOA(&b, soa); err != nil {
		return nil, err
	}
	return b.Finish()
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
		OpCode:             reqHdr.OpCode,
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
