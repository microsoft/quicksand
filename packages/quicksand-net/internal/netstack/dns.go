package netstack

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/net/netutil"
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
// when an all-port public egress allow rule (Egress.allow(PUBLIC)) applies.
type ExtendedHostResolver interface {
	HostResolver
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
	LookupSRV(ctx context.Context, service, proto, name string) (string, []*net.SRV, error)
	LookupNS(ctx context.Context, name string) ([]*net.NS, error)
	LookupCNAME(ctx context.Context, host string) (string, error)
	LookupAddr(ctx context.Context, addr string) ([]string, error)
}

const (
	dnsTCPTimeout    = 10 * time.Second
	dnsUDPMaxPayload = 512
	dnsTCPMaxPayload = 65535
)

// DNSServer answers guest DNS queries on 10.0.2.3:53 (UDP + TCP) using
// github.com/miekg/dns, enforcing egress domain policy and returning synthetic
// 198.18.x.y A records.
type DNSServer struct {
	policy      *PolicyEngine
	fakeIPs     *FakeIPPool
	resolver    HostResolver
	guestSubnet netip.Prefix
	udpSrv      *dns.Server
	tcpSrv      *dns.Server
	udpConn     *gonet.UDPConn
	tcpLn       net.Listener
	sem         chan struct{}
	ctx         context.Context
	cancel      context.CancelFunc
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
		policy:      policy,
		fakeIPs:     fakeIPs,
		resolver:    resolver,
		guestSubnet: netip.PrefixFrom(dnsIP.Unmap(), DefaultSubnetBits).Masked(),
		udpConn:     udpConn,
		tcpLn:       tcpLn,
		sem:         make(chan struct{}, maxWorkers),
		ctx:         ctx,
		cancel:      cancel,
	}

	udpReady := make(chan struct{})
	udpErrCh := make(chan error, 1)
	srv.udpSrv = &dns.Server{
		PacketConn:        udpConn,
		Handler:           srv,
		UDPSize:           dnsUDPMaxPayload,
		NotifyStartedFunc: func() { close(udpReady) },
	}
	go func() {
		udpErrCh <- srv.udpSrv.ActivateAndServe()
	}()
	select {
	case <-udpReady:
	case err := <-udpErrCh:
		cancel()
		_ = udpConn.Close()
		_ = tcpLn.Close()
		return nil, fmt.Errorf("start UDP DNS server: %w", err)
	}

	limitedTCPLn := &writeTimeoutListener{
		Listener: netutil.LimitListener(tcpLn, maxWorkers),
		timeout:  dnsTCPTimeout,
	}
	srv.tcpLn = limitedTCPLn

	tcpReady := make(chan struct{})
	tcpErrCh := make(chan error, 1)
	srv.tcpSrv = &dns.Server{
		Listener:          limitedTCPLn,
		Handler:           srv,
		ReadTimeout:       dnsTCPTimeout,
		WriteTimeout:      dnsTCPTimeout,
		IdleTimeout:       func() time.Duration { return dnsTCPTimeout },
		NotifyStartedFunc: func() { close(tcpReady) },
	}
	go func() {
		tcpErrCh <- srv.tcpSrv.ActivateAndServe()
	}()
	select {
	case <-tcpReady:
	case err := <-tcpErrCh:
		srv.Close()
		return nil, fmt.Errorf("start TCP DNS server: %w", err)
	}

	return srv, nil
}

// Close shuts down both DNS listeners and terminates active TCP DNS sessions.
func (d *DNSServer) Close() {
	d.cancel()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if d.udpSrv != nil {
		_ = d.udpSrv.ShutdownContext(shutdownCtx)
	}
	if d.tcpSrv != nil {
		_ = d.tcpSrv.ShutdownContext(shutdownCtx)
	}
	if d.udpConn != nil {
		_ = d.udpConn.Close()
	}
	if d.tcpLn != nil {
		_ = d.tcpLn.Close()
	}
}

// ServeDNS implements dns.Handler for both UDP and TCP guest DNS requests.
func (d *DNSServer) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	if r == nil || r.Response {
		return
	}
	select {
	case d.sem <- struct{}{}:
		defer func() { <-d.sem }()
	default:
		resp := new(dns.Msg)
		resp.SetRcode(r, dns.RcodeServerFailure)
		resp.RecursionAvailable = true
		_ = w.WriteMsg(resp)
		return
	}

	maxUDPBytes := 0
	if w.LocalAddr() != nil && strings.HasPrefix(w.LocalAddr().Network(), "udp") {
		maxUDPBytes = dnsUDPMaxPayload
		if opt := r.IsEdns0(); opt != nil && int(opt.UDPSize()) > maxUDPBytes {
			maxUDPBytes = min(int(opt.UDPSize()), 4096)
		}
	}

	if resp := d.handleMsg(d.ctx, r, maxUDPBytes); resp != nil {
		_ = w.WriteMsg(resp)
	}
}

func (d *DNSServer) handleMsg(ctx context.Context, r *dns.Msg, maxUDPBytes int) *dns.Msg {
	if r.Opcode != dns.OpcodeQuery {
		d.policy.RecordEvent(NetworkEvent{
			Direction: "dns",
			Protocol:  fmt.Sprintf("opcode:%d", r.Opcode),
			Port:      53,
			Allowed:   false,
			Reason:    fmt.Sprintf("unsupported DNS opcode %d", r.Opcode),
		})
		resp := new(dns.Msg)
		resp.SetRcode(r, dns.RcodeNotImplemented)
		resp.RecursionAvailable = true
		resp.Question = nil
		return resp
	}
	if len(r.Question) == 0 {
		resp := new(dns.Msg)
		resp.SetRcode(r, dns.RcodeFormatError)
		resp.RecursionAvailable = true
		return resp
	}
	q := r.Question[0]
	qTypeName := dnsTypeName(q.Qtype)
	if len(r.Question) > 1 {
		d.policy.RecordEvent(NetworkEvent{
			Direction: "dns",
			Protocol:  qTypeName,
			Target:    normalizeDomain(q.Name),
			Port:      53,
			Allowed:   false,
			Reason:    "multiple DNS questions not supported",
		})
		resp := new(dns.Msg)
		resp.SetRcode(r, dns.RcodeFormatError)
		resp.RecursionAvailable = true
		resp.Question = nil
		return resp
	}

	rawName := q.Name
	domain := normalizeDomain(rawName)
	lookupFQDN := toFQDN(domain)
	if lookupFQDN == "" && rawName == "." {
		lookupFQDN = "."
	}
	auditTarget := domain
	if auditTarget == "" && rawName == "." {
		auditTarget = "."
	}

	reply := func(rcode int) *dns.Msg {
		resp := new(dns.Msg)
		resp.SetRcode(r, rcode)
		resp.RecursionAvailable = true
		resp.Compress = true
		return resp
	}

	if q.Qclass != dns.ClassINET {
		d.policy.RecordEvent(NetworkEvent{
			Direction: "dns",
			Protocol:  qTypeName,
			Target:    auditTarget,
			Port:      53,
			Allowed:   false,
			Reason:    fmt.Sprintf("unsupported DNS class %s", dns.Class(q.Qclass)),
		})
		return reply(dns.RcodeNotImplemented)
	}

	// Answer reverse lookups for synthetic Fake-IPs (198.18.0.0/15) locally
	// without touching host DNS.
	if q.Qtype == dns.TypePTR {
		if ipStr, ok := parseReverseDNSName(domain); ok {
			if ip, perr := netip.ParseAddr(ipStr); perr == nil && IsFakeIP(ip) {
				d.policy.RecordEvent(NetworkEvent{
					Direction: "dns",
					Protocol:  qTypeName,
					Target:    auditTarget,
					Port:      53,
					Allowed:   true,
					Reason:    "local fake-IP reverse lookup",
				})
				return boundDNSMsg(r, buildFakeIPPTRMsg(r, q, d.fakeIPs, ip), maxUDPBytes)
			}
		}
	}

	dec := d.policy.EvaluateDNS(domain)
	if !dec.Allowed {
		d.policy.RecordEvent(NetworkEvent{
			Direction: "dns",
			Protocol:  qTypeName,
			Target:    auditTarget,
			Port:      53,
			Allowed:   false,
			Reason:    dec.Reason,
		})
		return reply(dns.RcodeRefused)
	}

	// Guest network is IPv4-only: return empty NOERROR for AAAA.
	if q.Qtype == dns.TypeAAAA {
		d.policy.RecordEvent(NetworkEvent{
			Direction: "dns",
			Protocol:  qTypeName,
			Target:    auditTarget,
			Port:      53,
			Allowed:   true,
			Reason:    dec.Reason,
		})
		return reply(dns.RcodeSuccess)
	}

	// Non-A records: suppressed on restricted policies to prevent DNS tunneling,
	// forwarded via Go stdlib net.Resolver when unrestricted public egress is active.
	if q.Qtype != dns.TypeA {
		if !d.policy.AllowNonAddressDNS() {
			d.policy.RecordEvent(NetworkEvent{
				Direction: "dns",
				Protocol:  qTypeName,
				Target:    auditTarget,
				Port:      53,
				Allowed:   true,
				Reason:    dec.Reason,
			})
			return reply(dns.RcodeSuccess)
		}
		ext, ok := d.resolver.(ExtendedHostResolver)
		if !ok {
			d.policy.RecordEvent(NetworkEvent{
				Direction: "dns",
				Protocol:  qTypeName,
				Target:    auditTarget,
				Port:      53,
				Allowed:   true,
				Reason:    dec.Reason,
			})
			return reply(dns.RcodeSuccess)
		}
		if !r.RecursionDesired {
			d.policy.RecordEvent(NetworkEvent{
				Direction: "dns",
				Protocol:  qTypeName,
				Target:    auditTarget,
				Port:      53,
				Allowed:   false,
				Reason:    "non-recursive DNS query refused (RD=0)",
			})
			return reply(dns.RcodeRefused)
		}
		if q.Qtype == dns.TypePTR {
			if ipStr, ok := parseReverseDNSName(domain); ok {
				addr, perr := netip.ParseAddr(ipStr)
				if perr != nil ||
					(d.guestSubnet.IsValid() && d.policy.IsAddrInSubnetOrNAT64(addr, d.guestSubnet)) ||
					!d.policy.AllowsReverseDNS(addr) {
					d.policy.RecordEvent(NetworkEvent{
						Direction: "dns",
						Protocol:  qTypeName,
						Target:    auditTarget,
						Port:      53,
						Allowed:   false,
						Reason:    "reverse DNS blocked by egress IP policy",
					})
					return reply(dns.RcodeRefused)
				}
			}
		}
		d.policy.RecordEvent(NetworkEvent{
			Direction: "dns",
			Protocol:  qTypeName,
			Target:    auditTarget,
			Port:      53,
			Allowed:   true,
			Reason:    dec.Reason,
		})
		resp := resolveNonAddressDNS(ctx, ext, r, q, domain, lookupFQDN)
		return boundDNSMsg(r, resp, maxUDPBytes)
	}

	if !r.RecursionDesired {
		d.policy.RecordEvent(NetworkEvent{
			Direction: "dns",
			Protocol:  qTypeName,
			Target:    auditTarget,
			Port:      53,
			Allowed:   false,
			Reason:    "non-recursive DNS query refused (RD=0)",
		})
		return reply(dns.RcodeRefused)
	}

	d.policy.RecordEvent(NetworkEvent{
		Direction: "dns",
		Protocol:  qTypeName,
		Target:    auditTarget,
		Port:      53,
		Allowed:   true,
		Reason:    dec.Reason,
	})

	if domain == "" {
		return reply(dns.RcodeSuccess)
	}
	fakeIP, err := d.fakeIPs.Allocate(domain)
	if err != nil {
		return reply(dns.RcodeServerFailure)
	}
	resp := reply(dns.RcodeSuccess)
	resp.Answer = []dns.RR{
		&dns.A{
			Hdr: dns.RR_Header{
				Name:   q.Name,
				Rrtype: dns.TypeA,
				Class:  dns.ClassINET,
				Ttl:    FakeIPDNSTTLSeconds,
			},
			A: fakeIP.AsSlice(),
		},
	}
	return resp
}

func dnsTypeName(qtype uint16) string {
	if s, ok := dns.TypeToString[qtype]; ok {
		return s
	}
	return fmt.Sprintf("TYPE%d", qtype)
}

func boundDNSMsg(req, resp *dns.Msg, maxUDPBytes int) *dns.Msg {
	if maxUDPBytes > 0 {
		resp.Truncate(maxUDPBytes)
		return resp
	}
	if resp.Len() > dnsTCPMaxPayload {
		fail := new(dns.Msg)
		fail.SetRcode(req, dns.RcodeServerFailure)
		fail.RecursionAvailable = true
		return fail
	}
	return resp
}

func resolveNonAddressDNS(
	ctx context.Context,
	ext ExtendedHostResolver,
	req *dns.Msg,
	q dns.Question,
	domain string,
	fqdn string,
) *dns.Msg {
	lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	reply := func(rcode int) *dns.Msg {
		resp := new(dns.Msg)
		resp.SetRcode(req, rcode)
		resp.RecursionAvailable = true
		resp.Compress = true
		return resp
	}

	mapLookupErr := func(err error) *dns.Msg {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			return reply(dns.RcodeSuccess)
		}
		return reply(dns.RcodeServerFailure)
	}

	rrHdr := func(t uint16) dns.RR_Header {
		return dns.RR_Header{
			Name:   q.Name,
			Rrtype: t,
			Class:  dns.ClassINET,
			Ttl:    0,
		}
	}

	switch q.Qtype {
	case dns.TypeTXT:
		records, err := ext.LookupTXT(lookupCtx, fqdn)
		if err != nil {
			return mapLookupErr(err)
		}
		resp := reply(dns.RcodeSuccess)
		for _, rec := range records {
			resp.Answer = append(resp.Answer, &dns.TXT{
				Hdr: rrHdr(dns.TypeTXT),
				Txt: splitTXTStrings(rec),
			})
		}
		return resp

	case dns.TypeMX:
		records, err := ext.LookupMX(lookupCtx, fqdn)
		if err != nil {
			return mapLookupErr(err)
		}
		resp := reply(dns.RcodeSuccess)
		for _, rec := range records {
			if rec == nil {
				continue
			}
			resp.Answer = append(resp.Answer, &dns.MX{
				Hdr:        rrHdr(dns.TypeMX),
				Preference: rec.Pref,
				Mx:         dns.Fqdn(strings.TrimSpace(rec.Host)),
			})
		}
		return resp

	case dns.TypeSRV:
		_, records, err := ext.LookupSRV(lookupCtx, "", "", fqdn)
		if err != nil {
			return mapLookupErr(err)
		}
		resp := reply(dns.RcodeSuccess)
		for _, rec := range records {
			if rec == nil {
				continue
			}
			resp.Answer = append(resp.Answer, &dns.SRV{
				Hdr:      rrHdr(dns.TypeSRV),
				Priority: rec.Priority,
				Weight:   rec.Weight,
				Port:     rec.Port,
				Target:   dns.Fqdn(strings.TrimSpace(rec.Target)),
			})
		}
		return resp

	case dns.TypeNS:
		records, err := ext.LookupNS(lookupCtx, fqdn)
		if err != nil {
			return mapLookupErr(err)
		}
		resp := reply(dns.RcodeSuccess)
		for _, rec := range records {
			if rec == nil {
				continue
			}
			resp.Answer = append(resp.Answer, &dns.NS{
				Hdr: rrHdr(dns.TypeNS),
				Ns:  dns.Fqdn(strings.TrimSpace(rec.Host)),
			})
		}
		return resp

	case dns.TypeCNAME:
		cname, err := ext.LookupCNAME(lookupCtx, fqdn)
		if err != nil {
			return mapLookupErr(err)
		}
		resp := reply(dns.RcodeSuccess)
		if normalizeDomain(cname) != domain {
			resp.Answer = append(resp.Answer, &dns.CNAME{
				Hdr:    rrHdr(dns.TypeCNAME),
				Target: dns.Fqdn(strings.TrimSpace(cname)),
			})
		}
		return resp

	case dns.TypePTR:
		ipStr, ok := parseReverseDNSName(domain)
		if !ok {
			return reply(dns.RcodeSuccess)
		}
		names, err := ext.LookupAddr(lookupCtx, ipStr)
		if err != nil {
			return mapLookupErr(err)
		}
		resp := reply(dns.RcodeSuccess)
		for _, name := range names {
			resp.Answer = append(resp.Answer, &dns.PTR{
				Hdr: rrHdr(dns.TypePTR),
				Ptr: dns.Fqdn(strings.TrimSpace(name)),
			})
		}
		return resp

	default:
		return reply(dns.RcodeSuccess)
	}
}

func buildFakeIPPTRMsg(req *dns.Msg, q dns.Question, fakeIPs *FakeIPPool, ip netip.Addr) *dns.Msg {
	resp := new(dns.Msg)
	mappedDomain, ttl, found := fakeIPs.LookupWithTTL(ip)
	if !found {
		resp.SetRcode(req, dns.RcodeNameError)
		resp.RecursionAvailable = true
		return resp
	}
	resp.SetReply(req)
	resp.Authoritative = true
	resp.RecursionAvailable = true
	resp.Compress = true
	resp.Answer = []dns.RR{
		&dns.PTR{
			Hdr: dns.RR_Header{
				Name:   q.Name,
				Rrtype: dns.TypePTR,
				Class:  dns.ClassINET,
				Ttl:    ttl,
			},
			Ptr: dns.Fqdn(mappedDomain),
		},
	}
	return resp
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

// writeTimeoutListener wraps accepted TCP DNS connections so every Write has a
// bounded deadline (miekg/dns does not apply Server.WriteTimeout on TCP).
type writeTimeoutListener struct {
	net.Listener
	timeout time.Duration
}

func (l *writeTimeoutListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &writeTimeoutConn{Conn: c, timeout: l.timeout}, nil
}

type writeTimeoutConn struct {
	net.Conn
	timeout time.Duration
}

func (c *writeTimeoutConn) Write(p []byte) (int, error) {
	_ = c.Conn.SetWriteDeadline(time.Now().Add(c.timeout))
	return c.Conn.Write(p)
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
		nibbles := strings.Split(prefix, ".")
		if len(nibbles) != 32 {
			return "", false
		}
		var b [16]byte
		for i := 0; i < 32; i++ {
			n := nibbles[31-i]
			if len(n) != 1 {
				return "", false
			}
			var val byte
			ch := n[0]
			switch {
			case ch >= '0' && ch <= '9':
				val = ch - '0'
			case ch >= 'a' && ch <= 'f':
				val = ch - 'a' + 10
			default:
				return "", false
			}
			if i%2 == 0 {
				b[i/2] = val << 4
			} else {
				b[i/2] |= val
			}
		}
		return netip.AddrFrom16(b).String(), true
	}
	return "", false
}
