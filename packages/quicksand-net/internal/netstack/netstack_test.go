package netstack

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/link/ethernet"
	"gvisor.dev/gvisor/pkg/tcpip/network/arp"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

// stubResolver implements both HostResolver and ExtendedHostResolver for tests.
type stubResolver struct {
	mu    sync.RWMutex
	addrs map[string][]net.IPAddr
	txts  map[string][]string
	mxs   map[string][]*net.MX
	srvs  map[string][]*net.SRV
	nss   map[string][]*net.NS
	cname map[string]string
	ptrs  map[string][]string
}

func (r *stubResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	key := normalizeDomain(host)
	if res, ok := r.addrs[key]; ok {
		return append([]net.IPAddr(nil), res...), nil
	}
	return nil, &net.DNSError{Name: host, Err: "no such host", IsNotFound: true}
}

func (r *stubResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if res, ok := r.txts[normalizeDomain(name)]; ok {
		return append([]string(nil), res...), nil
	}
	return nil, &net.DNSError{Name: name, Err: "no such host", IsNotFound: true}
}

func (r *stubResolver) LookupMX(_ context.Context, name string) ([]*net.MX, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if res, ok := r.mxs[normalizeDomain(name)]; ok {
		return res, nil
	}
	return nil, &net.DNSError{Name: name, Err: "no such host", IsNotFound: true}
}

func (r *stubResolver) LookupSRV(_ context.Context, _, _, name string) (string, []*net.SRV, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if res, ok := r.srvs[normalizeDomain(name)]; ok {
		return name, res, nil
	}
	return "", nil, &net.DNSError{Name: name, Err: "no such host", IsNotFound: true}
}

func (r *stubResolver) LookupNS(_ context.Context, name string) ([]*net.NS, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if res, ok := r.nss[normalizeDomain(name)]; ok {
		return res, nil
	}
	return nil, &net.DNSError{Name: name, Err: "no such host", IsNotFound: true}
}

func (r *stubResolver) LookupCNAME(_ context.Context, host string) (string, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if res, ok := r.cname[normalizeDomain(host)]; ok {
		return res, nil
	}
	return toFQDN(normalizeDomain(host)), nil
}

func (r *stubResolver) LookupAddr(_ context.Context, addr string) ([]string, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if res, ok := r.ptrs[addr]; ok {
		return append([]string(nil), res...), nil
	}
	return nil, &net.DNSError{Name: addr, Err: "no such host", IsNotFound: true}
}

// testHarness connects a simulated guest gVisor TCP/IP stack directly to an Engine
// over an in-memory pair of Ethernet channel endpoints.
type testHarness struct {
	t          *testing.T
	engine     *Engine
	guestStack *stack.Stack
	guestCh    *channel.Endpoint
	hostCh     *channel.Endpoint
	stopBridge context.CancelFunc
	bridgeDone chan struct{}
}

func newTestHarness(t *testing.T, cfg Config, opts EngineOptions) *testHarness {
	t.Helper()

	guestMAC := tcpip.LinkAddress("\x52\x55\x0a\x00\x02\x0f")
	gwMAC := tcpip.LinkAddress("\x52\x55\x0a\x00\x02\x02")
	guestCh := channel.New(512, DefaultMTU+header.EthernetMinimumSize, guestMAC)
	hostCh := channel.New(512, DefaultMTU+header.EthernetMinimumSize, gwMAC)

	opts.ChannelOverride = hostCh
	if cfg.ControlListen == "" {
		cfg.ControlListen = "tcp:127.0.0.1:0"
	}
	if cfg.ControlListen != "none" && cfg.ControlToken == "" {
		cfg.ControlToken = "test-control-token"
	}

	eng, err := StartEngine(cfg, opts)
	if err != nil {
		guestCh.Close()
		hostCh.Close()
		t.Fatalf("StartEngine: %v", err)
	}

	gs := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{arp.NewProtocol, ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	if err := gs.CreateNIC(1, ethernet.New(guestCh)); err != nil {
		t.Fatalf("guest CreateNIC: %s", err)
	}
	guestIP := netip.MustParseAddr(DefaultGuestIP)
	gwIP := netip.MustParseAddr(DefaultGatewayIP)
	if err := gs.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol: ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{
			Address:   tcpip.AddrFrom4(guestIP.As4()),
			PrefixLen: DefaultSubnetBits,
		},
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("guest AddProtocolAddress: %s", err)
	}
	gs.SetRouteTable([]tcpip.Route{
		{
			Destination: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4([4]byte{10, 0, 2, 0}), PrefixLen: 24}.Subnet(),
			NIC:         1,
		},
		{
			Destination: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4([4]byte{0, 0, 0, 0}), PrefixLen: 0}.Subnet(),
			Gateway:     tcpip.AddrFrom4(gwIP.As4()),
			NIC:         1,
		},
	})

	ctx, cancel := context.WithCancel(context.Background())
	bridgeDone := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	forward := func(src, dst *channel.Endpoint) {
		defer wg.Done()
		for {
			pkt := src.ReadContext(ctx)
			if pkt == nil {
				return
			}
			inbound := stack.NewPacketBuffer(stack.PacketBufferOptions{
				Payload: pkt.ToBuffer(),
			})
			pkt.DecRef()
			dst.InjectInbound(0, inbound)
			inbound.DecRef()
		}
	}
	go forward(guestCh, hostCh)
	go forward(hostCh, guestCh)
	go func() {
		wg.Wait()
		close(bridgeDone)
	}()

	h := &testHarness{
		t:          t,
		engine:     eng,
		guestStack: gs,
		guestCh:    guestCh,
		hostCh:     hostCh,
		stopBridge: cancel,
		bridgeDone: bridgeDone,
	}
	t.Cleanup(h.Close)
	return h
}

func (h *testHarness) Close() {
	h.stopBridge()
	h.guestCh.Close()
	h.hostCh.Close()
	<-h.bridgeDone
	h.guestStack.Close()
	h.engine.Close()
}

func (h *testHarness) guestDialTCP(ip netip.Addr, port uint16) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return gonet.DialContextTCP(ctx, h.guestStack, tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4(ip.As4()),
		Port: port,
	}, ipv4.ProtocolNumber)
}

func (h *testHarness) guestListenTCP(port uint16) (*gonet.TCPListener, error) {
	return gonet.ListenTCP(h.guestStack, tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4(netip.MustParseAddr(DefaultGuestIP).As4()),
		Port: port,
	}, ipv4.ProtocolNumber)
}

func (h *testHarness) guestListenUDP(port uint16) (*gonet.UDPConn, error) {
	return gonet.DialUDP(h.guestStack, &tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4(netip.MustParseAddr(DefaultGuestIP).As4()),
		Port: port,
	}, nil, ipv4.ProtocolNumber)
}

func (h *testHarness) guestDNSQuery(name string, qtype uint16, rd bool) (*dns.Msg, error) {
	dnsAddr := tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4(netip.MustParseAddr(DefaultDNSIP).As4()),
		Port: 53,
	}
	conn, err := gonet.DialUDP(h.guestStack, nil, &dnsAddr, ipv4.ProtocolNumber)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	req := new(dns.Msg)
	req.SetQuestion(dns.Fqdn(name), qtype)
	req.RecursionDesired = rd
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	dc := &dns.Conn{Conn: conn}
	if err := dc.WriteMsg(req); err != nil {
		return nil, err
	}
	return dc.ReadMsg()
}

func (h *testHarness) guestDNSQueryTCP(name string, qtype uint16) (*dns.Msg, error) {
	conn, err := h.guestDialTCP(netip.MustParseAddr(DefaultDNSIP), 53)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	req := new(dns.Msg)
	req.SetQuestion(dns.Fqdn(name), qtype)
	req.RecursionDesired = true
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	dc := &dns.Conn{Conn: conn}
	if err := dc.WriteMsg(req); err != nil {
		return nil, err
	}
	return dc.ReadMsg()
}

func generateSelfSignedCert(t *testing.T, dnsNames ...string) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		DNSNames:     dnsNames,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

func controlReq(t *testing.T, addr, token, method, path string, body any) *http.Response {
	t.Helper()
	var r io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		r = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, "http://"+addr+path, r)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("HTTP %s %s: %v", method, path, err)
	}
	return resp
}

func TestEndToEndDNSFakeIPPTRAndNonAddress(t *testing.T) {
	res := &stubResolver{
		txts: map[string][]string{"txt.example": {"hello-txt-record", strings.Repeat("a", 300)}},
		mxs:  map[string][]*net.MX{"mx.example": {{Host: "mail.mx.example.", Pref: 10}}},
	}
	h := newTestHarness(t, Config{
		Policy: PolicyConfig{
			Egress: []EgressRule{
				{Action: "allow", Domains: []string{"allowed.example", "txt.example", "mx.example"}, Ports: []int{443}},
			},
		},
	}, EngineOptions{Resolver: res})

	// Allowed A query allocates Fake-IP.
	resp, err := h.guestDNSQuery("allowed.example", dns.TypeA, true)
	if err != nil {
		t.Fatalf("DNS A allowed.example: %v", err)
	}
	if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
		t.Fatalf("expected 1 A answer, got rcode=%v answers=%d", resp.Rcode, len(resp.Answer))
	}
	aRec := resp.Answer[0].(*dns.A)
	fakeIP, ok := netip.AddrFromSlice(aRec.A.To4())
	if !ok || !IsFakeIP(fakeIP) {
		t.Fatalf("expected FakeIP in 198.18.0.0/15, got %s", aRec.A)
	}

	// Local Fake-IP PTR answers authoritatively without touching host DNS.
	oct := fakeIP.As4()
	ptrName := fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa", oct[3], oct[2], oct[1], oct[0])
	ptrResp, err := h.guestDNSQuery(ptrName, dns.TypePTR, true)
	if err != nil {
		t.Fatalf("DNS PTR fakeIP: %v", err)
	}
	if ptrResp.Rcode != dns.RcodeSuccess || len(ptrResp.Answer) != 1 {
		t.Fatalf("expected 1 PTR answer, got rcode=%v answers=%d", ptrResp.Rcode, len(ptrResp.Answer))
	}
	if got := ptrResp.Answer[0].(*dns.PTR).Ptr; got != "allowed.example." {
		t.Fatalf("PTR = %q, want allowed.example.", got)
	}

	// Denied domain returns REFUSED.
	denied, err := h.guestDNSQuery("evil.example", dns.TypeA, true)
	if err != nil {
		t.Fatalf("DNS A evil.example: %v", err)
	}
	if denied.Rcode != dns.RcodeRefused {
		t.Fatalf("evil.example rcode = %v, want REFUSED", denied.Rcode)
	}

	// RD=0 is refused.
	rd0, err := h.guestDNSQuery("allowed.example", dns.TypeA, false)
	if err != nil {
		t.Fatalf("DNS RD=0: %v", err)
	}
	if rd0.Rcode != dns.RcodeRefused {
		t.Fatalf("RD=0 rcode = %v, want REFUSED", rd0.Rcode)
	}

	// AAAA returns empty NOERROR.
	aaaa, err := h.guestDNSQuery("allowed.example", dns.TypeAAAA, true)
	if err != nil {
		t.Fatalf("DNS AAAA: %v", err)
	}
	if aaaa.Rcode != dns.RcodeSuccess || len(aaaa.Answer) != 0 {
		t.Fatalf("AAAA got rcode=%v answers=%d, want empty NOERROR", aaaa.Rcode, len(aaaa.Answer))
	}

	// Restricted policy suppresses TXT records (anti-tunneling).
	txtRestricted, err := h.guestDNSQuery("txt.example", dns.TypeTXT, true)
	if err != nil {
		t.Fatalf("DNS TXT restricted: %v", err)
	}
	if txtRestricted.Rcode != dns.RcodeSuccess || len(txtRestricted.Answer) != 0 {
		t.Fatalf("restricted TXT got answers=%d, want 0", len(txtRestricted.Answer))
	}

	// Switching to unrestricted PUBLIC+LAN policy enables TXT & MX over UDP/TCP.
	if err := h.engine.ApplyPolicy(PolicyConfig{
		Egress:     []EgressRule{{Targets: []string{"public", "lan"}, Action: "allow"}},
		InspectSNI: boolPtr(false),
	}); err != nil {
		t.Fatalf("ApplyPolicy PUBLIC+LAN: %v", err)
	}
	txtFull, err := h.guestDNSQueryTCP("txt.example", dns.TypeTXT)
	if err != nil {
		t.Fatalf("DNS TXT FULL TCP: %v", err)
	}
	if len(txtFull.Answer) != 2 {
		t.Fatalf("FULL TXT answers = %d, want 2", len(txtFull.Answer))
	}
	mxFull, err := h.guestDNSQuery("mx.example", dns.TypeMX, true)
	if err != nil {
		t.Fatalf("DNS MX FULL: %v", err)
	}
	if len(mxFull.Answer) != 1 || mxFull.Answer[0].(*dns.MX).Mx != "mail.mx.example." {
		t.Fatalf("FULL MX unexpected: %+v", mxFull.Answer)
	}
}

func TestEndToEndTLSSNIPassthroughRejectionAndLiveRevocation(t *testing.T) {
	// Real TLS echo server on host loopback (dialed via custom DialContext for public test IP).
	cert := generateSelfSignedCert(t, "allowed.example")
	tlsLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	defer tlsLn.Close()

	go func() {
		for {
			c, err := tlsLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	res := &stubResolver{
		addrs: map[string][]net.IPAddr{
			"allowed.example": {{IP: net.ParseIP("93.184.216.34")}},
		},
	}
	dialer := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == "93.184.216.34:443" {
			return (&net.Dialer{}).DialContext(ctx, network, tlsLn.Addr().String())
		}
		return nil, fmt.Errorf("unexpected dial %s", addr)
	}

	h := newTestHarness(t, Config{
		Policy: PolicyConfig{
			InspectSNI:    boolPtr(true),
			Egress: []EgressRule{
				{Action: "allow", Domains: []string{"allowed.example"}, Ports: []int{443}, Protocol: "tcp"},
			},
		},
	}, EngineOptions{Resolver: res, DialContext: dialer})

	dnsResp, err := h.guestDNSQuery("allowed.example", dns.TypeA, true)
	if err != nil {
		t.Fatalf("DNS: %v", err)
	}
	fakeIP, _ := netip.AddrFromSlice(dnsResp.Answer[0].(*dns.A).A.To4())

	// 1. Mismatched SNI must be rejected before touching upstream.
	rawBad, err := h.guestDialTCP(fakeIP, 443)
	if err != nil {
		t.Fatalf("guestDialTCP bad SNI: %v", err)
	}
	_ = rawBad.SetDeadline(time.Now().Add(2 * time.Second))
	if err := tls.Client(rawBad, &tls.Config{ServerName: "evil.example", InsecureSkipVerify: true}).Handshake(); err == nil {
		t.Fatal("expected mismatched SNI TLS handshake to fail")
	}
	_ = rawBad.Close()

	// 2. Matching SNI completes full TLS 1.3 handshake verbatim via crypto/tls.Server peek + replay!
	rawGood, err := h.guestDialTCP(fakeIP, 443)
	if err != nil {
		t.Fatalf("guestDialTCP good SNI: %v", err)
	}
	defer rawGood.Close()
	tlsConn := tls.Client(rawGood, &tls.Config{ServerName: "allowed.example", InsecureSkipVerify: true})
	_ = tlsConn.SetDeadline(time.Now().Add(3 * time.Second))
	if err := tlsConn.Handshake(); err != nil {
		t.Fatalf("matching SNI TLS handshake failed: %v", err)
	}
	if _, err := tlsConn.Write([]byte("ping-tls")); err != nil {
		t.Fatalf("tls write: %v", err)
	}
	buf := make([]byte, 8)
	if _, err := io.ReadFull(tlsConn, buf); err != nil || string(buf) != "ping-tls" {
		t.Fatalf("tls echo = %q, err=%v", buf, err)
	}

	// 3. Live policy update revoking allowed.example immediately kills active TLS flow!
	if err := h.engine.ApplyPolicy(PolicyConfig{}); err != nil {
		t.Fatalf("ApplyPolicy revoke: %v", err)
	}
	_ = tlsConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, readErr := tlsConn.Read(buf)
	if readErr == nil {
		t.Fatal("expected active TLS flow to close immediately after policy revocation")
	}
}

func TestEndToEndStdlibHTTPProxyKeepAliveSmugglingAndRevocation(t *testing.T) {
	// Upstream HTTP/1.1 server capturing Host, User-Agent, and supporting a streaming endpoint.
	streamStarted := make(chan struct{}, 1)
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer upLn.Close()

	var seenUA atomic.Value
	upSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if _, has := r.Header["User-Agent"]; has {
				seenUA.Store(r.Header.Get("User-Agent"))
			} else {
				seenUA.Store("<absent>")
			}
			if r.URL.Path == "/stream" {
				w.Header().Set("Content-Type", "text/plain")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("chunk1\n"))
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
				select {
				case streamStarted <- struct{}{}:
				default:
				}
				<-r.Context().Done()
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprintf(w, "host=%s path=%s", r.Host, r.URL.Path)
		}),
	}
	go func() { _ = upSrv.Serve(upLn) }()
	defer upSrv.Close()

	res := &stubResolver{
		addrs: map[string][]net.IPAddr{
			"good.example": {{IP: net.ParseIP("93.184.216.34")}},
		},
	}
	dialer := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == "93.184.216.34:80" {
			return (&net.Dialer{}).DialContext(ctx, network, upLn.Addr().String())
		}
		return nil, fmt.Errorf("unexpected dial %s", addr)
	}

	h := newTestHarness(t, Config{
		Policy: PolicyConfig{
			InspectSNI:    boolPtr(true),
			Egress: []EgressRule{
				{Action: "allow", Domains: []string{"good.example"}, Ports: []int{80}, Protocol: "tcp"},
			},
		},
	}, EngineOptions{Resolver: res, DialContext: dialer})

	dnsResp, err := h.guestDNSQuery("good.example", dns.TypeA, true)
	if err != nil {
		t.Fatalf("DNS: %v", err)
	}
	fakeIP, _ := netip.AddrFromSlice(dnsResp.Answer[0].(*dns.A).A.To4())

	// 1. Keep-alive request #1 (valid Host, absent User-Agent preserved) succeeds;
	// keep-alive request #2 on same socket with mismatched Host fails with 403!
	conn, err := h.guestDialTCP(fakeIP, 80)
	if err != nil {
		t.Fatalf("guestDialTCP: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	br := bufio.NewReader(conn)

	_, _ = io.WriteString(conn, "GET /one HTTP/1.1\r\nHost: good.example\r\n\r\n")
	resp1, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("ReadResponse 1: %v", err)
	}
	body1, _ := io.ReadAll(resp1.Body)
	resp1.Body.Close()
	if resp1.StatusCode != 200 || string(body1) != "host=good.example path=/one" {
		t.Fatalf("resp1 = %d %q", resp1.StatusCode, body1)
	}
	if gotUA := seenUA.Load(); gotUA != "<absent>" {
		t.Fatalf("User-Agent was injected as %v, expected <absent>", gotUA)
	}

	// Second keep-alive request tries Host smuggling to evil.example -> deterministic 403!
	_, _ = io.WriteString(conn, "GET /two HTTP/1.1\r\nHost: evil.example\r\n\r\n")
	resp2, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("ReadResponse 2: %v (expected flushed 403 Forbidden)", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on mismatched keep-alive Host, got %d", resp2.StatusCode)
	}

	// 2. CONNECT, Upgrade, conflicting Content-Length, unknown Transfer-Encoding,
	// and mismatched absolute-form URL are rejected by stdlib net/http + ReverseProxy gate.
	for _, rawReq := range []string{
		"CONNECT good.example:443 HTTP/1.1\r\nHost: good.example:443\r\n\r\n",
		"GET /ws HTTP/1.1\r\nHost: good.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
		"POST /bad-cl HTTP/1.1\r\nHost: good.example\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\nhello",
		"POST /bad-te HTTP/1.1\r\nHost: good.example\r\nTransfer-Encoding: bogus\r\n\r\n",
		"GET http://evil.example/secret HTTP/1.1\r\nHost: good.example\r\n\r\n",
	} {
		c2, err := h.guestDialTCP(fakeIP, 80)
		if err != nil {
			t.Fatalf("guestDialTCP bad req: %v", err)
		}
		_ = c2.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.WriteString(c2, rawReq)
		r2, rerr := http.ReadResponse(bufio.NewReader(c2), nil)
		if rerr == nil {
			r2.Body.Close()
			if r2.StatusCode < 400 {
				t.Errorf("expected 4xx rejection for %q, got %d", rawReq[:20], r2.StatusCode)
			}
		}
		_ = c2.Close()
	}

	// 3. In-flight streaming HTTP response is aborted immediately on live policy revocation.
	c3, err := h.guestDialTCP(fakeIP, 80)
	if err != nil {
		t.Fatalf("guestDialTCP stream: %v", err)
	}
	defer c3.Close()
	_ = c3.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = io.WriteString(c3, "GET /stream HTTP/1.1\r\nHost: good.example\r\n\r\n")
	r3, err := http.ReadResponse(bufio.NewReader(c3), nil)
	if err != nil {
		t.Fatalf("ReadResponse stream: %v", err)
	}
	defer r3.Body.Close()
	select {
	case <-streamStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("stream never started")
	}

	if err := h.engine.ApplyPolicy(PolicyConfig{}); err != nil {
		t.Fatalf("ApplyPolicy revoke HTTP stream: %v", err)
	}
	body, err := io.ReadAll(r3.Body)
	if err == nil {
		// Chunked stream aborted mid-body must fail with unexpected EOF or read error.
		t.Fatalf("expected aborted HTTP stream body read to return error (status=%q te=%v cl=%d hdr=%v body=%q)",
			r3.Status, r3.TransferEncoding, r3.ContentLength, r3.Header, body)
	}
}

func TestEndToEndIngressFirewallRevocationAndInternalBypass(t *testing.T) {
	h := newTestHarness(t, Config{
		Policy: PolicyConfig{
		},
		InternalIngress: []ForwardSpec{
			{ID: "guest-agent", Protocol: "tcp", HostAddr: "127.0.0.1", HostPort: 0, GuestPort: 7777},
		},
		Forwards: []ForwardSpec{
			{ID: "web", Direction: ForwardHostToGuest, Protocol: "tcp", HostAddr: "127.0.0.1", HostPort: 0, GuestPort: 8080},
			{ID: "dns-udp", Direction: ForwardHostToGuest, Protocol: "udp", HostAddr: "127.0.0.1", HostPort: 0, GuestPort: 8081},
		},
	}, EngineOptions{})

	// InternalIngress must NOT appear in ListForwards().
	userFwds := h.engine.ListForwards()
	if len(userFwds) != 2 {
		t.Fatalf("ListForwards = %+v, want 2 user forwards", userFwds)
	}
	internal := h.engine.Ingress.InternalList()
	if len(internal) != 1 || internal[0].HostPort == 0 {
		t.Fatalf("InternalList = %+v, want 1 bound internal forward", internal)
	}

	// Start guest TCP servers on 7777 (internal) and 8080 (user), plus guest UDP echo on 8081.
	startGuestEchoTCP := func(port uint16) {
		ln, err := h.guestListenTCP(port)
		if err != nil {
			t.Fatalf("guestListenTCP(%d): %v", port, err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					_, _ = io.Copy(conn, conn)
				}(c)
			}
		}()
	}
	startGuestEchoTCP(7777)
	startGuestEchoTCP(8080)

	guestUDP, err := h.guestListenUDP(8081)
	if err != nil {
		t.Fatalf("guestListenUDP: %v", err)
	}
	t.Cleanup(func() { _ = guestUDP.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := guestUDP.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = guestUDP.WriteTo(buf[:n], addr)
		}
	}()

	var webPort, udpPort uint16
	for _, f := range userFwds {
		switch f.ID {
		case "web":
			webPort = f.HostPort
		case "dns-udp":
			udpPort = f.HostPort
		}
	}

	// Active user TCP ingress connection works initially.
	userTCP, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", webPort), 2*time.Second)
	if err != nil {
		t.Fatalf("dial user TCP ingress: %v", err)
	}
	defer userTCP.Close()
	_ = userTCP.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = userTCP.Write([]byte("hi"))
	buf := make([]byte, 2)
	if _, err := io.ReadFull(userTCP, buf); err != nil || string(buf) != "hi" {
		t.Fatalf("user TCP echo = %q err=%v", buf, err)
	}

	// User UDP ingress works initially.
	userUDP, err := net.DialTimeout("udp", fmt.Sprintf("127.0.0.1:%d", udpPort), 2*time.Second)
	if err != nil {
		t.Fatalf("dial user UDP ingress: %v", err)
	}
	defer userUDP.Close()
	_ = userUDP.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = userUDP.Write([]byte("pong"))
	ubuf := make([]byte, 16)
	n, err := userUDP.Read(ubuf)
	if err != nil || string(ubuf[:n]) != "pong" {
		t.Fatalf("user UDP echo = %q err=%v", ubuf[:n], err)
	}

	// Now deny ALL user ingress via Ingress firewall rule!
	if err := h.engine.ApplyPolicy(PolicyConfig{
		Ingress: []IngressRule{{Action: "deny"}},
	}); err != nil {
		t.Fatalf("ApplyPolicy deny ingress: %v", err)
	}

	// 1. Existing active user TCP connection MUST be revoked immediately!
	_ = userTCP.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := userTCP.Read(buf); err == nil {
		t.Fatal("expected active user TCP ingress connection to be revoked")
	}

	// 2. New user UDP packets MUST be dropped.
	_ = userUDP.SetDeadline(time.Now().Add(250 * time.Millisecond))
	_, _ = userUDP.Write([]byte("blocked"))
	if _, err := userUDP.Read(ubuf); err == nil {
		t.Fatal("expected user UDP ingress packet to be dropped under Ingress.deny(ports=5353)")
	}

	// 3. Boot-only InternalIngress (guest-agent on 7777) MUST STILL WORK!
	agentConn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", internal[0].HostPort), 2*time.Second)
	if err != nil {
		t.Fatalf("dial internal ingress: %v", err)
	}
	defer agentConn.Close()
	_ = agentConn.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = agentConn.Write([]byte("ok"))
	if _, err := io.ReadFull(agentConn, buf); err != nil || string(buf) != "ok" {
		t.Fatalf("internal ingress echo = %q err=%v (must bypass user Ingress deny)", buf, err)
	}
}

func TestEndToEndDynamicGuestToHostAndInternalSMB(t *testing.T) {
	// Start two host TCP echo servers: one for InternalSMB, one for dynamic Guest->Host.
	startHostEcho := func() (uint16, func()) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("net.Listen: %v", err)
		}
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					_, _ = io.Copy(conn, conn)
				}(c)
			}
		}()
		return uint16(ln.Addr().(*net.TCPAddr).Port), func() { _ = ln.Close() }
	}

	smbPort, closeSMB := startHostEcho()
	defer closeSMB()
	ollamaPort, closeOllama := startHostEcho()
	defer closeOllama()

	h := newTestHarness(t, Config{
		Policy: PolicyConfig{},
		InternalSMB: &InternalSMBSpec{
			HostAddr: "127.0.0.1",
			HostPort: smbPort,
		},
	}, EngineOptions{})

	// InternalSMB is reachable from guest at 10.0.2.100:445 even under empty NetworkPolicy(),
	// and never appears in ListForwards().
	if len(h.engine.ListForwards()) != 0 {
		t.Fatalf("InternalSMB leaked into ListForwards: %+v", h.engine.ListForwards())
	}
	smbConn, err := h.guestDialTCP(netip.MustParseAddr(DefaultSMBIP), DefaultSMBPort)
	if err != nil {
		t.Fatalf("guest dial SMB: %v", err)
	}
	_ = smbConn.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = smbConn.Write([]byte("smb"))
	b3 := make([]byte, 3)
	if _, err := io.ReadFull(smbConn, b3); err != nil || string(b3) != "smb" {
		t.Fatalf("SMB echo = %q err=%v", b3, err)
	}
	_ = smbConn.Close()

	// Dynamically add a Guest->Host forward at runtime!
	added, err := h.engine.AddForward(ForwardSpec{
		ID:        "ollama",
		Direction: ForwardGuestToHost,
		Protocol:  "tcp",
		HostAddr:  "127.0.0.1",
		HostPort:  ollamaPort,
		GuestAddr: "10.0.2.101",
		GuestPort: 11434,
	})
	if err != nil {
		t.Fatalf("AddForward guest_to_host: %v", err)
	}
	if added.GuestAddr != "10.0.2.101" || added.GuestPort != 11434 {
		t.Fatalf("unexpected added forward: %+v", added)
	}

	// Guest connects to dynamically added 10.0.2.101:11434 -> reaches host echo!
	gConn, err := h.guestDialTCP(netip.MustParseAddr("10.0.2.101"), 11434)
	if err != nil {
		t.Fatalf("guest dial dynamic guest_to_host: %v", err)
	}
	defer gConn.Close()
	_ = gConn.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = gConn.Write([]byte("llm"))
	if _, err := io.ReadFull(gConn, b3); err != nil || string(b3) != "llm" {
		t.Fatalf("guest_to_host echo = %q err=%v", b3, err)
	}

	// Removing the dynamic forward MUST immediately terminate the active guest connection!
	if err := h.engine.RemoveForward("ollama"); err != nil {
		t.Fatalf("RemoveForward ollama: %v", err)
	}
	_ = gConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := gConn.Read(b3); err == nil {
		t.Fatal("expected active guest_to_host connection to close on forward removal")
	}

	// User guest_to_host forwards must reject unix: targets and reserved IPs.
	if _, err := h.engine.AddForward(ForwardSpec{
		Direction: ForwardGuestToHost,
		HostAddr:  "unix:/tmp/evil.sock",
		HostPort:  0,
		GuestPort: 8000,
	}); err == nil {
		t.Fatal("expected unix: target rejected for user guest_to_host forward")
	}
	if _, err := h.engine.AddForward(ForwardSpec{
		Direction: ForwardGuestToHost,
		HostAddr:  "127.0.0.1",
		HostPort:  ollamaPort,
		GuestAddr: DefaultSMBIP,
		GuestPort: 445,
	}); err == nil {
		t.Fatal("expected reserved SMB IP rejected for user guest_to_host forward")
	}
}

func TestControlServerAtomicStateRollbackAndAuth(t *testing.T) {
	token := "secret-control-token"
	h := newTestHarness(t, Config{
		ControlToken: token,
		Policy: PolicyConfig{
			Generation:    1,
			Egress:        []EgressRule{{Action: "allow", Domains: []string{"initial.example"}}},
		},
		Forwards: []ForwardSpec{
			{ID: "keep-me", Direction: ForwardHostToGuest, Protocol: "tcp", HostAddr: "127.0.0.1", HostPort: 0, GuestPort: 8080},
		},
	}, EngineOptions{})

	addr := h.engine.Control.Addr()

	// 1. Missing/wrong bearer token rejected with 401.
	resp := controlReq(t, addr, "wrong", http.MethodGet, "/state", nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong token status = %d, want 401", resp.StatusCode)
	}

	// 2. GET /state returns initial state + bound ephemeral port.
	resp = controlReq(t, addr, token, http.MethodGet, "/state", nil)
	var snap StateSnapshot
	if err := json.NewDecoder(resp.Body).Decode(&snap); err != nil {
		t.Fatalf("decode /state: %v", err)
	}
	resp.Body.Close()
	if snap.Generation != 1 || len(snap.Forwards) != 1 || snap.Forwards[0].HostPort == 0 {
		t.Fatalf("unexpected initial snapshot: %+v", snap)
	}
	origPort := snap.Forwards[0].HostPort

	// 3. Occupy a host port so the next atomic PUT /state fails on bind!
	blocker, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("blocker listen: %v", err)
	}
	defer blocker.Close()
	blockedPort := uint16(blocker.Addr().(*net.TCPAddr).Port)

	failedFwds := []ForwardSpec{
		{ID: "keep-me", Direction: ForwardHostToGuest, Protocol: "tcp", HostAddr: "127.0.0.1", HostPort: 0, GuestPort: 8080},
		{ID: "conflict", Direction: ForwardHostToGuest, Protocol: "tcp", HostAddr: "127.0.0.1", HostPort: blockedPort, GuestPort: 9090},
	}
	resp = controlReq(t, addr, token, http.MethodPut, "/state", StateUpdate{
		Policy: PolicyConfig{
			Generation: 2,
			Egress:     []EgressRule{{Targets: []string{"public"}, Action: "allow"}},
		},
		Forwards: &failedFwds,
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("conflicting PUT /state status = %d, want 400", resp.StatusCode)
	}

	// Verify 2-phase rollback: generation is STILL 1, initial rule unchanged, and keep-me STILL has origPort!
	afterFail := h.engine.StateSnapshot()
	if afterFail.Generation != 1 || len(afterFail.Policy.Egress) != 1 || len(afterFail.Policy.Egress[0].Domains) != 1 || afterFail.Policy.Egress[0].Domains[0] != "initial.example" {
		t.Fatalf("failed PUT /state mutated policy: %+v", afterFail)
	}
	if len(afterFail.Forwards) != 1 || afterFail.Forwards[0].HostPort != origPort {
		t.Fatalf("failed PUT /state disturbed existing forward: %+v", afterFail.Forwards)
	}

	// 4. Valid atomic PUT /state updates policy AND preserves keep-me's bound ephemeral port!
	okFwds := []ForwardSpec{
		{ID: "keep-me", Direction: ForwardHostToGuest, Protocol: "tcp", HostAddr: "127.0.0.1", HostPort: 0, GuestPort: 8080},
		{ID: "extra", Direction: ForwardHostToGuest, Protocol: "tcp", HostAddr: "127.0.0.1", HostPort: 0, GuestPort: 8081},
	}
	resp = controlReq(t, addr, token, http.MethodPut, "/state", StateUpdate{
		Policy: PolicyConfig{
			Generation:    2,
			Egress:        []EgressRule{{Action: "allow", Domains: []string{"updated.example"}}},
		},
		Forwards: &okFwds,
	})
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("valid PUT /state status = %d body=%s", resp.StatusCode, b)
	}
	var updated StateSnapshot
	if err := json.NewDecoder(resp.Body).Decode(&updated); err != nil {
		t.Fatalf("decode updated /state: %v", err)
	}
	resp.Body.Close()
	if updated.Generation != 2 || len(updated.Forwards) != 2 {
		t.Fatalf("unexpected updated snapshot: %+v", updated)
	}
	for _, f := range updated.Forwards {
		if f.ID == "keep-me" && f.HostPort != origPort {
			t.Fatalf("keep-me ephemeral port changed from %d to %d", origPort, f.HostPort)
		}
	}

	// 5. Incremental GET /events?since=N works.
	h.engine.Policy.RecordEvent(NetworkEvent{Direction: "egress", Target: "a.example", Allowed: true})
	h.engine.Policy.RecordEvent(NetworkEvent{Direction: "egress", Target: "b.example", Allowed: false})
	resp = controlReq(t, addr, token, http.MethodGet, "/events?since=1", nil)
	var evs []NetworkEvent
	if err := json.NewDecoder(resp.Body).Decode(&evs); err != nil {
		t.Fatalf("decode /events: %v", err)
	}
	resp.Body.Close()
	if len(evs) != 1 || evs[0].Target != "b.example" || evs[0].Seq != 2 {
		t.Fatalf("GET /events?since=1 = %+v, want [b.example seq=2]", evs)
	}

	// 6. POST /forwards and DELETE /forwards/{id} work cleanly.
	resp = controlReq(t, addr, token, http.MethodPost, "/forwards", ForwardSpec{
		ID:        "runtime-fwd",
		Direction: ForwardHostToGuest,
		Protocol:  "tcp",
		HostAddr:  "127.0.0.1",
		HostPort:  0,
		GuestPort: 9001,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /forwards status = %d, want 201", resp.StatusCode)
	}
	resp.Body.Close()

	resp = controlReq(t, addr, token, http.MethodDelete, "/forwards/runtime-fwd", nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("DELETE /forwards/runtime-fwd status = %d, want 200", resp.StatusCode)
	}
	resp = controlReq(t, addr, token, http.MethodDelete, "/forwards/runtime-fwd", nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("second DELETE status = %d, want 404", resp.StatusCode)
	}
}

func TestEndToEndHTTPProxyHalfCloseEOF(t *testing.T) {
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer upLn.Close()
	upSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "half-close-ok")
		}),
	}
	go func() { _ = upSrv.Serve(upLn) }()
	defer upSrv.Close()

	res := &stubResolver{
		addrs: map[string][]net.IPAddr{"good.example": {{IP: net.ParseIP("93.184.216.34")}}},
	}
	dialer := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == "93.184.216.34:80" {
			return (&net.Dialer{}).DialContext(ctx, network, upLn.Addr().String())
		}
		return nil, fmt.Errorf("unexpected dial %s", addr)
	}

	h := newTestHarness(t, Config{
		Policy: PolicyConfig{
			InspectSNI:    boolPtr(true),
			Egress:        []EgressRule{{Action: "allow", Domains: []string{"good.example"}, Ports: []int{80}}},
		},
	}, EngineOptions{Resolver: res, DialContext: dialer})

	dnsResp, err := h.guestDNSQuery("good.example", dns.TypeA, true)
	if err != nil {
		t.Fatalf("DNS: %v", err)
	}
	fakeIP, _ := netip.AddrFromSlice(dnsResp.Answer[0].(*dns.A).A.To4())

	conn, err := h.guestDialTCP(fakeIP, 80)
	if err != nil {
		t.Fatalf("guestDialTCP: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	// Write HTTP request and immediately half-close guest write side (like `printf ... | nc`).
	_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: good.example\r\nConnection: close\r\n\r\n")
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}

	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("ReadResponse after half-close: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "half-close-ok" {
		t.Fatalf("half-close resp = %d %q, want 200 half-close-ok", resp.StatusCode, body)
	}
}

func TestEndToEndDirectIPRevocationWithRemainingDomainRule(t *testing.T) {
	cert := generateSelfSignedCert(t, "good.example")
	tlsLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	defer tlsLn.Close()
	go func() {
		for {
			c, err := tlsLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	dialer := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == "93.184.216.34:443" {
			return (&net.Dialer{}).DialContext(ctx, network, tlsLn.Addr().String())
		}
		return nil, fmt.Errorf("unexpected dial %s", addr)
	}

	h := newTestHarness(t, Config{
		Policy: PolicyConfig{
			InspectSNI:    boolPtr(true),
			Egress: []EgressRule{
				{Action: "allow", CIDRs: []string{"93.184.216.34/32"}, Ports: []int{443}},
				{Action: "allow", Domains: []string{"good.example"}, Ports: []int{443}},
			},
		},
	}, EngineOptions{DialContext: dialer})

	// Establish direct-IP TLS flow with SNI good.example.
	raw, err := h.guestDialTCP(netip.MustParseAddr("93.184.216.34"), 443)
	if err != nil {
		t.Fatalf("guestDialTCP direct IP: %v", err)
	}
	defer raw.Close()
	tc := tls.Client(raw, &tls.Config{ServerName: "good.example", InsecureSkipVerify: true})
	_ = tc.SetDeadline(time.Now().Add(3 * time.Second))
	if err := tc.Handshake(); err != nil {
		t.Fatalf("direct-IP TLS handshake: %v", err)
	}
	if _, err := tc.Write([]byte("ok")); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(tc, buf); err != nil || string(buf) != "ok" {
		t.Fatalf("echo = %q err=%v", buf, err)
	}

	// Remove CIDR allow while keeping domain allow for good.example:
	// the direct-IP flow MUST be revoked immediately.
	if err := h.engine.ApplyPolicy(PolicyConfig{
		InspectSNI:    boolPtr(true),
		Egress: []EgressRule{
			{Action: "allow", Domains: []string{"good.example"}, Ports: []int{443}},
		},
	}); err != nil {
		t.Fatalf("ApplyPolicy remove CIDR: %v", err)
	}
	_ = tc.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := tc.Read(buf); err == nil {
		t.Fatal("expected direct-IP flow to be revoked after removing CIDR rule")
	}
}

func TestEndToEndUnallocatedFakeIPDeniedUnderFullPolicy(t *testing.T) {
	var dialed atomic.Int32
	dialer := func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialed.Add(1)
		return nil, fmt.Errorf("should not dial %s", addr)
	}

	h := newTestHarness(t, Config{
		Policy: PolicyConfig{
			Egress:     []EgressRule{{Targets: []string{"public", "lan"}, Action: "allow"}},
			InspectSNI: boolPtr(false),
		},
	}, EngineOptions{DialContext: dialer})

	if c, err := h.guestDialTCP(netip.MustParseAddr("198.18.99.99"), 80); err == nil {
		_ = c.Close()
		t.Fatal("expected unallocated Fake-IP TCP dial to be denied even under FULL policy")
	}
	if dialed.Load() != 0 {
		t.Fatalf("upstream dialer was called %d times for unallocated Fake-IP", dialed.Load())
	}

	// Also verify UDP to an unallocated Fake-IP is denied and does not dial upstream.
	uaddr := tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4([4]byte{198, 18, 99, 99}),
		Port: 5353,
	}
	uconn, err := gonet.DialUDP(h.guestStack, nil, &uaddr, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("guest DialUDP: %v", err)
	}
	defer uconn.Close()
	_, _ = uconn.Write([]byte("probe"))
	time.Sleep(50 * time.Millisecond)
	if dialed.Load() != 0 {
		t.Fatalf("upstream dialer was called %d times for unallocated Fake-IP UDP", dialed.Load())
	}
}

func TestStartControlServerRejectsEmptyToken(t *testing.T) {
	if _, err := StartControlServer("tcp:127.0.0.1:0", "", nil); err == nil {
		t.Fatal("expected empty control token to be rejected")
	}
	if _, err := StartControlServer("tcp:127.0.0.1:0", "   ", nil); err == nil {
		t.Fatal("expected whitespace control token to be rejected")
	}
}

func TestCrossDirectionForwardConflictsAndAtomicRollback(t *testing.T) {
	h := newTestHarness(t, Config{
		Policy: PolicyConfig{Generation: 2},
	}, EngineOptions{})

	// 1. ApplyState rejects h2g and g2h sharing the same guest_address.
	conflictIP := []ForwardSpec{
		{ID: "h1", Direction: ForwardHostToGuest, Protocol: "tcp", HostAddr: "127.0.0.1", HostPort: 0, GuestAddr: "10.0.2.101", GuestPort: 8080},
		{ID: "g1", Direction: ForwardGuestToHost, Protocol: "tcp", HostAddr: "127.0.0.1", HostPort: 9000, GuestAddr: "10.0.2.101", GuestPort: 9000},
	}
	if _, err := h.engine.ApplyState(StateUpdate{
		Policy:   PolicyConfig{Generation: 3},
		Forwards: &conflictIP,
	}); err == nil {
		t.Fatal("expected cross-direction shared guest_address to be rejected")
	}

	// 2. AddForward rejects adding h2g on a guest_address already owned by g2h and vice versa.
	if _, err := h.engine.AddForward(ForwardSpec{
		ID:        "g1",
		Direction: ForwardGuestToHost,
		Protocol:  "tcp",
		HostAddr:  "127.0.0.1",
		HostPort:  9000,
		GuestAddr: "10.0.2.102",
		GuestPort: 9000,
	}); err != nil {
		t.Fatalf("AddForward g1: %v", err)
	}
	if _, err := h.engine.AddForward(ForwardSpec{
		ID:        "h1",
		Direction: ForwardHostToGuest,
		Protocol:  "tcp",
		HostAddr:  "127.0.0.1",
		HostPort:  0,
		GuestAddr: "10.0.2.102",
		GuestPort: 8080,
	}); err == nil {
		t.Fatal("expected h2g on active g2h virtual IP to be rejected")
	}

	// 3. Stale generation in ApplyState rolls back staged guest NIC IP and host socket cleanly.
	stagedFwds := []ForwardSpec{
		{ID: "g1", Direction: ForwardGuestToHost, Protocol: "tcp", HostAddr: "127.0.0.1", HostPort: 9000, GuestAddr: "10.0.2.102", GuestPort: 9000},
		{ID: "g2", Direction: ForwardGuestToHost, Protocol: "tcp", HostAddr: "127.0.0.1", HostPort: 9001, GuestAddr: "10.0.2.105", GuestPort: 9001},
		{ID: "h2", Direction: ForwardHostToGuest, Protocol: "tcp", HostAddr: "127.0.0.1", HostPort: 0, GuestPort: 8081},
	}
	if _, err := h.engine.ApplyState(StateUpdate{
		Policy:   PolicyConfig{Generation: 1}, // stale (< 2)
		Forwards: &stagedFwds,
	}); err == nil {
		t.Fatal("expected stale generation ApplyState to fail")
	}
	if got := h.engine.ListForwards(); len(got) != 1 || got[0].ID != "g1" {
		t.Fatalf("expected rollback to preserve only g1, got %+v", got)
	}
	if h.engine.GuestForwards.OwnsVirtualIP(netip.MustParseAddr("10.0.2.105")) {
		t.Fatal("expected rolled-back g2 virtual IP 10.0.2.105 not to remain owned")
	}
}

func TestEndToEndUDPIngressWildcardReplyAndRevocation(t *testing.T) {
	h := newTestHarness(t, Config{
		Policy: PolicyConfig{},
		Forwards: []ForwardSpec{
			{ID: "wild-udp", Direction: ForwardHostToGuest, Protocol: "udp", HostAddr: "0.0.0.0", HostPort: 0, GuestPort: 8089},
		},
	}, EngineOptions{})

	guestUDP, err := h.guestListenUDP(8089)
	if err != nil {
		t.Fatalf("guestListenUDP: %v", err)
	}
	t.Cleanup(func() { _ = guestUDP.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := guestUDP.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = guestUDP.WriteTo(buf[:n], addr)
		}
	}()

	hostPort := h.engine.ListForwards()[0].HostPort
	client, err := net.DialTimeout("udp4", fmt.Sprintf("127.0.0.1:%d", hostPort), 2*time.Second)
	if err != nil {
		t.Fatalf("dial wildcard UDP ingress: %v", err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := client.Write([]byte("wild-ok")); err != nil {
		t.Fatalf("write UDP: %v", err)
	}
	buf := make([]byte, 32)
	n, err := client.Read(buf)
	if err != nil || string(buf[:n]) != "wild-ok" {
		t.Fatalf("wildcard UDP echo = %q err=%v", buf[:n], err)
	}

	if err := h.engine.ApplyPolicy(PolicyConfig{Ingress: []IngressRule{{Action: "deny"}}}); err != nil {
		t.Fatalf("ApplyPolicy deny: %v", err)
	}
	_ = client.SetDeadline(time.Now().Add(200 * time.Millisecond))
	_, _ = client.Write([]byte("denied"))
	if _, err := client.Read(buf); err == nil {
		t.Fatal("expected wildcard UDP packet dropped after ingress deny")
	}
}

func TestStageReconcileAutogeneratedIDDoesNotCollideWithRetainedForward(t *testing.T) {
	h := newTestHarness(t, Config{
		Policy: PolicyConfig{},
	}, EngineOptions{})

	// 1. IngressManager: start with an existing hfwd-1, reset nextID to 0 so
	//    the next autogenerated candidate would collide with hfwd-1, and place
	//    a brand-new anonymous forward BEFORE the existing forward in desired.
	existingH2G, err := h.engine.AddForward(ForwardSpec{
		Direction: ForwardHostToGuest,
		Protocol:  "tcp",
		HostAddr:  "127.0.0.1",
		HostPort:  0,
		GuestPort: 8001,
	})
	if err != nil {
		t.Fatalf("AddForward existing h2g: %v", err)
	}
	if existingH2G.ID != "hfwd-1" {
		t.Fatalf("expected existing ID hfwd-1, got %q", existingH2G.ID)
	}
	h.engine.Ingress.nextID.Store(0)

	// 2. GuestForwardManager: same collision setup with gfwd-1.
	existingG2H, err := h.engine.AddForward(ForwardSpec{
		Direction: ForwardGuestToHost,
		Protocol:  "tcp",
		HostAddr:  "127.0.0.1",
		HostPort:  9001,
		GuestAddr: "10.0.2.101",
		GuestPort: 9001,
	})
	if err != nil {
		t.Fatalf("AddForward existing g2h: %v", err)
	}
	if existingG2H.ID != "gfwd-1" {
		t.Fatalf("expected existing ID gfwd-1, got %q", existingG2H.ID)
	}
	h.engine.GuestForwards.nextID.Store(0)

	desired := []ForwardSpec{
		{Direction: ForwardHostToGuest, Protocol: "tcp", HostAddr: "127.0.0.1", HostPort: 0, GuestPort: 8002},
		{Direction: ForwardHostToGuest, Protocol: "tcp", HostAddr: "127.0.0.1", HostPort: existingH2G.HostPort, GuestPort: 8001},
		{Direction: ForwardGuestToHost, Protocol: "tcp", HostAddr: "127.0.0.1", HostPort: 9002, GuestAddr: "10.0.2.101", GuestPort: 9002},
		{Direction: ForwardGuestToHost, Protocol: "tcp", HostAddr: "127.0.0.1", HostPort: 9001, GuestAddr: "10.0.2.101", GuestPort: 9001},
	}
	if _, err := h.engine.ApplyState(StateUpdate{
		Policy:   PolicyConfig{Generation: 2},
		Forwards: &desired,
	}); err != nil {
		t.Fatalf("ApplyState reconcile: %v", err)
	}

	got := h.engine.ListForwards()
	if len(got) != 4 {
		t.Fatalf("expected 4 distinct forwards after reconcile, got %d: %+v", len(got), got)
	}
	ids := make(map[string]ForwardSpec, len(got))
	for _, f := range got {
		ids[f.ID] = f
	}
	if ids["hfwd-1"].HostPort != existingH2G.HostPort {
		t.Fatalf("expected retained h2g to keep hfwd-1 on port %d, got %+v", existingH2G.HostPort, ids["hfwd-1"])
	}
	if ids["gfwd-1"].GuestPort != 9001 {
		t.Fatalf("expected retained g2h to keep gfwd-1 on guest port 9001, got %+v", ids["gfwd-1"])
	}
}

func (h *testHarness) resolveGuestA(name string) netip.Addr {
	h.t.Helper()
	resp, err := h.guestDNSQuery(name, dns.TypeA, true)
	if err != nil {
		h.t.Fatalf("guestDNSQuery(%s): %v", name, err)
	}
	if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) == 0 {
		h.t.Fatalf("guestDNSQuery(%s): rcode=%d answers=%d", name, resp.Rcode, len(resp.Answer))
	}
	a, ok := resp.Answer[0].(*dns.A)
	if !ok {
		h.t.Fatalf("guestDNSQuery(%s): expected *dns.A, got %T", name, resp.Answer[0])
	}
	addr, ok := netip.AddrFromSlice(a.A.To4())
	if !ok {
		h.t.Fatalf("guestDNSQuery(%s): invalid A record %v", name, a.A)
	}
	return addr
}

func TestFakeIPHonorsEarlierCIDRInspectionExemption(t *testing.T) {
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 4096)
				n, err := conn.Read(buf)
				if err == nil && n > 0 {
					_, _ = conn.Write(append([]byte("RAW:"), buf[:n]...))
				}
			}(c)
		}
	}()

	resolver := &stubResolver{addrs: map[string][]net.IPAddr{
		"exempt.example": {{IP: net.ParseIP("93.184.216.10")}},
		"domain.example": {{IP: net.ParseIP("93.184.217.20")}},
	}}
	h := newTestHarness(t, Config{
		Policy: PolicyConfig{
			InspectSNI:    boolPtr(true),
			Egress: []EgressRule{
				// Earlier CIDR allow exempts 93.184.216.0/24 from L7 inspection.
				{Action: "allow", CIDRs: []string{"93.184.216.0/24"}, Ports: []int{80, 443}, Protocol: "tcp"},
				// Later domain allow still requires L7 inspection for non-CIDR IPs.
				{Action: "allow", Domains: []string{"exempt.example", "domain.example"}, Ports: []int{80, 443}, Protocol: "tcp"},
			},
		},
	}, EngineOptions{
		Resolver: resolver,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, echoLn.Addr().String())
		},
	})

	// 1. exempt.example resolves into earlier CIDR 203.0.113.0/24:
	//    Port 80 bypasses HTTP Host proxy (raw non-HTTP payload passes through).
	exemptIP := h.resolveGuestA("exempt.example")
	conn80, err := h.guestDialTCP(exemptIP, 80)
	if err != nil {
		t.Fatalf("dial exempt.example:80: %v", err)
	}
	_ = conn80.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn80.Write([]byte("NOT-HTTP-BINARY\n")); err != nil {
		t.Fatalf("write exempt:80: %v", err)
	}
	resp80, err := io.ReadAll(conn80)
	_ = conn80.Close()
	if err != nil || string(resp80) != "RAW:NOT-HTTP-BINARY\n" {
		t.Fatalf("expected raw bypass on CIDR-exempt port 80, got %q err=%v", resp80, err)
	}

	//    Port 443 bypasses TLS ECH rejection (ECH ClientHello passes through).
	echList := buildTestECHConfigList(t, "public.example")
	echHello := captureClientHello(t, &tls.Config{
		ServerName:                     "exempt.example",
		EncryptedClientHelloConfigList: echList,
	})
	conn443, err := h.guestDialTCP(exemptIP, 443)
	if err != nil {
		t.Fatalf("dial exempt.example:443: %v", err)
	}
	_ = conn443.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn443.Write(echHello); err != nil {
		t.Fatalf("write ECH to exempt:443: %v", err)
	}
	resp443, err := io.ReadAll(conn443)
	_ = conn443.Close()
	if err != nil || !bytes.HasPrefix(resp443, []byte("RAW:")) {
		t.Fatalf("expected raw ECH bypass on CIDR-exempt port 443, got %q err=%v", resp443, err)
	}

	// 2. domain.example resolves to 198.51.100.20 (NOT in earlier CIDR):
	//    Port 80 still enforces HTTP Host inspection (mismatched Host gets 403).
	domainIP := h.resolveGuestA("domain.example")
	dom80, err := h.guestDialTCP(domainIP, 80)
	if err != nil {
		t.Fatalf("dial domain.example:80: %v", err)
	}
	_ = dom80.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = dom80.Write([]byte("GET / HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n"))
	domResp80, _ := io.ReadAll(dom80)
	_ = dom80.Close()
	if !strings.Contains(string(domResp80), "403 Forbidden") {
		t.Fatalf("expected 403 Forbidden for non-CIDR domain.example:80 mismatched Host, got %q", domResp80)
	}

	//    Port 443 still rejects ECH ClientHello.
	dom443, err := h.guestDialTCP(domainIP, 443)
	if err != nil {
		t.Fatalf("dial domain.example:443: %v", err)
	}
	_ = dom443.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = dom443.Write(echHello)
	domResp443, _ := io.ReadAll(dom443)
	_ = dom443.Close()
	if bytes.HasPrefix(domResp443, []byte("RAW:")) {
		t.Fatalf("expected non-CIDR domain.example:443 ECH to be rejected, got %q", domResp443)
	}
}

func TestHTTPProxyResponseHeaderTimeoutAndMaxResponseHeaderBytes(t *testing.T) {
	var mode atomic.Int32 // 0 = hang, 1 = oversized headers, 2 = healthy 200
	hangRelease := make(chan struct{})
	defer close(hangRelease)

	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	defer upLn.Close()
	go func() {
		for {
			c, err := upLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = http.ReadRequest(bufio.NewReader(conn))
				switch mode.Load() {
				case 0:
					<-hangRelease
				case 1:
					// >64 KiB response headers to trigger Transport.MaxResponseHeaderBytes.
					var b strings.Builder
					b.WriteString("HTTP/1.1 200 OK\r\n")
					for i := 0; i < 80; i++ {
						fmt.Fprintf(&b, "X-Pad-%02d: %s\r\n", i, strings.Repeat("a", 1000))
					}
					b.WriteString("Content-Length: 2\r\nConnection: close\r\n\r\nok")
					_, _ = conn.Write([]byte(b.String()))
				default:
					_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"))
				}
			}(c)
		}
	}()

	h := newTestHarness(t, Config{
		Policy: PolicyConfig{
			InspectSNI:    boolPtr(true),
			Egress: []EgressRule{
				{Action: "allow", Domains: []string{"slow.example"}, Ports: []int{80}, Protocol: "tcp"},
			},
		},
		MaxTCPEgressFlows: 1,
	}, EngineOptions{
		Resolver: &stubResolver{addrs: map[string][]net.IPAddr{
			"slow.example": {{IP: net.ParseIP("93.184.216.34")}},
		}},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, upLn.Addr().String())
		},
	})
	h.engine.Egress.httpResponseHeaderTimeout = 150 * time.Millisecond

	targetIP := h.resolveGuestA("slow.example")

	// 1. Hanging upstream must time out and release the sole TCP egress slot.
	c1, err := h.guestDialTCP(targetIP, 80)
	if err != nil {
		t.Fatalf("dial c1: %v", err)
	}
	_ = c1.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = c1.Write([]byte("GET /hang HTTP/1.1\r\nHost: slow.example\r\nConnection: close\r\n\r\n"))
	r1, _ := io.ReadAll(c1)
	_ = c1.Close()
	if !strings.Contains(string(r1), "502 Bad Gateway") {
		t.Fatalf("expected 502 Bad Gateway on ResponseHeaderTimeout, got %q", r1)
	}

	// 2. Oversized (>64 KiB) upstream response headers must be rejected with 502.
	mode.Store(1)
	c2, err := h.guestDialTCP(targetIP, 80)
	if err != nil {
		t.Fatalf("dial c2: %v", err)
	}
	_ = c2.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = c2.Write([]byte("GET /big-hdr HTTP/1.1\r\nHost: slow.example\r\nConnection: close\r\n\r\n"))
	r2, _ := io.ReadAll(c2)
	_ = c2.Close()
	if !strings.Contains(string(r2), "502 Bad Gateway") {
		t.Fatalf("expected 502 Bad Gateway for >64KiB upstream response headers, got %q", r2)
	}

	// 3. Subsequent normal request succeeds, proving the single egress slot was freed.
	mode.Store(2)
	c3, err := h.guestDialTCP(targetIP, 80)
	if err != nil {
		t.Fatalf("dial c3: %v", err)
	}
	_ = c3.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = c3.Write([]byte("GET /ok HTTP/1.1\r\nHost: slow.example\r\nConnection: close\r\n\r\n"))
	r3, _ := io.ReadAll(c3)
	_ = c3.Close()
	if !strings.Contains(string(r3), "200 OK") {
		t.Fatalf("expected 200 OK after slot freed, got %q", r3)
	}
}

type transientErrListener struct {
	net.Listener
	failOnce atomic.Bool
}

func (l *transientErrListener) Accept() (net.Conn, error) {
	if l.failOnce.CompareAndSwap(true, false) {
		return nil, errors.New("simulated transient accept error")
	}
	return l.Listener.Accept()
}

func TestIngressInternalIsolationAndTransientAcceptRetry(t *testing.T) {
	h := newTestHarness(t, Config{
		Policy: PolicyConfig{},
		InternalIngress: []ForwardSpec{
			{ID: "internal-agent", Direction: ForwardHostToGuest, Protocol: "tcp", HostAddr: "127.0.0.1", HostPort: 0, GuestPort: 2222},
		},
	}, EngineOptions{})

	guestLn, err := h.guestListenTCP(2222)
	if err != nil {
		t.Fatalf("guestListenTCP: %v", err)
	}
	t.Cleanup(func() { _ = guestLn.Close() })
	go func() {
		for {
			c, err := guestLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = conn.Write([]byte("agent-ok"))
			}(c)
		}
	}()

	// 1. Saturate the entire user ingress semaphore and verify the internal
	//    agent listener still accepts connections without starvation.
	for i := 0; i < cap(h.engine.Ingress.tcpSem); i++ {
		h.engine.Ingress.tcpSem <- struct{}{}
	}
	defer func() {
		for i := 0; i < cap(h.engine.Ingress.tcpSem); i++ {
			<-h.engine.Ingress.tcpSem
		}
	}()

	agentAddr := h.engine.Ingress.internalEntries[0].tcpLn.Addr().String()
	c, err := net.DialTimeout("tcp", agentAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial internal agent while user tcpSem saturated: %v", err)
	}
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	got, err := io.ReadAll(c)
	_ = c.Close()
	if err != nil || string(got) != "agent-ok" {
		t.Fatalf("expected agent-ok despite saturated user pool, got %q err=%v", got, err)
	}

	// 2. Transient Accept() error must retry with backoff instead of killing the listener.
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen raw: %v", err)
	}
	flaky := &transientErrListener{Listener: rawLn}
	flaky.failOnce.Store(true)
	ctx, cancel := context.WithCancel(context.Background())
	entry := &activeIngressForward{
		spec:     ForwardSpec{ID: "flaky", Direction: ForwardHostToGuest, Protocol: "tcp", HostAddr: "127.0.0.1", GuestPort: 2222},
		internal: true,
		guestIP:  h.engine.Ingress.guestIP,
		hostIP:   netip.MustParseAddr("127.0.0.1"),
		tcpLn:    flaky,
		tcpSem:   make(chan struct{}, 4),
		ctx:      ctx,
		cancel:   cancel,
	}
	h.engine.Ingress.startLoops(entry)
	defer entry.close()

	c2, err := net.DialTimeout("tcp", rawLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial listener after transient Accept error: %v", err)
	}
	_ = c2.SetDeadline(time.Now().Add(2 * time.Second))
	got2, err := io.ReadAll(c2)
	_ = c2.Close()
	if err != nil || string(got2) != "agent-ok" {
		t.Fatalf("expected listener to recover from transient Accept error, got %q err=%v", got2, err)
	}
}

func TestDNSTCPConcurrentConnectionLimit(t *testing.T) {
	h := newTestHarness(t, Config{
		Policy: PolicyConfig{
			Egress: []EgressRule{
				{Action: "allow", Domains: []string{"allowed.example"}, Ports: []int{443}, Protocol: "tcp"},
			},
		},
		MaxDNSWorkers: 2,
	}, EngineOptions{})

	// Hold 2 idle TCP DNS connections open (filling netutil.LimitListener(2)).
	c1, err := h.guestDialTCP(netip.MustParseAddr(DefaultDNSIP), 53)
	if err != nil {
		t.Fatalf("dial tcp dns 1: %v", err)
	}
	defer c1.Close()
	c2, err := h.guestDialTCP(netip.MustParseAddr(DefaultDNSIP), 53)
	if err != nil {
		t.Fatalf("dial tcp dns 2: %v", err)
	}
	defer c2.Close()

	// Send one query on c1 to confirm both slots are accepted.
	req := new(dns.Msg)
	req.SetQuestion("allowed.example.", dns.TypeA)
	wire, err := req.Pack()
	if err != nil {
		t.Fatalf("pack dns: %v", err)
	}
	frame := append([]byte{byte(len(wire) >> 8), byte(len(wire))}, wire...)
	_ = c1.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c1.Write(frame); err != nil {
		t.Fatalf("write c1: %v", err)
	}
	lenBuf := make([]byte, 2)
	if _, err := io.ReadFull(c1, lenBuf); err != nil {
		t.Fatalf("read len c1: %v", err)
	}
	respBuf := make([]byte, int(lenBuf[0])<<8|int(lenBuf[1]))
	if _, err := io.ReadFull(c1, respBuf); err != nil {
		t.Fatalf("read body c1: %v", err)
	}

	// Open a 3rd TCP DNS connection while c1 and c2 remain open; it must block
	// waiting for a LimitListener slot until one of c1/c2 closes.
	c3, err := h.guestDialTCP(netip.MustParseAddr(DefaultDNSIP), 53)
	if err != nil {
		t.Fatalf("dial tcp dns 3: %v", err)
	}
	defer c3.Close()
	if _, err := c3.Write(frame); err != nil {
		t.Fatalf("write c3: %v", err)
	}
	_ = c3.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	if _, err := io.ReadFull(c3, lenBuf); err == nil {
		t.Fatal("expected 3rd concurrent TCP DNS query to block while 2 connections hold LimitListener slots")
	}

	// Closing c1 frees a LimitListener slot and unblocks c3 immediately.
	_ = c1.Close()
	_ = c3.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(c3, lenBuf); err != nil {
		t.Fatalf("expected c3 to succeed after c1 closed: %v", err)
	}
}

func TestMixedDNSAnswersFallbackToL7InspectionOrderIndependent(t *testing.T) {
	// Upstream HTTP server on loopback, dialed only for the inspected public IP.
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	defer upLn.Close()
	upSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "l7-ok:"+r.Host)
		}),
	}
	go func() { _ = upSrv.Serve(upLn) }()
	defer upSrv.Close()

	exemptIP := "93.184.216.10"
	inspectedIP := "93.184.217.20"
	privateIP := "10.0.0.1"

	cases := []struct {
		name  string
		addrs []net.IPAddr
	}{
		{
			name: "inspected_then_private_denied",
			addrs: []net.IPAddr{
				{IP: net.ParseIP(inspectedIP)},
				{IP: net.ParseIP(privateIP)},
			},
		},
		{
			name: "exempt_refused_then_inspected",
			addrs: []net.IPAddr{
				{IP: net.ParseIP(exemptIP)},
				{IP: net.ParseIP(inspectedIP)},
			},
		},
		{
			name: "inspected_then_exempt_refused",
			addrs: []net.IPAddr{
				{IP: net.ParseIP(inspectedIP)},
				{IP: net.ParseIP(exemptIP)},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resolver := &stubResolver{addrs: map[string][]net.IPAddr{
				"mixed.example": tc.addrs,
			}}
			h := newTestHarness(t, Config{
				Policy: PolicyConfig{
					InspectSNI:    boolPtr(true),
					Egress: []EgressRule{
						{Action: "allow", CIDRs: []string{exemptIP + "/32"}, Ports: []int{80}, Protocol: "tcp"},
						{Action: "allow", Domains: []string{"mixed.example"}, Ports: []int{80}, Protocol: "tcp"},
					},
				},
			}, EngineOptions{
				Resolver: resolver,
				DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
					host, _, _ := net.SplitHostPort(address)
					if host == exemptIP {
						return nil, errors.New("connection refused")
					}
					if host == inspectedIP {
						return (&net.Dialer{}).DialContext(ctx, "tcp", upLn.Addr().String())
					}
					return nil, fmt.Errorf("unexpected dial to %s", address)
				},
			})

			fakeIP := h.resolveGuestA("mixed.example")
			c, err := h.guestDialTCP(fakeIP, 80)
			if err != nil {
				t.Fatalf("guest dial mixed.example: %v", err)
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(3 * time.Second))
			if _, err := io.WriteString(c, "GET / HTTP/1.1\r\nHost: mixed.example\r\nConnection: close\r\n\r\n"); err != nil {
				t.Fatalf("write HTTP request: %v", err)
			}
			resp, err := http.ReadResponse(bufio.NewReader(c), nil)
			if err != nil {
				t.Fatalf("read HTTP response: %v", err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != 200 || string(body) != "l7-ok:mixed.example" {
				t.Fatalf("unexpected response status=%d body=%q", resp.StatusCode, body)
			}
		})
	}
}

func TestCrossDirectionForwardIDReconciliationAndInstanceIDDelete(t *testing.T) {
	h := newTestHarness(t, Config{
		Policy: PolicyConfig{},
		Forwards: []ForwardSpec{
			{
				ID:        "hfwd-1",
				Direction: ForwardGuestToHost,
				Protocol:  "tcp",
				HostAddr:  "127.0.0.1",
				HostPort:  9001,
				GuestAddr: "10.0.2.20",
				GuestPort: 9001,
			},
		},
	}, EngineOptions{})

	initial := h.engine.ListForwards()
	if len(initial) != 1 || initial[0].ID != "hfwd-1" || initial[0].InstanceID == "" {
		t.Fatalf("unexpected initial forwards: %+v", initial)
	}
	origG2HInst := initial[0].InstanceID

	// Reconcile with the same g2h forward omitted ID + a new anonymous h2g forward:
	// the retained g2h forward must keep ID "hfwd-1" and its InstanceID while the
	// new h2g forward allocates a distinct ID.
	desiredForwards := []ForwardSpec{
		{
			Direction: ForwardGuestToHost,
			Protocol:  "tcp",
			HostAddr:  "127.0.0.1",
			HostPort:  9001,
			GuestAddr: "10.0.2.20",
			GuestPort: 9001,
		},
		{
			Direction: ForwardHostToGuest,
			Protocol:  "tcp",
			HostAddr:  "127.0.0.1",
			HostPort:  0,
			GuestPort: 8080,
		},
	}
	if _, err := h.engine.ApplyState(StateUpdate{
		Policy:   PolicyConfig{Generation: 2},
		Forwards: &desiredForwards,
	}); err != nil {
		t.Fatalf("ApplyState cross-direction reconcile: %v", err)
	}

	after := h.engine.ListForwards()
	if len(after) != 2 {
		t.Fatalf("expected 2 forwards after reconcile, got %+v", after)
	}
	var g2hSpec, h2gSpec ForwardSpec
	for _, f := range after {
		if f.Direction == ForwardGuestToHost {
			g2hSpec = f
		} else {
			h2gSpec = f
		}
	}
	if g2hSpec.ID != "hfwd-1" || g2hSpec.InstanceID != origG2HInst {
		t.Fatalf("expected g2h forward to retain ID hfwd-1 and InstanceID %q, got %+v", origG2HInst, g2hSpec)
	}
	if h2gSpec.ID == "" || h2gSpec.ID == g2hSpec.ID || h2gSpec.InstanceID == "" {
		t.Fatalf("expected distinct h2g forward ID/InstanceID, got %+v", h2gSpec)
	}

	// Remove and recreate h2g forward with the same ID: deleting with the stale
	// InstanceID must return ErrForwardNotFound and keep the replacement alive.
	oldH2GInst := h2gSpec.InstanceID
	if err := h.engine.RemoveForwardIfInstance(h2gSpec.ID, oldH2GInst); err != nil {
		t.Fatalf("remove matching InstanceID: %v", err)
	}
	recreated, err := h.engine.AddForward(ForwardSpec{
		ID:        h2gSpec.ID,
		Direction: ForwardHostToGuest,
		Protocol:  "tcp",
		HostAddr:  "127.0.0.1",
		HostPort:  0,
		GuestPort: 8080,
	})
	if err != nil {
		t.Fatalf("recreate forward: %v", err)
	}
	if recreated.InstanceID == "" || recreated.InstanceID == oldH2GInst {
		t.Fatalf("expected fresh InstanceID on recreation, old=%q new=%q", oldH2GInst, recreated.InstanceID)
	}
	if err := h.engine.RemoveForwardIfInstance(h2gSpec.ID, oldH2GInst); !errors.Is(err, ErrForwardNotFound) {
		t.Fatalf("expected ErrForwardNotFound for stale InstanceID, got %v", err)
	}
	if len(h.engine.ListForwards()) != 2 {
		t.Fatalf("stale InstanceID delete must leave replacement forward intact: %+v", h.engine.ListForwards())
	}
	if err := h.engine.RemoveForwardIfInstance(h2gSpec.ID, recreated.InstanceID); err != nil {
		t.Fatalf("expected matching InstanceID delete to succeed, got %v", err)
	}
}

type terminalAcceptListener struct {
	yielded atomic.Bool
	conn    net.Conn
	release chan struct{}
}

func (l *terminalAcceptListener) Accept() (net.Conn, error) {
	if l.yielded.CompareAndSwap(false, true) {
		return l.conn, nil
	}
	<-l.release
	return nil, syscall.EBADF
}
func (l *terminalAcceptListener) Close() error { return nil }
func (l *terminalAcceptListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345}
}

func TestIngressTerminalAcceptErrorClosesActiveConnections(t *testing.T) {
	h := newTestHarness(t, Config{
		Policy: PolicyConfig{},
	}, EngineOptions{})

	guestLn, err := h.guestListenTCP(4321)
	if err != nil {
		t.Fatalf("guest listen tcp: %v", err)
	}
	defer guestLn.Close()
	go func() {
		c, err := guestLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(io.Discard, c)
	}()

	clientSide, serverSide := net.Pipe()
	defer clientSide.Close()

	ln := &terminalAcceptListener{conn: serverSide, release: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	entry := &activeIngressForward{
		spec: ForwardSpec{
			ID:         "term-ebadf",
			InstanceID: "hi-999",
			Direction:  ForwardHostToGuest,
			Protocol:   "tcp",
			HostAddr:   "127.0.0.1",
			HostPort:   12345,
			GuestAddr:  DefaultGuestIP,
			GuestPort:  4321,
		},
		guestIP: h.engine.Ingress.guestIP,
		hostIP:  netip.MustParseAddr("127.0.0.1"),
		tcpLn:   ln,
		tcpSem:  make(chan struct{}, 4),
		ctx:     ctx,
		cancel:  cancel,
	}
	h.engine.Ingress.mu.Lock()
	h.engine.Ingress.userByID[entry.spec.ID] = entry
	h.engine.Ingress.mu.Unlock()
	h.engine.Ingress.startLoops(entry)

	// Wait until the accepted connection is tracked on entry.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		entry.mu.Lock()
		n := len(entry.tcpConns)
		entry.mu.Unlock()
		if n == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Trigger terminal EBADF on Accept; active hostConn must be closed immediately.
	close(ln.release)
	_ = clientSide.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1)
	if _, err := clientSide.Read(buf); err == nil {
		t.Fatal("expected established connection to close on terminal EBADF")
	}
	entry.wg.Wait()
	if len(h.engine.Ingress.List()) != 0 {
		t.Fatalf("expected failed forward to be removed from userByID, got %+v", h.engine.Ingress.List())
	}
}

func TestHTTPProxyBodyIdleTimeouts(t *testing.T) {
	stalledDownstreamRelease := make(chan struct{})
	defer close(stalledDownstreamRelease)
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	defer upLn.Close()
	upSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/stall-resp" {
				w.Header().Set("Content-Type", "text/plain")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, "chunk-1\n")
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
				select {
				case <-stalledDownstreamRelease:
				case <-r.Context().Done():
				}
				return
			}
			_, _ = io.ReadAll(r.Body)
			w.WriteHeader(http.StatusOK)
		}),
	}
	go func() { _ = upSrv.Serve(upLn) }()
	defer upSrv.Close()

	h := newTestHarness(t, Config{
		Policy: PolicyConfig{
			InspectSNI:    boolPtr(true),
			Egress: []EgressRule{
				{Action: "allow", Domains: []string{"slow.example"}, Ports: []int{80}, Protocol: "tcp"},
			},
		},
		MaxTCPEgressFlows: 1,
	}, EngineOptions{
		Resolver: &stubResolver{addrs: map[string][]net.IPAddr{
			"slow.example": {{IP: net.ParseIP("93.184.216.34")}},
		}},
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", upLn.Addr().String())
		},
	})
	h.engine.Egress.httpBodyIdleTimeout = 150 * time.Millisecond
	fakeIP := h.resolveGuestA("slow.example")

	// Subtest 1: Stalled upstream mid-body response times out and frees the single TCP slot.
	c1, err := h.guestDialTCP(fakeIP, 80)
	if err != nil {
		t.Fatalf("dial stall-resp: %v", err)
	}
	_ = c1.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(c1, "GET /stall-resp HTTP/1.1\r\nHost: slow.example\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatalf("write stall-resp: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c1), nil)
	if err != nil {
		t.Fatalf("read stall-resp headers: %v", err)
	}
	_, bodyErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	_ = c1.Close()
	if bodyErr == nil {
		t.Fatal("expected stalled mid-body response to abort with read error")
	}

	// Subtest 2: Stalled guest upload times out and frees the single TCP slot.
	c2, err := h.guestDialTCP(fakeIP, 80)
	if err != nil {
		t.Fatalf("dial stall-upload: %v", err)
	}
	if _, err := io.WriteString(c2, "POST /upload HTTP/1.1\r\nHost: slow.example\r\nContent-Length: 1000\r\n\r\nhello"); err != nil {
		t.Fatalf("write partial upload: %v", err)
	}
	// Wait until the single TCP flow slot becomes free again.
	slotFreed := false
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if len(h.engine.Egress.tcpSem) == 0 {
			slotFreed = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	_ = c2.Close()
	if !slotFreed {
		t.Fatal("expected stalled guest upload to time out and release TCP egress slot")
	}
}

type deadlineTrackingConn struct {
	net.Conn
	readErr       error
	blockWrites   bool
	writeDeadline atomic.Int64
}

func (c *deadlineTrackingConn) Read(p []byte) (int, error) {
	if c.readErr != nil {
		return 0, c.readErr
	}
	return c.Conn.Read(p)
}

func (c *deadlineTrackingConn) Write(p []byte) (int, error) {
	if c.blockWrites {
		dl := time.Unix(0, c.writeDeadline.Load())
		if !dl.IsZero() {
			time.Sleep(time.Until(dl))
			return 0, context.DeadlineExceeded
		}
	}
	return c.Conn.Write(p)
}

func (c *deadlineTrackingConn) SetWriteDeadline(t time.Time) error {
	c.writeDeadline.Store(t.UnixNano())
	return c.Conn.SetWriteDeadline(t)
}

func TestSpliceErrorClosesPeerUDPWriteDeadlineAndDNSWriteTimeout(t *testing.T) {
	// 1. spliceBidirectional closes both ends immediately on non-EOF error.
	a1, a2 := net.Pipe()
	b1, b2 := net.Pipe()
	defer a2.Close()
	defer b2.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		spliceBidirectional(&deadlineTrackingConn{Conn: a1, readErr: errors.New("boom")}, b1)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("spliceBidirectional hung instead of closing peer on Read error")
	}

	// 2. proxyUDPSession sets write deadline so blocked UDP writes time out promptly.
	ua1, ua2 := net.Pipe()
	ub1, ub2 := net.Pipe()
	defer ua2.Close()
	defer ub2.Close()
	blockedDst := &deadlineTrackingConn{Conn: ub1, blockWrites: true}
	udpDone := make(chan struct{})
	go func() {
		defer close(udpDone)
		proxyUDPSession(ua1, blockedDst, 80*time.Millisecond)
	}()
	_, _ = ua2.Write([]byte("pkt"))
	select {
	case <-udpDone:
	case <-time.After(2 * time.Second):
		t.Fatal("proxyUDPSession did not time out blocked UDP write")
	}
	if blockedDst.writeDeadline.Load() == 0 {
		t.Fatal("expected proxyUDPSession to set write deadline on dst")
	}

	// 3. writeTimeoutConn sets write deadline on TCP DNS writes.
	dc1, dc2 := net.Pipe()
	defer dc2.Close()
	tracker := &deadlineTrackingConn{Conn: dc1}
	wrapped := &writeTimeoutConn{Conn: tracker, timeout: 500 * time.Millisecond}
	go func() { _, _ = io.Copy(io.Discard, dc2) }()
	if _, err := wrapped.Write([]byte("dns")); err != nil {
		t.Fatalf("writeTimeoutConn Write: %v", err)
	}
	if tracker.writeDeadline.Load() == 0 {
		t.Fatal("expected writeTimeoutConn to set write deadline before Write")
	}
	_ = wrapped.Close()
}

func TestHTTPProxyProgressingUploadKeepAliveReuseAndDialErrorDrain(t *testing.T) {
	var failDial atomic.Bool
	var slowHdrHits atomic.Int32

	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	defer upLn.Close()
	upSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/upload":
				data, err := io.ReadAll(r.Body)
				if err != nil {
					http.Error(w, err.Error(), http.StatusInternalServerError)
					return
				}
				w.Header().Set("Content-Type", "text/plain")
				_, _ = w.Write(data)
			case "/fast":
				w.Header().Set("Content-Type", "text/plain")
				_, _ = io.WriteString(w, "fast-ok")
			case "/slow-header":
				slowHdrHits.Add(1)
				time.Sleep(240 * time.Millisecond)
				w.Header().Set("Content-Type", "text/plain")
				_, _ = io.WriteString(w, "slow-header-ok")
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}),
	}
	go func() { _ = upSrv.Serve(upLn) }()
	defer upSrv.Close()

	h := newTestHarness(t, Config{
		Policy: PolicyConfig{
			InspectSNI:    boolPtr(true),
			Egress: []EgressRule{
				{Action: "allow", Domains: []string{"proxy.example"}, Ports: []int{80}, Protocol: "tcp"},
			},
		},
		MaxTCPEgressFlows: 1,
	}, EngineOptions{
		Resolver: &stubResolver{addrs: map[string][]net.IPAddr{
			"proxy.example": {{IP: net.ParseIP("93.184.216.34")}},
		}},
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			if failDial.Load() {
				return nil, errors.New("simulated upstream dial failure")
			}
			return (&net.Dialer{}).DialContext(ctx, "tcp", upLn.Addr().String())
		},
	})
	h.engine.Egress.httpBodyIdleTimeout = 150 * time.Millisecond
	h.engine.Egress.httpResponseHeaderTimeout = 600 * time.Millisecond
	fakeIP := h.resolveGuestA("proxy.example")

	// 1. Slow but steadily progressing upload exceeding httpBodyIdleTimeout must succeed.
	c1, err := h.guestDialTCP(fakeIP, 80)
	if err != nil {
		t.Fatalf("dial upload: %v", err)
	}
	_ = c1.SetDeadline(time.Now().Add(4 * time.Second))
	const totalPayload = "chunk0chunk1chunk2chunk3chunk4" // 30 bytes
	if _, err := fmt.Fprintf(c1, "POST /upload HTTP/1.1\r\nHost: proxy.example\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", len(totalPayload)); err != nil {
		t.Fatalf("write upload headers: %v", err)
	}
	for i := 0; i < 5; i++ {
		time.Sleep(60 * time.Millisecond) // 5 * 60ms = 300ms > 150ms httpBodyIdleTimeout
		if _, err := io.WriteString(c1, fmt.Sprintf("chunk%d", i)); err != nil {
			t.Fatalf("write upload chunk %d: %v", i, err)
		}
	}
	resp1, err := http.ReadResponse(bufio.NewReader(c1), nil)
	if err != nil {
		t.Fatalf("read upload response: %v", err)
	}
	body1, err := io.ReadAll(resp1.Body)
	_ = resp1.Body.Close()
	_ = c1.Close()
	if err != nil || resp1.StatusCode != http.StatusOK || string(body1) != totalPayload {
		t.Fatalf("progressing upload failed: status=%d body=%q err=%v", resp1.StatusCode, string(body1), err)
	}

	// 2. Reused keep-alive connection after idle gap > httpBodyIdleTimeout must still get
	//    the full httpResponseHeaderTimeout without spurious retry or timeout.
	waitC1 := time.Now().Add(2 * time.Second)
	for len(h.engine.Egress.tcpSem) != 0 && time.Now().Before(waitC1) {
		time.Sleep(10 * time.Millisecond)
	}
	c2, err := h.guestDialTCP(fakeIP, 80)
	if err != nil {
		t.Fatalf("dial keep-alive: %v", err)
	}
	_ = c2.SetDeadline(time.Now().Add(4 * time.Second))
	br2 := bufio.NewReader(c2)
	if _, err := io.WriteString(c2, "GET /fast HTTP/1.1\r\nHost: proxy.example\r\n\r\n"); err != nil {
		t.Fatalf("write fast GET: %v", err)
	}
	respFast, err := http.ReadResponse(br2, nil)
	if err != nil {
		t.Fatalf("read fast response: %v", err)
	}
	fastBody, _ := io.ReadAll(respFast.Body)
	_ = respFast.Body.Close()
	if respFast.StatusCode != http.StatusOK || string(fastBody) != "fast-ok" {
		t.Fatalf("unexpected fast response: %d %q", respFast.StatusCode, string(fastBody))
	}

	// Idle longer than httpBodyIdleTimeout so any lingering socket read deadline would have expired.
	time.Sleep(220 * time.Millisecond)

	if _, err := io.WriteString(c2, "GET /slow-header HTTP/1.1\r\nHost: proxy.example\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatalf("write slow-header GET: %v", err)
	}
	respSlow, err := http.ReadResponse(br2, nil)
	if err != nil {
		t.Fatalf("read slow-header response: %v", err)
	}
	slowBody, _ := io.ReadAll(respSlow.Body)
	_ = respSlow.Body.Close()
	_ = c2.Close()
	if respSlow.StatusCode != http.StatusOK || string(slowBody) != "slow-header-ok" {
		t.Fatalf("unexpected slow-header response: %d %q", respSlow.StatusCode, string(slowBody))
	}
	if got := slowHdrHits.Load(); got != 1 {
		t.Fatalf("expected reused keep-alive socket with 1 upstream hit, got %d", got)
	}

	// 3. Dial failure on POST with unread body must return 502 and free TCP slot immediately
	//    without hanging net/http.Server.finishRequest() body drain.
	failDial.Store(true)
	// Wait briefly for c2's flow slot to release before dialing c3.
	waitDeadline := time.Now().Add(2 * time.Second)
	for len(h.engine.Egress.tcpSem) != 0 && time.Now().Before(waitDeadline) {
		time.Sleep(10 * time.Millisecond)
	}
	c3, err := h.guestDialTCP(fakeIP, 80)
	if err != nil {
		t.Fatalf("dial post fail: %v", err)
	}
	_ = c3.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(c3, "POST /upload HTTP/1.1\r\nHost: proxy.example\r\nContent-Length: 4096\r\n\r\nhello"); err != nil {
		t.Fatalf("write partial POST: %v", err)
	}
	respFail, err := http.ReadResponse(bufio.NewReader(c3), nil)
	if err != nil {
		t.Fatalf("read 502 response: %v", err)
	}
	_, _ = io.ReadAll(respFail.Body)
	_ = respFail.Body.Close()
	if respFail.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 Bad Gateway on dial error, got %d", respFail.StatusCode)
	}
	// Keep c3 open while verifying the server finishes and releases tcpSem promptly
	// (would hang until guest closes if terminal read deadline were cleared).
	slotFreed := false
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if len(h.engine.Egress.tcpSem) == 0 {
			slotFreed = true
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	_ = c3.Close()
	if !slotFreed {
		t.Fatal("expected 502 terminal response on POST with unread body to release TCP slot without draining forever")
	}
}

func TestEgressCIDRPort80AfterDomainDenyFallsThroughToHTTPInspection(t *testing.T) {
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	defer upLn.Close()
	upSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "inspected-cidr-ok:"+r.Host)
		}),
	}
	go func() { _ = upSrv.Serve(upLn) }()
	defer upSrv.Close()

	h := newTestHarness(t, Config{
		Policy: PolicyConfig{
			InspectSNI:    boolPtr(true),
			Egress: []EgressRule{
				{Action: "allow", Domains: []string{"dual.example"}, Ports: []int{443}, Protocol: "tcp"},
				{Action: "allow", CIDRs: []string{"198.51.100.0/24"}, Ports: []int{80}, Protocol: "tcp"},
				{Action: "deny", Domains: []string{"evil.example"}, Ports: []int{80}, Protocol: "tcp"},
				{Action: "allow", CIDRs: []string{"93.184.216.0/24"}, Ports: []int{80}, Protocol: "tcp"},
			},
		},
	}, EngineOptions{
		Resolver: &stubResolver{addrs: map[string][]net.IPAddr{
			"dual.example": {{IP: net.ParseIP("93.184.216.34")}},
		}},
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", upLn.Addr().String())
		},
	})

	fakeIP := h.resolveGuestA("dual.example")
	conn, err := h.guestDialTCP(fakeIP, 80)
	if err != nil {
		t.Fatalf("dial dual.example:80: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: dual.example\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatalf("write HTTP request: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read HTTP response: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "inspected-cidr-ok:dual.example" {
		t.Fatalf("expected CIDR port-80 candidate to fall through to HTTP inspection, got %d %q", resp.StatusCode, string(body))
	}
}

func TestStagedIngressReconcileDropsClosedListenerOnCommit(t *testing.T) {
	h := newTestHarness(t, Config{
		Policy: PolicyConfig{},
	}, EngineOptions{})

	added, err := h.engine.Ingress.Add(ForwardSpec{
		ID:        "retained-dead",
		Direction: ForwardHostToGuest,
		Protocol:  "tcp",
		HostAddr:  "127.0.0.1",
		HostPort:  0,
		GuestPort: 8080,
	})
	if err != nil {
		t.Fatalf("add forward: %v", err)
	}

	staged, err := h.engine.Ingress.StageReconcile([]ForwardSpec{added}, nil)
	if err != nil {
		t.Fatalf("StageReconcile: %v", err)
	}
	// Simulate terminal accept failure closing the retained listener between Stage and Commit.
	h.engine.Ingress.mu.Lock()
	entry := h.engine.Ingress.userByID[added.ID]
	h.engine.Ingress.mu.Unlock()
	entry.closeResources()

	out := staged.Commit()
	if len(out) != 0 || len(h.engine.Ingress.List()) != 0 {
		t.Fatalf("expected Commit to drop terminally closed listener, got out=%+v list=%+v", out, h.engine.Ingress.List())
	}
}

func TestMutationIDEchoAndClientInstanceIDAndPerBootPrefix(t *testing.T) {
	h1 := newTestHarness(t, Config{
		Policy: PolicyConfig{},
	}, EngineOptions{})
	h2 := newTestHarness(t, Config{
		Policy: PolicyConfig{},
	}, EngineOptions{})

	// 1. MutationID echoed on StateSnapshot and cleared by ApplyPolicy.
	snap, err := h1.engine.ApplyState(StateUpdate{
		MutationID: "mut-round5-abc",
		Policy: PolicyConfig{
			Generation:    2,
			Egress:        []EgressRule{{Action: "allow", Domains: []string{"m.example"}}},
		},
	})
	if err != nil {
		t.Fatalf("ApplyState: %v", err)
	}
	if snap.MutationID != "mut-round5-abc" || h1.engine.StateSnapshot().MutationID != "mut-round5-abc" {
		t.Fatalf("expected MutationID echoed in snapshot, got %q / %q", snap.MutationID, h1.engine.StateSnapshot().MutationID)
	}
	if err := h1.engine.ApplyPolicy(PolicyConfig{Generation: 3}); err != nil {
		t.Fatalf("ApplyPolicy: %v", err)
	}
	if got := h1.engine.StateSnapshot().MutationID; got != "" {
		t.Fatalf("expected ApplyPolicy to clear MutationID, got %q", got)
	}

	// 2. Client-supplied InstanceID accepted on AddForward and enforced on RemoveForwardIfInstance.
	f1, err := h1.engine.AddForward(ForwardSpec{
		ID:         "client-inst",
		InstanceID: "qs-inst-custom123",
		Direction:  ForwardHostToGuest,
		Protocol:   "tcp",
		HostAddr:   "127.0.0.1",
		HostPort:   0,
		GuestPort:  8080,
	})
	if err != nil {
		t.Fatalf("AddForward with InstanceID: %v", err)
	}
	if f1.InstanceID != "qs-inst-custom123" {
		t.Fatalf("expected echoed client InstanceID, got %q", f1.InstanceID)
	}
	if err := h1.engine.RemoveForwardIfInstance("client-inst", "qs-inst-wrong"); !errors.Is(err, ErrForwardNotFound) {
		t.Fatalf("expected ErrForwardNotFound on wrong instance_id, got %v", err)
	}
	if err := h1.engine.RemoveForwardIfInstance("client-inst", "qs-inst-custom123"); err != nil {
		t.Fatalf("expected exact instance_id delete to succeed, got %v", err)
	}

	// 3. Fenced delete advances monotonic forward_epoch even on 404, rejecting
	//    delayed POSTs carrying an older expected_epoch forever (even after >256
	//    subsequent forward adds/deletes with zero tombstone eviction).
	epochBefore := h1.engine.StateSnapshot().ForwardEpoch
	if epochBefore == 0 {
		t.Fatalf("expected non-zero initial forward_epoch")
	}
	if err := h1.engine.RemoveForwardFenced("delayed-fwd", "qs-inst-fenced", epochBefore); !errors.Is(err, ErrForwardNotFound) {
		t.Fatalf("expected ErrForwardNotFound on fencing delete, got %v", err)
	}
	epochAfter := h1.engine.StateSnapshot().ForwardEpoch
	if epochAfter != epochBefore+1 {
		t.Fatalf("expected forward_epoch %d after fence, got %d", epochBefore+1, epochAfter)
	}
	for i := 0; i < 270; i++ {
		fid := fmt.Sprintf("churn-%d", i)
		inst := fmt.Sprintf("qs-inst-churn-%d", i)
		if _, err := h1.engine.AddForward(ForwardSpec{
			ID:            fid,
			InstanceID:    inst,
			ExpectedEpoch: epochAfter,
			Direction:     ForwardHostToGuest,
			Protocol:      "tcp",
			HostAddr:      "127.0.0.1",
			HostPort:      0,
			GuestPort:     8083,
		}); err != nil {
			t.Fatalf("churn add %d: %v", i, err)
		}
		if err := h1.engine.RemoveForwardIfInstance(fid, inst); err != nil {
			t.Fatalf("churn remove %d: %v", i, err)
		}
	}
	if _, err := h1.engine.AddForward(ForwardSpec{
		ID:            "delayed-fwd",
		InstanceID:    "qs-inst-fenced",
		ExpectedEpoch: epochBefore,
		Direction:     ForwardHostToGuest,
		Protocol:      "tcp",
		HostAddr:      "127.0.0.1",
		HostPort:      0,
		GuestPort:     8082,
	}); !errors.Is(err, ErrStaleForwardEpoch) {
		t.Fatalf("expected ErrStaleForwardEpoch for delayed POST after 270 churn deletes, got %v", err)
	}
	addedFresh, err := h1.engine.AddForward(ForwardSpec{
		ID:            "delayed-fwd",
		InstanceID:    "qs-inst-fresh",
		ExpectedEpoch: epochAfter,
		Direction:     ForwardHostToGuest,
		Protocol:      "tcp",
		HostAddr:      "127.0.0.1",
		HostPort:      0,
		GuestPort:     8082,
	})
	if err != nil {
		t.Fatalf("expected current epoch add to succeed, got %v", err)
	}
	if addedFresh.ExpectedEpoch != 0 {
		t.Fatalf("expected request-only ExpectedEpoch to be cleared on stored forward, got %d", addedFresh.ExpectedEpoch)
	}
	// Future or MaxUint64 fence_epoch must be rejected without mutating/wrapping forward_epoch.
	for _, badFence := range []uint64{epochAfter + 1, math.MaxUint64} {
		if err := h1.engine.RemoveForwardFenced("delayed-fwd", "qs-inst-wrong", badFence); err == nil {
			t.Fatalf("expected error for future/overflow fence_epoch %d", badFence)
		}
		if got := h1.engine.StateSnapshot().ForwardEpoch; got != epochAfter {
			t.Fatalf("expected forward_epoch %d unchanged after rejected fence %d, got %d", epochAfter, badFence, got)
		}
	}

	// 4. Per-boot random instance prefixes differ across independent sidecar instances.
	a1, err := h1.engine.AddForward(ForwardSpec{ID: "boot-check", Direction: ForwardHostToGuest, Protocol: "tcp", HostAddr: "127.0.0.1", HostPort: 0, GuestPort: 8081})
	if err != nil {
		t.Fatalf("h1 AddForward: %v", err)
	}
	a2, err := h2.engine.AddForward(ForwardSpec{ID: "boot-check", Direction: ForwardHostToGuest, Protocol: "tcp", HostAddr: "127.0.0.1", HostPort: 0, GuestPort: 8081})
	if err != nil {
		t.Fatalf("h2 AddForward: %v", err)
	}
	if a1.InstanceID == a2.InstanceID {
		t.Fatalf("expected per-boot random instance prefixes to differ, both got %q", a1.InstanceID)
	}
}

func TestReverseDNSRespectsEgressIPPolicy(t *testing.T) {
	resolver := &stubResolver{
		ptrs: map[string][]string{
			"1.1.1.1":         {"one.one.one.one."},
			"127.0.0.1":       {"secret-host.local."},
			"::1":             {"secret-host-v6.local."},
			"10.0.0.1":        {"corp-dc.internal."},
			"10.0.2.2":        {"guest-gw.internal."},
			"169.254.169.254": {"metadata.cloud.internal."},
			"192.168.1.50":    {"lan-printer.local."},
		},
	}

	h := newTestHarness(t, Config{
		Policy: PolicyConfig{
			Egress: []EgressRule{{Targets: []string{"public"}, Action: "allow"}},
		},
	}, EngineOptions{Resolver: resolver})

	// Under Egress.allow(PUBLIC): public IP PTR succeeds; loopback, LAN, guest subnet, IMDS are REFUSED.
	pubResp, err := h.guestDNSQuery("1.1.1.1.in-addr.arpa.", dns.TypePTR, true)
	if err != nil {
		t.Fatalf("PTR 1.1.1.1: %v", err)
	}
	if pubResp.Rcode != dns.RcodeSuccess || len(pubResp.Answer) != 1 {
		t.Fatalf("expected public PTR 1.1.1.1 to succeed, got rcode=%d answers=%v", pubResp.Rcode, pubResp.Answer)
	}

	for _, blocked := range []string{
		"1.0.0.127.in-addr.arpa.",
		"1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa.",
		"1.0.0.10.in-addr.arpa.",
		"2.2.0.10.in-addr.arpa.",
		"254.169.254.169.in-addr.arpa.",
		"50.1.168.192.in-addr.arpa.",
	} {
		resp, err := h.guestDNSQuery(blocked, dns.TypePTR, true)
		if err != nil {
			t.Fatalf("PTR %s: %v", blocked, err)
		}
		if resp.Rcode != dns.RcodeRefused {
			t.Errorf("expected PTR %s REFUSED under Egress.allow(PUBLIC), got rcode=%d answers=%v", blocked, resp.Rcode, resp.Answer)
		}
	}

	// Update policy to [deny("10.0.0.0/8"), allow(PUBLIC, LAN)]:
	// 192.168.1.50 allowed; 10.0.0.1, 10.0.2.2 (guest subnet), 127.0.0.1, IMDS still REFUSED.
	if err := h.engine.ApplyPolicy(PolicyConfig{
		Generation: 2,
		Egress: []EgressRule{
			{CIDRs: []string{"10.0.0.0/8"}, Action: "deny"},
			{Targets: []string{"public", "lan"}, Action: "allow"},
		},
	}); err != nil {
		t.Fatalf("ApplyPolicy PUBLIC+LAN with 10/8 deny: %v", err)
	}
	lanResp, err := h.guestDNSQuery("50.1.168.192.in-addr.arpa.", dns.TypePTR, true)
	if err != nil {
		t.Fatalf("PTR 192.168.1.50: %v", err)
	}
	if lanResp.Rcode != dns.RcodeSuccess || len(lanResp.Answer) != 1 {
		t.Fatalf("expected allowed LAN PTR 192.168.1.50 to succeed, got rcode=%d answers=%v", lanResp.Rcode, lanResp.Answer)
	}
	for _, blocked := range []string{
		"1.0.0.10.in-addr.arpa.",
		"2.2.0.10.in-addr.arpa.",
		"1.0.0.127.in-addr.arpa.",
		"254.169.254.169.in-addr.arpa.",
	} {
		resp, err := h.guestDNSQuery(blocked, dns.TypePTR, true)
		if err != nil {
			t.Fatalf("PTR %s under PUBLIC+LAN: %v", blocked, err)
		}
		if resp.Rcode != dns.RcodeRefused {
			t.Errorf("expected PTR %s REFUSED under [deny(10/8), allow(PUBLIC, LAN)], got rcode=%d answers=%v", blocked, resp.Rcode, resp.Answer)
		}
	}
}

