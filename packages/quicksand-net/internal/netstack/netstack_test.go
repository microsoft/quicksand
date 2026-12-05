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
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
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

func (h *testHarness) guestDNSQuery(name string, qtype dnsmessage.Type, rd bool) (dnsmessage.Message, error) {
	dnsAddr := tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4(netip.MustParseAddr(DefaultDNSIP).As4()),
		Port: 53,
	}
	conn, err := gonet.DialUDP(h.guestStack, nil, &dnsAddr, ipv4.ProtocolNumber)
	if err != nil {
		return dnsmessage.Message{}, err
	}
	defer conn.Close()

	if !strings.HasSuffix(name, ".") {
		name += "."
	}
	qname, err := dnsmessage.NewName(name)
	if err != nil {
		return dnsmessage.Message{}, err
	}
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{ID: 0x1234, RecursionDesired: rd},
		Questions: []dnsmessage.Question{{
			Name:  qname,
			Type:  qtype,
			Class: dnsmessage.ClassINET,
		}},
	}
	wire, err := msg.Pack()
	if err != nil {
		return dnsmessage.Message{}, err
	}
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write(wire); err != nil {
		return dnsmessage.Message{}, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return dnsmessage.Message{}, err
	}
	var resp dnsmessage.Message
	if err := resp.Unpack(buf[:n]); err != nil {
		return dnsmessage.Message{}, err
	}
	return resp, nil
}

func (h *testHarness) guestDNSQueryTCP(name string, qtype dnsmessage.Type) (dnsmessage.Message, error) {
	conn, err := h.guestDialTCP(netip.MustParseAddr(DefaultDNSIP), 53)
	if err != nil {
		return dnsmessage.Message{}, err
	}
	defer conn.Close()
	if !strings.HasSuffix(name, ".") {
		name += "."
	}
	qname, err := dnsmessage.NewName(name)
	if err != nil {
		return dnsmessage.Message{}, err
	}
	wire, err := (&dnsmessage.Message{
		Header: dnsmessage.Header{ID: 0x2222, RecursionDesired: true},
		Questions: []dnsmessage.Question{{
			Name:  qname,
			Type:  qtype,
			Class: dnsmessage.ClassINET,
		}},
	}).Pack()
	if err != nil {
		return dnsmessage.Message{}, err
	}
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(wire)))
	if _, err := conn.Write(append(lenBuf[:], wire...)); err != nil {
		return dnsmessage.Message{}, err
	}
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return dnsmessage.Message{}, err
	}
	respWire := make([]byte, binary.BigEndian.Uint16(lenBuf[:]))
	if _, err := io.ReadFull(conn, respWire); err != nil {
		return dnsmessage.Message{}, err
	}
	var resp dnsmessage.Message
	if err := resp.Unpack(respWire); err != nil {
		return dnsmessage.Message{}, err
	}
	return resp, nil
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
			DefaultEgress: "deny",
			Egress: []EgressRule{
				{Action: "allow", Domains: []string{"allowed.example", "txt.example", "mx.example"}, Ports: []int{443}},
			},
		},
	}, EngineOptions{Resolver: res})

	// Allowed A query allocates Fake-IP.
	resp, err := h.guestDNSQuery("allowed.example", dnsmessage.TypeA, true)
	if err != nil {
		t.Fatalf("DNS A allowed.example: %v", err)
	}
	if resp.Header.RCode != dnsmessage.RCodeSuccess || len(resp.Answers) != 1 {
		t.Fatalf("expected 1 A answer, got rcode=%v answers=%d", resp.Header.RCode, len(resp.Answers))
	}
	aRec := resp.Answers[0].Body.(*dnsmessage.AResource)
	fakeIP := netip.AddrFrom4(aRec.A)
	if !IsFakeIP(fakeIP) {
		t.Fatalf("expected FakeIP in 198.18.0.0/15, got %s", fakeIP)
	}

	// Local Fake-IP PTR answers authoritatively without touching host DNS.
	oct := fakeIP.As4()
	ptrName := fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa", oct[3], oct[2], oct[1], oct[0])
	ptrResp, err := h.guestDNSQuery(ptrName, dnsmessage.TypePTR, true)
	if err != nil {
		t.Fatalf("DNS PTR fakeIP: %v", err)
	}
	if ptrResp.Header.RCode != dnsmessage.RCodeSuccess || len(ptrResp.Answers) != 1 {
		t.Fatalf("expected 1 PTR answer, got rcode=%v answers=%d", ptrResp.Header.RCode, len(ptrResp.Answers))
	}
	if got := ptrResp.Answers[0].Body.(*dnsmessage.PTRResource).PTR.String(); got != "allowed.example." {
		t.Fatalf("PTR = %q, want allowed.example.", got)
	}

	// Denied domain returns REFUSED.
	denied, err := h.guestDNSQuery("evil.example", dnsmessage.TypeA, true)
	if err != nil {
		t.Fatalf("DNS A evil.example: %v", err)
	}
	if denied.Header.RCode != dnsmessage.RCodeRefused {
		t.Fatalf("evil.example rcode = %v, want REFUSED", denied.Header.RCode)
	}

	// RD=0 is refused.
	rd0, err := h.guestDNSQuery("allowed.example", dnsmessage.TypeA, false)
	if err != nil {
		t.Fatalf("DNS RD=0: %v", err)
	}
	if rd0.Header.RCode != dnsmessage.RCodeRefused {
		t.Fatalf("RD=0 rcode = %v, want REFUSED", rd0.Header.RCode)
	}

	// AAAA returns empty NOERROR.
	aaaa, err := h.guestDNSQuery("allowed.example", dnsmessage.TypeAAAA, true)
	if err != nil {
		t.Fatalf("DNS AAAA: %v", err)
	}
	if aaaa.Header.RCode != dnsmessage.RCodeSuccess || len(aaaa.Answers) != 0 {
		t.Fatalf("AAAA got rcode=%v answers=%d, want empty NOERROR", aaaa.Header.RCode, len(aaaa.Answers))
	}

	// Restricted policy suppresses TXT records (anti-tunneling).
	txtRestricted, err := h.guestDNSQuery("txt.example", dnsmessage.TypeTXT, true)
	if err != nil {
		t.Fatalf("DNS TXT restricted: %v", err)
	}
	if txtRestricted.Header.RCode != dnsmessage.RCodeSuccess || len(txtRestricted.Answers) != 0 {
		t.Fatalf("restricted TXT got answers=%d, want 0", len(txtRestricted.Answers))
	}

	// Switching to FULL policy (default_allow, block_private=false, inspect_sni=false) enables TXT & MX over UDP/TCP.
	if err := h.engine.ApplyPolicy(PolicyConfig{
		DefaultEgress: "allow",
		BlockPrivate:  boolPtr(false),
		InspectSNI:    boolPtr(false),
	}); err != nil {
		t.Fatalf("ApplyPolicy FULL: %v", err)
	}
	txtFull, err := h.guestDNSQueryTCP("txt.example", dnsmessage.TypeTXT)
	if err != nil {
		t.Fatalf("DNS TXT FULL TCP: %v", err)
	}
	if len(txtFull.Answers) != 2 {
		t.Fatalf("FULL TXT answers = %d, want 2", len(txtFull.Answers))
	}
	mxFull, err := h.guestDNSQuery("mx.example", dnsmessage.TypeMX, true)
	if err != nil {
		t.Fatalf("DNS MX FULL: %v", err)
	}
	if len(mxFull.Answers) != 1 || mxFull.Answers[0].Body.(*dnsmessage.MXResource).MX.String() != "mail.mx.example." {
		t.Fatalf("FULL MX unexpected: %+v", mxFull.Answers)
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
			DefaultEgress: "deny",
			InspectSNI:    boolPtr(true),
			Egress: []EgressRule{
				{Action: "allow", Domains: []string{"allowed.example"}, Ports: []int{443}, Protocol: "tcp"},
			},
		},
	}, EngineOptions{Resolver: res, DialContext: dialer})

	dnsResp, err := h.guestDNSQuery("allowed.example", dnsmessage.TypeA, true)
	if err != nil {
		t.Fatalf("DNS: %v", err)
	}
	fakeIP := netip.AddrFrom4(dnsResp.Answers[0].Body.(*dnsmessage.AResource).A)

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
	if err := h.engine.ApplyPolicy(PolicyConfig{DefaultEgress: "deny"}); err != nil {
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
			DefaultEgress: "deny",
			InspectSNI:    boolPtr(true),
			Egress: []EgressRule{
				{Action: "allow", Domains: []string{"good.example"}, Ports: []int{80}, Protocol: "tcp"},
			},
		},
	}, EngineOptions{Resolver: res, DialContext: dialer})

	dnsResp, err := h.guestDNSQuery("good.example", dnsmessage.TypeA, true)
	if err != nil {
		t.Fatalf("DNS: %v", err)
	}
	fakeIP := netip.AddrFrom4(dnsResp.Answers[0].Body.(*dnsmessage.AResource).A)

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

	// Second keep-alive request tries Host smuggling to evil.example -> 403!
	_, _ = io.WriteString(conn, "GET /two HTTP/1.1\r\nHost: evil.example\r\n\r\n")
	resp2, err := http.ReadResponse(br, nil)
	if err == nil {
		resp2.Body.Close()
		if resp2.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 on mismatched keep-alive Host, got %d", resp2.StatusCode)
		}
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

	if err := h.engine.ApplyPolicy(PolicyConfig{DefaultEgress: "deny"}); err != nil {
		t.Fatalf("ApplyPolicy revoke HTTP stream: %v", err)
	}
	_, err = io.ReadAll(r3.Body)
	if err == nil {
		// Chunked stream aborted mid-body must fail with unexpected EOF or read error.
		t.Fatal("expected aborted HTTP stream body read to return error")
	}
}

func TestEndToEndIngressFirewallRevocationAndInternalBypass(t *testing.T) {
	h := newTestHarness(t, Config{
		Policy: PolicyConfig{
			DefaultIngress: "allow",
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
		DefaultIngress: "deny",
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
		t.Fatal("expected user UDP ingress packet to be dropped under default_ingress=deny")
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
		Policy: PolicyConfig{DefaultEgress: "deny"},
		InternalSMB: &InternalSMBSpec{
			HostAddr: "127.0.0.1",
			HostPort: smbPort,
		},
	}, EngineOptions{})

	// InternalSMB is reachable from guest at 10.0.2.100:445 even under default_egress=deny,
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
			DefaultEgress: "deny",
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
			Generation:    2,
			DefaultEgress: "allow",
		},
		Forwards: &failedFwds,
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("conflicting PUT /state status = %d, want 400", resp.StatusCode)
	}

	// Verify 2-phase rollback: generation is STILL 1, policy is STILL deny, and keep-me STILL has origPort!
	afterFail := h.engine.StateSnapshot()
	if afterFail.Generation != 1 || afterFail.Policy.DefaultEgress != "deny" {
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
			DefaultEgress: "deny",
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
