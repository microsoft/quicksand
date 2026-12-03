package netstack

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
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

type stubResolver struct {
	records map[string][]net.IP
}

func (r *stubResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	ips, ok := r.records[normalizeDomain(host)]
	if !ok {
		return nil, &net.DNSError{Name: host, IsNotFound: true}
	}
	out := make([]net.IPAddr, len(ips))
	for i, ip := range ips {
		out[i] = net.IPAddr{IP: ip}
	}
	return out, nil
}

// buildMockGuestStack creates a second gVisor stack acting as the Linux guest (10.0.2.15/24)
// bridged to the host Engine via net.Pipe() using the exact QEMU -netdev stream framing.
func buildMockGuestStack(t *testing.T, hostChEP *channel.Endpoint) (*stack.Stack, func()) {
	t.Helper()

	guestMAC, _ := net.ParseMAC("52:54:00:12:34:56")
	guestCh := channel.New(256, DefaultMTU+header.EthernetMinimumSize, tcpip.LinkAddress(guestMAC))
	guestEth := ethernet.New(guestCh)

	gs := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, arp.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	if err := gs.CreateNIC(1, guestEth); err != nil {
		t.Fatalf("guest CreateNIC: %s", err)
	}
	if err := gs.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol: ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{
			Address:   tcpip.AddrFrom4([4]byte{10, 0, 2, 15}),
			PrefixLen: 24,
		},
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("guest AddProtocolAddress: %s", err)
	}
	gs.SetRouteTable([]tcpip.Route{
		{
			Destination: mustSubnet("10.0.2.0", 24),
			NIC:         1,
		},
		{
			Destination: header.IPv4EmptySubnet,
			Gateway:     tcpip.AddrFrom4([4]byte{10, 0, 2, 2}),
			NIC:         1,
		},
	})

	// Bridge both sides over net.Pipe with QEMU stream framing.
	hostSide, guestSide := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())

	go func() { _ = PumpQemuToEndpoint(hostSide, hostChEP) }()
	go func() { _ = PumpEndpointToQemu(ctx, hostChEP, hostSide) }()
	go func() { _ = PumpQemuToEndpoint(guestSide, guestCh) }()
	go func() { _ = PumpEndpointToQemu(ctx, guestCh, guestSide) }()

	cleanup := func() {
		cancel()
		_ = hostSide.Close()
		_ = guestSide.Close()
		guestCh.Close()
		gs.Close()
	}
	return gs, cleanup
}

func mustSubnet(ip string, bits int) tcpip.Subnet {
	a := netip.MustParseAddr(ip).As4()
	mask := net.CIDRMask(bits, 32)
	s, err := tcpip.NewSubnet(tcpip.AddrFrom4(a), tcpip.MaskFromBytes(mask))
	if err != nil {
		panic(err)
	}
	return s
}

func queryGuestDNS(t *testing.T, gs *stack.Stack, name string, qtype dnsmessage.Type) (dnsmessage.RCode, []netip.Addr) {
	t.Helper()
	dnsAddr := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{10, 0, 2, 3}), Port: 53}
	conn, err := gonet.DialUDP(gs, nil, &dnsAddr, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("guest DialUDP DNS: %v", err)
	}
	defer conn.Close()

	qname, err := dnsmessage.NewName(name + ".")
	if err != nil {
		t.Fatalf("NewName: %v", err)
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 42, RecursionDesired: true})
	_ = b.StartQuestions()
	_ = b.Question(dnsmessage.Question{Name: qname, Type: qtype, Class: dnsmessage.ClassINET})
	wire, err := b.Finish()
	if err != nil {
		t.Fatalf("build DNS query: %v", err)
	}

	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write(wire); err != nil {
		t.Fatalf("write DNS query: %v", err)
	}
	resp := make([]byte, 4096)
	n, err := conn.Read(resp)
	if err != nil {
		t.Fatalf("read DNS response: %v", err)
	}

	var p dnsmessage.Parser
	hdr, err := p.Start(resp[:n])
	if err != nil {
		t.Fatalf("parse DNS response: %v", err)
	}
	_ = p.SkipAllQuestions()
	var ips []netip.Addr
	for {
		ah, err := p.AnswerHeader()
		if err != nil {
			break
		}
		if ah.Type == dnsmessage.TypeA {
			ar, err := p.AResource()
			if err == nil {
				ips = append(ips, netip.AddrFrom4(ar.A))
			}
		} else {
			_ = p.SkipAnswer()
		}
	}
	return hdr.RCode, ips
}

func TestEndToEndNetstackEnforcement(t *testing.T) {
	// Start an upstream HTTP server on loopback to act as our target service.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "ok host=%s path=%s", r.Host, r.URL.Path)
	}))
	defer upstream.Close()
	_, upPortStr, _ := net.SplitHostPort(upstream.Listener.Addr().String())
	upPort, _ := strconv.Atoi(upPortStr)

	// Start a second host TCP server to act as the internal SMB / guest_forward target.
	fwdSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("pinhole-ok"))
	}))
	defer fwdSrv.Close()
	_, fwdPortStr, _ := net.SplitHostPort(fwdSrv.Listener.Addr().String())
	fwdPort, _ := strconv.Atoi(fwdPortStr)

	resolver := &stubResolver{
		records: map[string][]net.IP{
			"allowed.example": {net.ParseIP("127.0.0.1")},
			"rebind.example":  {net.ParseIP("127.0.0.1")},
		},
	}

	// Start engine with block_private=false initially to test FakeIP HTTP forwarding to loopback,
	// then hot-update policy to block_private=true to test SSRF/DNS-rebinding protection.
	cfg := Config{
		ControlListen: "tcp:127.0.0.1:0",
		ControlToken:  "test-secret",
		Policy: PolicyConfig{
			DefaultEgress: "deny",
			BlockPrivate:  boolPtr(false),
			InspectSNI:    boolPtr(true),
			Egress: []EgressRule{
				{Domains: []string{"allowed.example"}, Ports: []int{upPort, 80}, Protocol: "tcp", Action: "allow"},
			},
		},
		GuestForwards: []GuestForward{
			{GuestIP: "10.0.2.100", GuestPort: 445, HostAddr: "127.0.0.1", HostPort: uint16(fwdPort)},
		},
	}

	eng, err := StartEngine(cfg, EngineOptions{Resolver: resolver, SkipQemuLink: true})
	if err != nil {
		t.Fatalf("StartEngine: %v", err)
	}
	defer eng.Close()

	gs, cleanupGuest := buildMockGuestStack(t, eng.ChEP)
	defer cleanupGuest()

	// 1. DNS: allowed domain gets a FakeIP, denied domain gets REFUSED (including TXT), missing gets NXDOMAIN.
	rcode, ips := queryGuestDNS(t, gs, "allowed.example", dnsmessage.TypeA)
	if rcode != dnsmessage.RCodeSuccess || len(ips) != 1 || !IsFakeIP(ips[0]) {
		t.Fatalf("allowed.example DNS = (%v, %v), want NOERROR + 1 FakeIP", rcode, ips)
	}
	fakeIP := ips[0]

	if rcode, _ := queryGuestDNS(t, gs, "evil.example", dnsmessage.TypeA); rcode != dnsmessage.RCodeRefused {
		t.Fatalf("evil.example A = %v, want REFUSED", rcode)
	}
	if rcode, _ := queryGuestDNS(t, gs, "secret.evil.example", dnsmessage.TypeTXT); rcode != dnsmessage.RCodeRefused {
		t.Fatalf("secret.evil.example TXT = %v, want REFUSED (DNS tunneling block)", rcode)
	}

	// 2. TCP egress via FakeIP to allowed port succeeds!
	conn, err := gonet.DialTCP(gs, tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4(fakeIP.As4()),
		Port: uint16(upPort),
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("guest DialTCP allowed.example:%d failed: %v", upPort, err)
	}
	_, _ = fmt.Fprintf(conn, "GET /hello HTTP/1.1\r\nHost: allowed.example\r\nConnection: close\r\n\r\n")
	body, _ := io.ReadAll(conn)
	_ = conn.Close()
	if !strings.Contains(string(body), "ok host=allowed.example path=/hello") {
		t.Fatalf("unexpected response via FakeIP: %q", string(body))
	}

	// 3. TCP egress to disallowed port on allowed domain is rejected (RST).
	if badConn, err := gonet.DialTCP(gs, tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4(fakeIP.As4()),
		Port: 9999,
	}, ipv4.ProtocolNumber); err == nil {
		_ = badConn.Close()
		t.Fatal("expected disallowed port 9999 to be rejected")
	}

	// 4. Internal guest_forward (10.0.2.100:445) works even in default-deny mode.
	fwdConn, err := gonet.DialTCP(gs, tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4([4]byte{10, 0, 2, 100}),
		Port: 445,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("guest_forward 10.0.2.100:445 failed: %v", err)
	}
	_, _ = fmt.Fprintf(fwdConn, "GET / HTTP/1.1\r\nHost: smb\r\nConnection: close\r\n\r\n")
	fwdBody, _ := io.ReadAll(fwdConn)
	_ = fwdConn.Close()
	if !strings.Contains(string(fwdBody), "pinhole-ok") {
		t.Fatalf("unexpected guest_forward response: %q", string(fwdBody))
	}

	// 5. HTTP Host fronting check on port 80: Host: evil.example via allowed.example FakeIP is closed before dialing.
	frontConn, err := gonet.DialTCP(gs, tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4(fakeIP.As4()),
		Port: 80,
	}, ipv4.ProtocolNumber)
	if err == nil {
		_, _ = fmt.Fprintf(frontConn, "GET / HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n")
		_ = frontConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		respBytes, _ := io.ReadAll(frontConn)
		_ = frontConn.Close()
		if len(respBytes) != 0 {
			t.Fatalf("expected domain-fronting request to receive empty response, got %q", string(respBytes))
		}
	}

	// 6. Control API auth + hot policy update enabling block_private=true (SSRF / DNS rebinding block).
	ctrlBase := "http://" + eng.Control.Addr()
	resp, err := http.Get(ctrlBase + "/events")
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without bearer token, got %v / %v", resp, err)
	}
	_ = resp.Body.Close()

	newPolicy, _ := json.Marshal(PolicyConfig{
		DefaultEgress: "deny",
		BlockPrivate:  boolPtr(true),
		Egress: []EgressRule{
			{Domains: []string{"rebind.example"}, Ports: []int{upPort}, Protocol: "tcp", Action: "allow"},
		},
	})
	req, _ := http.NewRequest(http.MethodPut, ctrlBase+"/policy", bytes.NewReader(newPolicy))
	req.Header.Set("Authorization", "Bearer test-secret")
	putResp, err := http.DefaultClient.Do(req)
	if err != nil || putResp.StatusCode != http.StatusOK {
		t.Fatalf("PUT /policy failed: %v / %v", putResp, err)
	}
	_ = putResp.Body.Close()

	// Resolve rebind.example -> gets FakeIP, then dialing loopback is blocked by block_private!
	rcode, rebindIPs := queryGuestDNS(t, gs, "rebind.example", dnsmessage.TypeA)
	if rcode != dnsmessage.RCodeSuccess || len(rebindIPs) != 1 {
		t.Fatalf("rebind.example DNS failed: %v", rcode)
	}
	rebindConn, err := gonet.DialTCP(gs, tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4(rebindIPs[0].As4()),
		Port: uint16(upPort),
	}, ipv4.ProtocolNumber)
	if err == nil {
		_, _ = fmt.Fprintf(rebindConn, "GET / HTTP/1.1\r\nHost: rebind.example\r\nConnection: close\r\n\r\n")
		_ = rebindConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		rebindBody, _ := io.ReadAll(rebindConn)
		_ = rebindConn.Close()
		if len(rebindBody) != 0 {
			t.Fatalf("expected DNS-rebind to 127.0.0.1 to be blocked, got %q", string(rebindBody))
		}
	}

	// 7. Dynamic ingress with allow_from CIDR filtering via Control API!
	guestLn, err := gonet.ListenTCP(gs, tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4([4]byte{10, 0, 2, 15}),
		Port: 8080,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("guest ListenTCP: %v", err)
	}
	defer guestLn.Close()
	go func() {
		for {
			c, err := guestLn.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("hello-from-guest"))
			_ = c.Close()
		}
	}()

	// Pick two free host ports for allowed vs denied allow_from tests.
	portAllowed := freeTCPPort(t)
	portDenied := freeTCPPort(t)

	addIngress := func(spec IngressSpec) IngressSpec {
		raw, _ := json.Marshal(spec)
		r, _ := http.NewRequest(http.MethodPost, ctrlBase+"/ingress", bytes.NewReader(raw))
		r.Header.Set("Authorization", "Bearer test-secret")
		res, err := http.DefaultClient.Do(r)
		if err != nil || res.StatusCode != http.StatusCreated {
			t.Fatalf("POST /ingress failed: %v / %v", res, err)
		}
		defer res.Body.Close()
		var out IngressSpec
		if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
			t.Fatalf("decode POST /ingress: %v", err)
		}
		return out
	}

	ingAllowed := addIngress(IngressSpec{
		HostAddr:  "127.0.0.1",
		HostPort:  0, // ephemeral OS-assigned port
		GuestPort: 8080,
		AllowFrom: []string{"127.0.0.1/32"},
	})
	if ingAllowed.HostPort == 0 {
		t.Fatal("expected ephemeral ingress HostPort to be populated")
	}
	portAllowed = ingAllowed.HostPort
	idAllowed := ingAllowed.ID
	idDenied := addIngress(IngressSpec{
		HostAddr:  "127.0.0.1",
		HostPort:  portDenied,
		GuestPort: 8080,
		AllowFrom: []string{"203.0.113.0/24"},
	}).ID

	// Allowed source CIDR succeeds.
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", portAllowed), 2*time.Second)
	if err != nil {
		t.Fatalf("dial allowed ingress: %v", err)
	}
	got, _ := io.ReadAll(c)
	_ = c.Close()
	if string(got) != "hello-from-guest" {
		t.Fatalf("ingress got %q, want hello-from-guest", string(got))
	}

	// Denied source CIDR closes immediately with no payload.
	c2, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", portDenied), 2*time.Second)
	if err == nil {
		_ = c2.SetReadDeadline(time.Now().Add(1 * time.Second))
		got2, _ := io.ReadAll(c2)
		_ = c2.Close()
		if len(got2) != 0 {
			t.Fatalf("expected denied source CIDR to receive nothing, got %q", string(got2))
		}
	}

	// Dynamic removal stops the listener.
	delReq, _ := http.NewRequest(http.MethodDelete, ctrlBase+"/ingress/"+idAllowed, nil)
	delReq.Header.Set("Authorization", "Bearer test-secret")
	delResp, err := http.DefaultClient.Do(delReq)
	if err != nil || delResp.StatusCode != http.StatusOK {
		t.Fatalf("DELETE /ingress failed: %v / %v", delResp, err)
	}
	_ = delResp.Body.Close()
	_ = idDenied

	if c3, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", portAllowed), 500*time.Millisecond); err == nil {
		_ = c3.Close()
		t.Fatal("expected removed ingress port to stop accepting connections")
	}

	// Audit events recorded decisions.
	evReq, _ := http.NewRequest(http.MethodGet, ctrlBase+"/events", nil)
	evReq.Header.Set("Authorization", "Bearer test-secret")
	evResp, err := http.DefaultClient.Do(evReq)
	if err != nil || evResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /events failed: %v / %v", evResp, err)
	}
	var evOut struct {
		Events []NetworkEvent `json:"events"`
	}
	_ = json.NewDecoder(evResp.Body).Decode(&evOut)
	_ = evResp.Body.Close()
	if len(evOut.Events) < 5 {
		t.Fatalf("expected audit events recorded, got %d", len(evOut.Events))
	}
}

func freeTCPPort(t *testing.T) uint16 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("freeTCPPort: %v", err)
	}
	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	_ = ln.Close()
	return port
}

func TestL7InspectionSNIBindingHTTPKeepAliveAndQUICBlock(t *testing.T) {
	// Upstream HTTP server supporting keep-alive and HTTP/1.0 close-delimited responses.
	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen http upstream: %v", err)
	}
	defer httpLn.Close()
	httpSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/close" {
				hj, ok := w.(http.Hijacker)
				if !ok {
					http.Error(w, "no hijack", 500)
					return
				}
				c, rw, err := hj.Hijack()
				if err != nil {
					return
				}
				_, _ = rw.WriteString("HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nclose-delimited-payload")
				_ = rw.Flush()
				_ = c.Close()
				return
			}
			_, _ = fmt.Fprintf(w, "host=%s path=%s", r.Host, r.URL.Path)
		}),
	}
	go func() { _ = httpSrv.Serve(httpLn) }()
	defer httpSrv.Close()

	// Upstream TLS echo server (reads client's TLS ClientHello and echoes raw bytes back? Better: real TLS server).
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "tls-ok host=%s", r.Host)
	}))
	defer tlsSrv.Close()

	// Redirect dials to public IP 93.184.216.34:80 -> httpLn, :443 -> tlsSrv.
	dialFn := func(ctx context.Context, network, address string) (net.Conn, error) {
		_, port, _ := net.SplitHostPort(address)
		d := &net.Dialer{Timeout: 3 * time.Second}
		switch port {
		case "80":
			return d.DialContext(ctx, network, httpLn.Addr().String())
		case "443":
			return d.DialContext(ctx, network, tlsSrv.Listener.Addr().String())
		default:
			return nil, fmt.Errorf("unexpected dial %s", address)
		}
	}

	resolver := &stubResolver{
		records: map[string][]net.IP{
			"a.example": {net.ParseIP("93.184.216.34")},
			"b.example": {net.ParseIP("93.184.216.34")},
		},
	}

	cfg := Config{
		ControlListen: "tcp:127.0.0.1:0",
		ControlToken:  "l7-token",
		Policy: PolicyConfig{
			DefaultEgress: "deny",
			BlockPrivate:  boolPtr(true),
			InspectSNI:    boolPtr(true),
			Egress: []EgressRule{
				{Domains: []string{"a.example", "b.example"}, Ports: []int{80, 443}, Protocol: "any", Action: "allow"},
			},
		},
	}
	eng, err := StartEngine(cfg, EngineOptions{
		Resolver:     resolver,
		DialContext:  dialFn,
		SkipQemuLink: true,
	})
	if err != nil {
		t.Fatalf("StartEngine: %v", err)
	}
	defer eng.Close()

	gs, cleanupGuest := buildMockGuestStack(t, eng.ChEP)
	defer cleanupGuest()

	rcode, ipsA := queryGuestDNS(t, gs, "a.example", dnsmessage.TypeA)
	if rcode != dnsmessage.RCodeSuccess || len(ipsA) != 1 {
		t.Fatalf("DNS a.example failed: %v", rcode)
	}
	fakeA := ipsA[0]

	// 1. TLS SNI matching a.example succeeds.
	c1, err := gonet.DialTCP(gs, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(fakeA.As4()), Port: 443}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("dial a.example:443: %v", err)
	}
	tc1 := tls.Client(c1, &tls.Config{ServerName: "a.example", InsecureSkipVerify: true})
	_ = tc1.SetDeadline(time.Now().Add(3 * time.Second))
	if err := tc1.Handshake(); err != nil {
		t.Fatalf("TLS handshake for matching SNI a.example failed: %v", err)
	}
	_, _ = fmt.Fprintf(tc1, "GET / HTTP/1.1\r\nHost: a.example\r\nConnection: close\r\n\r\n")
	out1, _ := io.ReadAll(tc1)
	_ = tc1.Close()
	if !strings.Contains(string(out1), "tls-ok host=a.example") {
		t.Fatalf("unexpected TLS response: %q", string(out1))
	}

	// 2. TLS SNI for b.example over a.example's FakeIP MUST fail closed (exact binding).
	c2, err := gonet.DialTCP(gs, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(fakeA.As4()), Port: 443}, ipv4.ProtocolNumber)
	if err == nil {
		tc2 := tls.Client(c2, &tls.Config{ServerName: "b.example", InsecureSkipVerify: true})
		_ = tc2.SetDeadline(time.Now().Add(2 * time.Second))
		if err := tc2.Handshake(); err == nil {
			_ = tc2.Close()
			t.Fatal("expected SNI=b.example over a.example FakeIP to be rejected")
		}
		_ = tc2.Close()
	}

	// 3. TLS ClientHello without SNI over port 443 MUST fail closed.
	c3, err := gonet.DialTCP(gs, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(fakeA.As4()), Port: 443}, ipv4.ProtocolNumber)
	if err == nil {
		tc3 := tls.Client(c3, &tls.Config{ServerName: "", InsecureSkipVerify: true})
		_ = tc3.SetDeadline(time.Now().Add(2 * time.Second))
		if err := tc3.Handshake(); err == nil {
			_ = tc3.Close()
			t.Fatal("expected missing SNI on port 443 to fail closed")
		}
		_ = tc3.Close()
	}

	// 4. HTTP/1.1 keep-alive: 1st request Host: a.example succeeds, 2nd request Host: evil.example is blocked!
	c4, err := gonet.DialTCP(gs, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(fakeA.As4()), Port: 80}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("dial a.example:80: %v", err)
	}
	defer c4.Close()
	_ = c4.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = fmt.Fprintf(c4, "GET /one HTTP/1.1\r\nHost: a.example\r\n\r\n")
	br := bufio.NewReader(c4)
	resp1, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("read 1st keep-alive response: %v", err)
	}
	b1, _ := io.ReadAll(resp1.Body)
	_ = resp1.Body.Close()
	if !strings.Contains(string(b1), "host=a.example path=/one") {
		t.Fatalf("1st keep-alive body = %q", string(b1))
	}
	// Send 2nd request on same connection with fronted Host: evil.example.
	_, _ = fmt.Fprintf(c4, "GET /two HTTP/1.1\r\nHost: evil.example\r\n\r\n")
	if resp2, err := http.ReadResponse(br, nil); err == nil {
		b2, _ := io.ReadAll(resp2.Body)
		_ = resp2.Body.Close()
		t.Fatalf("expected 2nd keep-alive request with evil.example to be rejected, got %q", string(b2))
	}

	// 5. HTTP/1.0 close-delimited response (no Content-Length) streams completely.
	c5, err := gonet.DialTCP(gs, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(fakeA.As4()), Port: 80}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("dial a.example:80 for close-delimited: %v", err)
	}
	_ = c5.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = fmt.Fprintf(c5, "GET /close HTTP/1.0\r\nHost: a.example\r\n\r\n")
	b5, _ := io.ReadAll(c5)
	_ = c5.Close()
	if !strings.Contains(string(b5), "close-delimited-payload") {
		t.Fatalf("expected HTTP/1.0 close-delimited body, got %q", string(b5))
	}

	// 6. UDP/443 (QUIC) is denied when inspect_sni=true, recording a quic_blocked_inspect_sni deny event.
	udpAddr := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(fakeA.As4()), Port: 443}
	uc, err := gonet.DialUDP(gs, nil, &udpAddr, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	_, _ = uc.Write([]byte("quic-initial"))
	_ = uc.Close()

	deadline := time.Now().Add(2 * time.Second)
	foundQUICDeny := false
	for time.Now().Before(deadline) {
		for _, ev := range eng.Policy.Events() {
			if !ev.Allowed && strings.Contains(ev.Reason, "UDP/QUIC") {
				foundQUICDeny = true
				break
			}
		}
		if foundQUICDeny {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !foundQUICDeny {
		t.Fatal("expected UDP/443 QUIC packet to be denied with quic_blocked_inspect_sni")
	}
}

func TestDirectIPDomainDenyEnforcementAndFlowRevocation(t *testing.T) {
	// Echo TCP server used both for HTTP port 80 and long-lived raw TCP flow revocation.
	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen http: %v", err)
	}
	defer httpLn.Close()
	httpSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = fmt.Fprintf(w, "direct-ok host=%s", r.Host)
		}),
	}
	go func() { _ = httpSrv.Serve(httpLn) }()
	defer httpSrv.Close()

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
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	dialFn := func(ctx context.Context, network, address string) (net.Conn, error) {
		_, port, _ := net.SplitHostPort(address)
		d := &net.Dialer{Timeout: 3 * time.Second}
		if port == "80" {
			return d.DialContext(ctx, network, httpLn.Addr().String())
		}
		return d.DialContext(ctx, network, echoLn.Addr().String())
	}

	resolver := &stubResolver{
		records: map[string][]net.IP{
			"stream.example": {net.ParseIP("93.184.216.34")},
		},
	}

	cfg := Config{
		ControlListen: "tcp:127.0.0.1:0",
		ControlToken:  "revoke-token",
		Policy: PolicyConfig{
			DefaultEgress: "allow",
			BlockPrivate:  boolPtr(true),
			InspectSNI:    boolPtr(true),
			Egress: []EgressRule{
				{Domains: []string{"evil.example"}, Action: "deny"},
			},
		},
	}
	eng, err := StartEngine(cfg, EngineOptions{
		Resolver:     resolver,
		DialContext:  dialFn,
		SkipQemuLink: true,
	})
	if err != nil {
		t.Fatalf("StartEngine: %v", err)
	}
	defer eng.Close()

	gs, cleanupGuest := buildMockGuestStack(t, eng.ChEP)
	defer cleanupGuest()

	pubIP := tcpip.AddrFrom4([4]byte{93, 184, 216, 34})

	// 1. Direct-IP HTTP with denied Host: evil.example MUST be blocked!
	cDeny, err := gonet.DialTCP(gs, tcpip.FullAddress{NIC: 1, Addr: pubIP, Port: 80}, ipv4.ProtocolNumber)
	if err == nil {
		_ = cDeny.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = fmt.Fprintf(cDeny, "GET / HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n")
		body, _ := io.ReadAll(cDeny)
		_ = cDeny.Close()
		if len(body) != 0 {
			t.Fatalf("expected direct-IP HTTP with denied Host to be blocked, got %q", string(body))
		}
	}

	// 2. Direct-IP HTTP with allowed Host: good.example succeeds.
	cAllow, err := gonet.DialTCP(gs, tcpip.FullAddress{NIC: 1, Addr: pubIP, Port: 80}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("direct-IP HTTP good.example dial: %v", err)
	}
	_ = cAllow.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = fmt.Fprintf(cAllow, "GET / HTTP/1.1\r\nHost: good.example\r\nConnection: close\r\n\r\n")
	bodyAllow, _ := io.ReadAll(cAllow)
	_ = cAllow.Close()
	if !strings.Contains(string(bodyAllow), "direct-ok host=good.example") {
		t.Fatalf("unexpected direct-IP HTTP response: %q", string(bodyAllow))
	}

	// 3. Direct-IP non-L7 port (9000) without explicit CIDR allow is denied while domain deny rules exist.
	if cRaw, err := gonet.DialTCP(gs, tcpip.FullAddress{NIC: 1, Addr: pubIP, Port: 9000}, ipv4.ProtocolNumber); err == nil {
		_ = cRaw.Close()
		t.Fatal("expected direct-IP non-L7 connection to be denied when domain-deny rule exists without CIDR allow")
	}

	// 4. Open an active long-lived flow via FakeIP (stream.example:9000), then revoke via PUT /policy!
	rcode, streamIPs := queryGuestDNS(t, gs, "stream.example", dnsmessage.TypeA)
	if rcode != dnsmessage.RCodeSuccess || len(streamIPs) != 1 {
		t.Fatalf("DNS stream.example failed: %v", rcode)
	}
	liveConn, err := gonet.DialTCP(gs, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(streamIPs[0].As4()), Port: 9000}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("dial stream.example:9000: %v", err)
	}
	defer liveConn.Close()
	_ = liveConn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := liveConn.Write([]byte("ping")); err != nil {
		t.Fatalf("write ping: %v", err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(liveConn, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("read echo = %q, %v", string(buf), err)
	}

	// Hot-update policy to default-deny with no allow rules -> active flow MUST be closed!
	ctrlBase := "http://" + eng.Control.Addr()
	denyAll, _ := json.Marshal(PolicyConfig{DefaultEgress: "deny"})
	req, _ := http.NewRequest(http.MethodPut, ctrlBase+"/policy", bytes.NewReader(denyAll))
	req.Header.Set("Authorization", "Bearer revoke-token")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT /policy deny-all failed: %v / %v", resp, err)
	}
	_ = resp.Body.Close()

	// Next read on liveConn must promptly return EOF/error because RevokeDisallowed closed it.
	_ = liveConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, readErr := liveConn.Read(buf)
	if readErr == nil || n != 0 {
		t.Fatalf("expected active connection to be revoked on policy update, got n=%d err=%v", n, readErr)
	}
}

func TestControlAPIAndIngressSecurityHardening(t *testing.T) {
	pe, _ := NewPolicyEngine(PolicyConfig{DefaultEgress: "deny"})

	// Empty token and non-loopback control_listen must fail closed.
	if _, err := StartControlServer("tcp:127.0.0.1:0", "", pe, nil, nil); err == nil {
		t.Fatal("expected StartControlServer with empty token to fail")
	}
	if _, err := StartControlServer("tcp:0.0.0.0:0", "tok", pe, nil, nil); err == nil {
		t.Fatal("expected StartControlServer on 0.0.0.0 to fail")
	}

	cfg := Config{
		ControlListen: "tcp:127.0.0.1:0",
		ControlToken:  "ctrl-secret",
		Policy:        PolicyConfig{DefaultEgress: "deny"},
		Ingress: []IngressSpec{
			{ID: "_quicksand_agent", HostAddr: "127.0.0.1", HostPort: 0, GuestPort: 2222},
		},
	}
	eng, err := StartEngine(cfg, EngineOptions{SkipQemuLink: true})
	if err != nil {
		t.Fatalf("StartEngine: %v", err)
	}
	defer eng.Close()

	gs, cleanupGuest := buildMockGuestStack(t, eng.ChEP)
	defer cleanupGuest()

	ctrlBase := "http://" + eng.Control.Addr()
	doReq := func(method, path string, body string) *http.Response {
		req, _ := http.NewRequest(method, ctrlBase+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer ctrl-secret")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		return res
	}

	// Unknown JSON field in PUT /policy returns 400.
	res := doReq(http.MethodPut, "/policy", `{"default_egress":"deny","typo_field":true}`)
	_ = res.Body.Close()
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown field PUT /policy status = %d, want 400", res.StatusCode)
	}

	// Reserved _quicksand_* prefix returns 403 on POST and DELETE.
	res = doReq(http.MethodPost, "/ingress", `{"id":"_quicksand_evil","guest_port":80}`)
	_ = res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("POST reserved ingress status = %d, want 403", res.StatusCode)
	}
	res = doReq(http.MethodDelete, "/ingress/_quicksand_agent", "")
	_ = res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("DELETE reserved ingress status = %d, want 403", res.StatusCode)
	}

	// IPv6 guest_address returns 400 synchronously without panicking.
	res = doReq(http.MethodPost, "/ingress", `{"id":"badv6","guest_address":"::1","guest_port":80}`)
	_ = res.Body.Close()
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("IPv6 guest_address status = %d, want 400", res.StatusCode)
	}

	// Concurrent POST /ingress with identical ID must succeed exactly once.
	var wg sync.WaitGroup
	var mu sync.Mutex
	createdCount := 0
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := doReq(http.MethodPost, "/ingress", `{"id":"race-id","host_address":"127.0.0.1","host_port":0,"guest_port":8081}`)
			_ = r.Body.Close()
			if r.StatusCode == http.StatusCreated {
				mu.Lock()
				createdCount++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if createdCount != 1 {
		t.Fatalf("concurrent duplicate POST /ingress created %d times, want 1", createdCount)
	}

	// Active ingress connection must be closed when DELETE /ingress/{id} is called.
	guestLn, err := gonet.ListenTCP(gs, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{10, 0, 2, 15}), Port: 8090}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("guest ListenTCP: %v", err)
	}
	defer guestLn.Close()
	go func() {
		for {
			c, err := guestLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	res = doReq(http.MethodPost, "/ingress", `{"id":"live-ing","host_address":"127.0.0.1","host_port":0,"guest_port":8090}`)
	var created IngressSpec
	_ = json.NewDecoder(res.Body).Decode(&created)
	_ = res.Body.Close()
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("POST live-ing status = %d", res.StatusCode)
	}

	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", created.HostPort), 2*time.Second)
	if err != nil {
		t.Fatalf("dial live-ing: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = c.Write([]byte("hi"))
	echoBuf := make([]byte, 2)
	if _, err := io.ReadFull(c, echoBuf); err != nil || string(echoBuf) != "hi" {
		t.Fatalf("ingress echo failed: %q, %v", string(echoBuf), err)
	}

	res = doReq(http.MethodDelete, "/ingress/live-ing", "")
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("DELETE live-ing status = %d", res.StatusCode)
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, err := c.Read(echoBuf); err == nil || n != 0 {
		t.Fatalf("expected active ingress conn to close on DELETE, got n=%d err=%v", n, err)
	}
}

func TestQemuStreamLinkHardening(t *testing.T) {
	chEP := channel.New(16, DefaultMTU+header.EthernetMinimumSize, "")
	defer chEP.Close()

	// Non-loopback TCP listen must fail closed.
	if _, err := ListenQemuStream("tcp:0.0.0.0:0", chEP, 0); err == nil {
		t.Fatal("expected non-loopback qemu_listen tcp:0.0.0.0:0 to fail")
	}

	if runtime.GOOS == "windows" {
		return
	}

	tmpDir, err := os.MkdirTemp("/tmp", "qslink-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmpDir) })
	// Existing regular file at Unix socket path must NOT be removed or overwritten.
	existingFile := filepath.Join(tmpDir, "important.txt")
	if err := os.WriteFile(existingFile, []byte("keep-me"), 0o600); err != nil {
		t.Fatalf("write existing file: %v", err)
	}
	if _, err := ListenQemuStream("unix:"+existingFile, chEP, 0); err == nil {
		t.Fatal("expected ListenQemuStream to refuse overwriting existing path")
	}
	if data, err := os.ReadFile(existingFile); err != nil || string(data) != "keep-me" {
		t.Fatalf("existing file was damaged or removed: %q, %v", string(data), err)
	}

	// Single-accept + peer PID auth + immediate unlink on accept.
	sockPath := filepath.Join(tmpDir, "qemu.sock")
	link, err := ListenQemuStream("unix:"+sockPath, chEP, os.Getpid())
	if err != nil {
		t.Fatalf("ListenQemuStream: %v", err)
	}
	defer link.Close()

	c1, err := net.DialTimeout("unix", sockPath, 2*time.Second)
	if err != nil {
		t.Fatalf("first authorized dial failed: %v", err)
	}
	defer c1.Close()

	// Wait briefly for acceptLoop to close listener and unlink the socket path.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, statErr := os.Lstat(sockPath); os.IsNotExist(statErr) {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if _, statErr := os.Lstat(sockPath); !os.IsNotExist(statErr) {
		t.Fatalf("expected Unix socket %s to be unlinked immediately after first accept", sockPath)
	}

	// Wrong expectedParentPID rejects peer connection.
	sockPath2 := filepath.Join(tmpDir, "qemu-auth.sock")
	link2, err := ListenQemuStream("unix:"+sockPath2, chEP, 99999999)
	if err != nil {
		t.Fatalf("ListenQemuStream auth: %v", err)
	}
	defer link2.Close()

	cBad, err := net.DialTimeout("unix", sockPath2, 2*time.Second)
	if err == nil {
		_ = cBad.SetReadDeadline(time.Now().Add(2 * time.Second))
		var one [1]byte
		_, rerr := cBad.Read(one[:])
		_ = cBad.Close()
		if rerr == nil {
			t.Fatal("expected peer with mismatched expectedParentPID to be closed immediately")
		}
	}
}

