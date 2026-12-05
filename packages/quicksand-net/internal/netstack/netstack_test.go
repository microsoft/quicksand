package netstack

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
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
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"gvisor.dev/gvisor/pkg/buffer"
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
			"allowed.example": {net.ParseIP("10.10.0.1")},
			"rebind.example":  {net.ParseIP("10.10.0.1")},
		},
	}

	// Start engine with block_private=false initially to test FakeIP HTTP forwarding to a
	// private RFC 1918 address, then hot-update policy to block_private=true to test SSRF/DNS-rebinding protection.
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

	eng, err := StartEngine(cfg, EngineOptions{
		Resolver:     resolver,
		SkipQemuLink: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			var d net.Dialer
			if host, port, splitErr := net.SplitHostPort(addr); splitErr == nil && host == "10.10.0.1" {
				return d.DialContext(ctx, network, net.JoinHostPort("127.0.0.1", port))
			}
			return d.DialContext(ctx, network, addr)
		},
	})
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

	// Next read on liveConn must promptly return EOF/reset (NOT a read timeout)
	// because RevokeDisallowed closed the flow.
	_ = liveConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, readErr := liveConn.Read(buf)
	if readErr == nil || n != 0 {
		t.Fatalf("expected active connection to be revoked on policy update, got n=%d err=%v", n, readErr)
	}
	if ne, ok := readErr.(net.Error); ok && ne.Timeout() {
		t.Fatalf("expected active connection to be closed/reset on policy update, not read timeout: %v", readErr)
	}
}

func TestControlAPIAndIngressSecurityHardening(t *testing.T) {
	pe, _ := NewPolicyEngine(PolicyConfig{DefaultEgress: "deny"})

	// Empty token and non-loopback control_listen must fail closed.
	if _, err := StartControlServer("tcp:127.0.0.1:0", "", pe, nil, nil, nil); err == nil {
		t.Fatal("expected StartControlServer with empty token to fail")
	}
	if _, err := StartControlServer("tcp:0.0.0.0:0", "tok", pe, nil, nil, nil); err == nil {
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

	// TCP loopback listener must survive repeated unauthorized peer attempts
	// (e.g. local probes on Windows) and still accept the subsequent legitimate peer.
	var attempts atomic.Int32
	tcpLink, err := listenQemuStreamWithVerifier("tcp:127.0.0.1:0", chEP, os.Getpid(), false, func(_ net.Conn, _ int) error {
		if attempts.Add(1) <= 20 {
			return errors.New("unauthorized peer")
		}
		return nil
	})
	if err != nil {
		t.Fatalf("listenQemuStreamWithVerifier tcp: %v", err)
	}
	tcpAddr := tcpLink.Addr().String()
	for i := 0; i < 20; i++ {
		c, dialErr := net.DialTimeout("tcp", tcpAddr, 2*time.Second)
		if dialErr != nil {
			t.Fatalf("unauthorized probe %d failed to dial: %v", i, dialErr)
		}
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		var b [1]byte
		_, _ = c.Read(b[:])
		_ = c.Close()
	}
	cLegit, err := net.DialTimeout("tcp", tcpAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("legitimate TCP peer failed after 20 rejected attempts: %v", err)
	}
	// Listener should close once the single authenticated peer is accepted.
	deadlineTCP := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadlineTCP) {
		cExtra, dialErr := net.DialTimeout("tcp", tcpAddr, 100*time.Millisecond)
		if dialErr != nil {
			break
		}
		_ = cExtra.Close()
		time.Sleep(15 * time.Millisecond)
	}
	_ = cLegit.Close()
	_ = tcpLink.Close()

	if runtime.GOOS == "windows" {
		// Exercise real Windows ExtendedTcpTable + user SID + parent PID auth path.
		winEP := channel.New(16, DefaultMTU+header.EthernetMinimumSize, "")
		defer winEP.Close()
		winLink, err := ListenQemuStream("tcp:127.0.0.1:0", winEP, os.Getpid())
		if err != nil {
			t.Fatalf("Windows ListenQemuStream tcp: %v", err)
		}
		winAddr := winLink.Addr().String()
		cWin, err := net.DialTimeout("tcp", winAddr, 2*time.Second)
		if err != nil {
			_ = winLink.Close()
			t.Fatalf("Windows legitimate TCP peer dial: %v", err)
		}
		// Positive verification: the listener MUST close once the legitimate peer
		// passes peer-auth, AND a frame written from winEP MUST arrive on cWin.
		deadlineWin := time.Now().Add(2 * time.Second)
		listenerClosed := false
		for time.Now().Before(deadlineWin) {
			cExtra, dialErr := net.DialTimeout("tcp", winAddr, 100*time.Millisecond)
			if dialErr != nil {
				listenerClosed = true
				break
			}
			_ = cExtra.Close()
			time.Sleep(15 * time.Millisecond)
		}
		if !listenerClosed {
			_ = cWin.Close()
			_ = winLink.Close()
			t.Fatal("Windows legitimate peer was NOT accepted (listener stayed open)")
		}
		payload := bytes.Repeat([]byte{0xab}, 60)
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(payload),
		})
		var pkts stack.PacketBufferList
		pkts.PushBack(pkt)
		_, _ = winEP.WritePackets(pkts)
		pkt.DecRef()

		_ = cWin.SetReadDeadline(time.Now().Add(2 * time.Second))
		var hdr [4]byte
		if _, err := io.ReadFull(cWin, hdr[:]); err != nil {
			_ = cWin.Close()
			_ = winLink.Close()
			t.Fatalf("Windows accepted peer did not receive forwarded frame header: %v", err)
		}
		frameLen := binary.BigEndian.Uint32(hdr[:])
		if frameLen != uint32(len(payload)) {
			_ = cWin.Close()
			_ = winLink.Close()
			t.Fatalf("Windows forwarded frame length = %d, want %d", frameLen, len(payload))
		}
		gotFrame := make([]byte, frameLen)
		if _, err := io.ReadFull(cWin, gotFrame); err != nil || !bytes.Equal(gotFrame, payload) {
			_ = cWin.Close()
			_ = winLink.Close()
			t.Fatalf("Windows forwarded frame payload mismatch: err=%v", err)
		}
		_ = cWin.Close()
		_ = winLink.Close()

		// Negative verification: mismatched expectedParentPID MUST trigger immediate
		// EOF/reset (NOT a read timeout).
		winReject, err := ListenQemuStream("tcp:127.0.0.1:0", chEP, 99999999)
		if err != nil {
			t.Fatalf("Windows ListenQemuStream reject tcp: %v", err)
		}
		cWinBad, err := net.DialTimeout("tcp", winReject.Addr().String(), 2*time.Second)
		if err == nil {
			_ = cWinBad.SetReadDeadline(time.Now().Add(2 * time.Second))
			var b [1]byte
			_, rerr := cWinBad.Read(b[:])
			_ = cWinBad.Close()
			if rerr == nil {
				_ = winReject.Close()
				t.Fatal("expected Windows peer with mismatched expectedParentPID to be closed")
			}
			if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
				_ = winReject.Close()
				t.Fatalf("expected immediate EOF/reset for rejected Windows peer, got timeout: %v", rerr)
			}
		}
		_ = winReject.Close()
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
	if err != nil {
		t.Fatalf("expected unauthorized dial to reach listener for peer-auth check: %v", err)
	}
	defer cBad.Close()
	_ = cBad.SetReadDeadline(time.Now().Add(2 * time.Second))
	var one [1]byte
	_, rerr := cBad.Read(one[:])
	if rerr == nil {
		t.Fatal("expected peer with mismatched expectedParentPID to be closed immediately")
	}
	if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
		t.Fatalf("expected immediate close/reset for unauthorized peer, got timeout: %v", rerr)
	}
}

func TestRound2HTTPInspectionHardening(t *testing.T) {
	// 1. Origin-form targets containing a URL in query params are valid, while
	// mismatched absolute-form targets still fail closed.
	if host, err := parseHTTPHeaderBlockHost([]byte("GET /login?next=https://other.org/cb HTTP/1.1\r\nHost: api.example\r\n\r\n")); err != nil || host != "api.example" {
		t.Fatalf("query URL origin-form target failed: host=%q err=%v", host, err)
	}
	if host, err := parseHTTPHeaderBlockHost([]byte("GET http://api.example/cb HTTP/1.1\r\nHost: api.example\r\n\r\n")); err != nil || host != "api.example" {
		t.Fatalf("matching absolute-form target failed: host=%q err=%v", host, err)
	}
	if _, err := parseHTTPHeaderBlockHost([]byte("GET http://evil.example/cb HTTP/1.1\r\nHost: api.example\r\n\r\n")); err == nil {
		t.Fatal("expected mismatched absolute-form target http://evil.example to fail")
	}

	// Raw upstream TCP server capable of testing:
	//   - omitted User-Agent preservation
	//   - pipelined POST(body) + GET on same keep-alive connection
	//   - 103 Early Hints followed by 200 OK
	//   - Expect: 100-continue upload followed by 200 OK
	//   - oversized (>64 KiB) upstream response headers
	//   - upstream 101 Switching Protocols rejection
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	defer upLn.Close()
	upAddr := upLn.Addr().String()

	go func() {
		for {
			c, err := upLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				for {
					req, err := http.ReadRequest(br)
					if err != nil {
						return
					}
					switch req.URL.Path {
					case "/ua":
						ua := req.Header.Get("User-Agent")
						_, hasUA := req.Header["User-Agent"]
						body := fmt.Sprintf("hasUA=%v ua=%q", hasUA, ua)
						_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
					case "/pipe-post":
						b, _ := io.ReadAll(req.Body)
						_ = req.Body.Close()
						body := "post:" + string(b)
						_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
					case "/pipe-get":
						body := "get:ok"
						_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
						return
					case "/early-hints":
						_, _ = io.WriteString(conn, "HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\n")
						_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nhints-ok")
					case "/continue":
						_, _ = io.WriteString(conn, "HTTP/1.1 100 Continue\r\n\r\n")
						b, _ := io.ReadAll(req.Body)
						_ = req.Body.Close()
						body := "uploaded:" + string(b)
						_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
						return
					case "/huge-headers":
						_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\n")
						big := strings.Repeat("A", 1024)
						for i := 0; i < 80; i++ {
							if _, werr := fmt.Fprintf(conn, "X-Pad-%d: %s\r\n", i, big); werr != nil {
								return
							}
						}
						_, _ = io.WriteString(conn, "Content-Length: 2\r\n\r\nok")
						return
					case "/force-101":
						_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: h2c\r\nConnection: Upgrade\r\n\r\n")
						return
					default:
						body := "path=" + req.URL.RequestURI()
						_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
						return
					}
				}
			}(c)
		}
	}()

	inspect := true
	cfg := Config{
		ControlListen: "tcp:127.0.0.1:0",
		ControlToken:  "http-r2-token",
		Policy: PolicyConfig{
			DefaultEgress: "deny",
			InspectSNI:    &inspect,
			Egress:        []EgressRule{{Action: "allow", Domains: []string{"api.example"}, Ports: []int{80}}},
		},
	}
	eng, err := StartEngine(cfg, EngineOptions{
		SkipQemuLink: true,
		Resolver: &stubResolver{records: map[string][]net.IP{
			"api.example": {net.ParseIP("93.184.216.34")},
		}},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, upAddr)
		},
	})
	if err != nil {
		t.Fatalf("StartEngine: %v", err)
	}
	defer eng.Close()

	gs, cleanupGuest := buildMockGuestStack(t, eng.ChEP)
	defer cleanupGuest()

	rcode, ips := queryGuestDNS(t, gs, "api.example", dnsmessage.TypeA)
	if rcode != dnsmessage.RCodeSuccess || len(ips) != 1 {
		t.Fatalf("DNS api.example: %v", rcode)
	}
	fakeAddr := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(ips[0].As4()), Port: 80}

	// (a) Omitted User-Agent must NOT be replaced with Go-http-client/1.1, and query URL works.
	c1, err := gonet.DialTCP(gs, fakeAddr, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("dial /ua: %v", err)
	}
	_ = c1.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = io.WriteString(c1,
		"GET /ua HTTP/1.1\r\nHost: api.example\r\n\r\n"+
			"GET /login?next=https://other.org/cb HTTP/1.1\r\nHost: api.example\r\nConnection: close\r\n\r\n")
	out1, _ := io.ReadAll(c1)
	_ = c1.Close()
	if !strings.Contains(string(out1), `hasUA=false ua=""`) {
		t.Fatalf("expected omitted User-Agent to stay absent, got %q", string(out1))
	}
	if !strings.Contains(string(out1), "path=/login?next=https://other.org/cb") {
		t.Fatalf("expected query URL target to succeed, got %q", string(out1))
	}

	// (b) Pipelined POST(1-byte body) + GET must deliver BOTH responses without losing bytes.
	c2, err := gonet.DialTCP(gs, fakeAddr, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("dial pipeline: %v", err)
	}
	_ = c2.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = io.WriteString(c2,
		"POST /pipe-post HTTP/1.1\r\nHost: api.example\r\nContent-Length: 1\r\n\r\nZ"+
			"GET /pipe-get HTTP/1.1\r\nHost: api.example\r\nConnection: close\r\n\r\n")
	out2, _ := io.ReadAll(c2)
	_ = c2.Close()
	if !strings.Contains(string(out2), "post:Z") || !strings.Contains(string(out2), "get:ok") {
		t.Fatalf("expected both pipelined POST and GET responses, got %q", string(out2))
	}

	// (c) 103 Early Hints followed by 200 OK, then keep-alive Expect: 100-continue upload.
	c3, err := gonet.DialTCP(gs, fakeAddr, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("dial 1xx: %v", err)
	}
	_ = c3.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = io.WriteString(c3, "GET /early-hints HTTP/1.1\r\nHost: api.example\r\n\r\n")
	br3 := bufio.NewReader(c3)
	// Read 103 line + headers + blank line, then 200 OK + body.
	raw103, err := ReadHTTPResponseHeaderBlock(c3, br3, 4096, 2*time.Second)
	if err != nil || !strings.HasPrefix(string(raw103), "HTTP/1.1 103") {
		t.Fatalf("expected 103 Early Hints, got %q err=%v", string(raw103), err)
	}
	resp200, err := http.ReadResponse(br3, &http.Request{Method: "GET"})
	if err != nil || resp200.StatusCode != 200 {
		t.Fatalf("expected 200 after 103, got %v err=%v", resp200, err)
	}
	b200, _ := io.ReadAll(resp200.Body)
	_ = resp200.Body.Close()
	if string(b200) != "hints-ok" {
		t.Fatalf("body after 103 = %q, want hints-ok", string(b200))
	}

	// Now send Expect: 100-continue headers ONLY on same keep-alive connection and wait for 100 Continue.
	_, _ = io.WriteString(c3, "POST /continue HTTP/1.1\r\nHost: api.example\r\nExpect: 100-continue\r\nContent-Length: 5\r\nConnection: close\r\n\r\n")
	raw100, err := ReadHTTPResponseHeaderBlock(c3, br3, 4096, 2*time.Second)
	if err != nil || !strings.HasPrefix(string(raw100), "HTTP/1.1 100") {
		t.Fatalf("expected 100 Continue before sending body, got %q err=%v", string(raw100), err)
	}
	_, _ = io.WriteString(c3, "hello")
	respUp, err := http.ReadResponse(br3, &http.Request{Method: "POST"})
	if err != nil || respUp.StatusCode != 200 {
		t.Fatalf("expected 200 after 100 Continue upload, got %v err=%v", respUp, err)
	}
	bUp, _ := io.ReadAll(respUp.Body)
	_ = respUp.Body.Close()
	_ = c3.Close()
	if string(bUp) != "uploaded:hello" {
		t.Fatalf("100-continue upload body = %q, want uploaded:hello", string(bUp))
	}

	// (d) HTTP Upgrade: h2c request must be rejected fail-closed.
	c4, err := gonet.DialTCP(gs, fakeAddr, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("dial h2c: %v", err)
	}
	_ = c4.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(c4, "GET / HTTP/1.1\r\nHost: api.example\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\n\r\n")
	out4, _ := io.ReadAll(c4)
	_ = c4.Close()
	if len(out4) != 0 {
		t.Fatalf("expected HTTP Upgrade: h2c to be rejected with empty response, got %q", string(out4))
	}

	// (e) Unsolicited upstream 101 Switching Protocols must also be rejected fail-closed.
	c5, err := gonet.DialTCP(gs, fakeAddr, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("dial force-101: %v", err)
	}
	_ = c5.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(c5, "GET /force-101 HTTP/1.1\r\nHost: api.example\r\n\r\n")
	out5, _ := io.ReadAll(c5)
	_ = c5.Close()
	if len(out5) != 0 {
		t.Fatalf("expected upstream 101 to be rejected, got %q", string(out5))
	}

	// (f) Oversized (>64 KiB) upstream response headers must be rejected without forwarding.
	c6, err := gonet.DialTCP(gs, fakeAddr, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("dial huge-headers: %v", err)
	}
	_ = c6.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = io.WriteString(c6, "GET /huge-headers HTTP/1.1\r\nHost: api.example\r\n\r\n")
	out6, _ := io.ReadAll(c6)
	_ = c6.Close()
	if len(out6) != 0 {
		t.Fatalf("expected oversized upstream HTTP response headers to fail closed, got %d bytes", len(out6))
	}
}

func TestRound2PolicyPrecedenceAndRevocation(t *testing.T) {
	// 1. Rule-order precedence: later CIDR allow MUST NOT override earlier domain deny,
	// while unrelated ports are not affected by a port-scoped domain deny.
	inspectTrue := true
	pe, err := NewPolicyEngine(PolicyConfig{
		DefaultEgress: "deny",
		InspectSNI:    &inspectTrue,
		Egress: []EgressRule{
			{Action: "deny", Domains: []string{"evil.example"}, Ports: []int{443}},
			{Action: "allow", CIDRs: []string{"0.0.0.0/0"}, Ports: []int{443}},
		},
	})
	if err != nil {
		t.Fatalf("NewPolicyEngine: %v", err)
	}
	pub := netip.MustParseAddr("93.184.216.34")
	ipDec := pe.EvaluateIP(pub, "tcp", 443)
	if !ipDec.Allowed || ipDec.RuleIndex != 1 {
		t.Fatalf("EvaluateIP = %+v, want Allowed=true RuleIndex=1", ipDec)
	}
	if !pe.HasPrecedingDomainDeny("tcp", 443, ipDec.RuleIndex) {
		t.Fatal("expected HasPrecedingDomainDeny=true when domain deny precedes CIDR allow on tcp/443")
	}
	if pe.HasPrecedingDomainDeny("tcp", 22, -1) {
		t.Fatal("expected HasPrecedingDomainDeny=false on unrelated port 22")
	}
	if pe.EvaluateDirectIPWithHost(pub, "evil.example", "tcp", 443).Allowed {
		t.Fatal("expected evil.example SNI to be denied by rule 0 despite rule 1 CIDR allow")
	}
	if !pe.EvaluateDirectIPWithHost(pub, "good.example", "tcp", 443).Allowed {
		t.Fatal("expected good.example SNI to be allowed by rule 1 CIDR allow")
	}

	// Earlier CIDR allow DOES take precedence over a later domain deny.
	if err := pe.Update(PolicyConfig{
		DefaultEgress: "deny",
		InspectSNI:    &inspectTrue,
		Egress: []EgressRule{
			{Action: "allow", CIDRs: []string{"93.184.216.34/32"}, Ports: []int{443}},
			{Action: "deny", Domains: []string{"evil.example"}, Ports: []int{443}},
		},
	}); err != nil {
		t.Fatalf("Update: %v", err)
	}
	ipDec2 := pe.EvaluateIP(pub, "tcp", 443)
	if pe.HasPrecedingDomainDeny("tcp", 443, ipDec2.RuleIndex) {
		t.Fatal("expected HasPrecedingDomainDeny=false when CIDR allow precedes domain deny")
	}

	// 2. Enabling inspect_sni via PUT /policy MUST revoke existing uninspected port-80 TCP flows.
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

	inspectFalse := false
	eng, err := StartEngine(Config{
		ControlListen: "tcp:127.0.0.1:0",
		ControlToken:  "sni-toggle-token",
		Policy: PolicyConfig{
			DefaultEgress: "deny",
			InspectSNI:    &inspectFalse,
			Egress:        []EgressRule{{Action: "allow", Domains: []string{"raw.example"}, Ports: []int{80}}},
		},
	}, EngineOptions{
		SkipQemuLink: true,
		Resolver: &stubResolver{records: map[string][]net.IP{
			"raw.example": {net.ParseIP("93.184.216.34")},
		}},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, echoLn.Addr().String())
		},
	})
	if err != nil {
		t.Fatalf("StartEngine: %v", err)
	}
	defer eng.Close()

	gs, cleanupGuest := buildMockGuestStack(t, eng.ChEP)
	defer cleanupGuest()

	rcode, ips := queryGuestDNS(t, gs, "raw.example", dnsmessage.TypeA)
	if rcode != dnsmessage.RCodeSuccess || len(ips) != 1 {
		t.Fatalf("DNS raw.example: %v", rcode)
	}
	rawConn, err := gonet.DialTCP(gs, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(ips[0].As4()), Port: 80}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("dial raw.example:80: %v", err)
	}
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := rawConn.Write([]byte("raw!")); err != nil {
		t.Fatalf("write raw: %v", err)
	}
	rb := make([]byte, 4)
	if _, err := io.ReadFull(rawConn, rb); err != nil || string(rb) != "raw!" {
		t.Fatalf("echo raw = %q, %v", string(rb), err)
	}

	// Flip inspect_sni from false -> true while keeping raw.example:80 allowed.
	bodyBytes, _ := json.Marshal(PolicyConfig{
		DefaultEgress: "deny",
		InspectSNI:    &inspectTrue,
		Egress:        []EgressRule{{Action: "allow", Domains: []string{"raw.example"}, Ports: []int{80}}},
	})
	req, _ := http.NewRequest(http.MethodPut, "http://"+eng.Control.Addr()+"/policy", bytes.NewReader(bodyBytes))
	req.Header.Set("Authorization", "Bearer sni-toggle-token")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT /policy inspect_sni=true: %v %v", resp, err)
	}
	_ = resp.Body.Close()

	_ = rawConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, readErr := rawConn.Read(rb)
	if readErr == nil || n != 0 {
		t.Fatalf("expected uninspected port-80 flow to be revoked when inspect_sni turns on, got n=%d err=%v", n, readErr)
	}
	if ne, ok := readErr.(net.Error); ok && ne.Timeout() {
		t.Fatalf("expected close/reset when inspect_sni turned on, got read timeout: %v", readErr)
	}

	// 3. Pending dial MUST be cancelled and never start a second candidate dial after revocation.
	firstDialStarted := make(chan struct{})
	releaseFirstDial := make(chan struct{})
	var dialCount atomic.Int32
	eng2, err := StartEngine(Config{
		ControlListen: "tcp:127.0.0.1:0",
		ControlToken:  "pending-dial-token",
		Policy: PolicyConfig{
			DefaultEgress: "deny",
			Egress:        []EgressRule{{Action: "allow", Domains: []string{"slow.example"}, Ports: []int{9000}}},
		},
	}, EngineOptions{
		SkipQemuLink: true,
		Resolver: &stubResolver{records: map[string][]net.IP{
			"slow.example": {net.ParseIP("93.184.216.34"), net.ParseIP("93.184.216.35")},
		}},
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			n := dialCount.Add(1)
			if n == 1 {
				close(firstDialStarted)
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-releaseFirstDial:
					return nil, errors.New("candidate 1 failed")
				}
			}
			return nil, errors.New("candidate 2 must not be dialed after revocation")
		},
	})
	if err != nil {
		t.Fatalf("StartEngine pending dial: %v", err)
	}
	defer eng2.Close()

	gs2, cleanupGuest2 := buildMockGuestStack(t, eng2.ChEP)
	defer cleanupGuest2()

	rcode2, ips2 := queryGuestDNS(t, gs2, "slow.example", dnsmessage.TypeA)
	if rcode2 != dnsmessage.RCodeSuccess || len(ips2) != 1 {
		t.Fatalf("DNS slow.example: %v", rcode2)
	}
	dialErrCh := make(chan error, 1)
	go func() {
		cPending, derr := gonet.DialTCP(gs2, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(ips2[0].As4()), Port: 9000}, ipv4.ProtocolNumber)
		if cPending != nil {
			_ = cPending.Close()
		}
		dialErrCh <- derr
	}()

	select {
	case <-firstDialStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for candidate 1 dial to start")
	}

	denyBytes, _ := json.Marshal(PolicyConfig{DefaultEgress: "deny"})
	req2, _ := http.NewRequest(http.MethodPut, "http://"+eng2.Control.Addr()+"/policy", bytes.NewReader(denyBytes))
	req2.Header.Set("Authorization", "Bearer pending-dial-token")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil || resp2.StatusCode != http.StatusOK {
		t.Fatalf("PUT /policy deny: %v %v", resp2, err)
	}
	_ = resp2.Body.Close()
	close(releaseFirstDial)

	select {
	case derr := <-dialErrCh:
		if derr == nil {
			t.Fatal("expected pending guest dial to fail with RST after revocation")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("expected immediate cancellation of pending dial, timed out")
	}
	if got := dialCount.Load(); got != 1 {
		t.Fatalf("expected only 1 candidate dial before revocation (no post-update dial), got %d", got)
	}
}

func TestRound2IngressCapsAndPeerAuth(t *testing.T) {
	// 1. hasAncestorPID must authenticate children/grandchildren of a PID-1 container launcher
	//    and honor the full 4-hop ancestor bound (rejecting 5 hops).
	parents := map[int]int{
		42:  1,  // direct child of PID 1
		99:  42, // grandchild of PID 1
		77:  50, // child of PID 50
		50:  1,
		101: 100, // 1 hop to 100
		102: 101, // 2 hops to 100
		103: 102, // 3 hops to 100
		104: 103, // 4 hops to 100
		105: 104, // 5 hops to 100
	}
	parentOf := func(p int) (int, bool) {
		pp, ok := parents[p]
		return pp, ok
	}
	if !hasAncestorPID(42, 1, parentOf) {
		t.Fatal("expected direct child of PID 1 to authenticate against target PID 1")
	}
	if !hasAncestorPID(99, 1, parentOf) {
		t.Fatal("expected grandchild of PID 1 to authenticate against target PID 1")
	}
	if hasAncestorPID(42, 50, parentOf) {
		t.Fatal("unrelated child of PID 1 must NOT authenticate against target PID 50")
	}
	if !hasAncestorPID(77, 50, parentOf) {
		t.Fatal("expected child of PID 50 to authenticate against target PID 50")
	}
	if !hasAncestorPID(104, 100, parentOf) {
		t.Fatal("expected 4th ancestor hop to authenticate against target PID 100")
	}
	if hasAncestorPID(105, 100, parentOf) {
		t.Fatal("5th ancestor hop must NOT authenticate beyond 4-hop bound")
	}

	// 2. Ingress TCP and UDP session caps drop excess peers before allocating unbounded state.
	eng, err := StartEngine(Config{
		ControlListen: "tcp:127.0.0.1:0",
		ControlToken:  "ing-cap-token",
		Policy:        PolicyConfig{DefaultEgress: "deny"},
	}, EngineOptions{SkipQemuLink: true})
	if err != nil {
		t.Fatalf("StartEngine: %v", err)
	}
	defer eng.Close()

	gs, cleanupGuest := buildMockGuestStack(t, eng.ChEP)
	defer cleanupGuest()

	// Start guest TCP server on 10.0.2.15:7001 that holds connections open.
	guestLn, err := gonet.ListenTCP(gs, tcpip.FullAddress{NIC: 1, Port: 7001}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("guest ListenTCP: %v", err)
	}
	defer guestLn.Close()
	var heldConns []net.Conn
	var heldMu sync.Mutex
	go func() {
		for {
			c, err := guestLn.Accept()
			if err != nil {
				return
			}
			heldMu.Lock()
			heldConns = append(heldConns, c)
			heldMu.Unlock()
		}
	}()
	defer func() {
		heldMu.Lock()
		for _, c := range heldConns {
			_ = c.Close()
		}
		heldMu.Unlock()
	}()

	eng.Ingress.maxTCPConns = 2
	eng.Ingress.maxUDPSessions = 2

	tcpSpec, err := eng.Ingress.Add(IngressSpec{ID: "cap-tcp", Protocol: "tcp", HostAddr: "127.0.0.1", GuestPort: 7001})
	if err != nil {
		t.Fatalf("Add cap-tcp: %v", err)
	}
	tcpTarget := fmt.Sprintf("127.0.0.1:%d", tcpSpec.HostPort)
	cA, err := net.DialTimeout("tcp", tcpTarget, 2*time.Second)
	if err != nil {
		t.Fatalf("dial cA: %v", err)
	}
	defer cA.Close()
	cB, err := net.DialTimeout("tcp", tcpTarget, 2*time.Second)
	if err != nil {
		t.Fatalf("dial cB: %v", err)
	}
	defer cB.Close()
	// Wait briefly until both connections are accepted by serveTCP.
	time.Sleep(50 * time.Millisecond)

	cC, err := net.DialTimeout("tcp", tcpTarget, 2*time.Second)
	if err == nil {
		_ = cC.SetReadDeadline(time.Now().Add(2 * time.Second))
		var b [1]byte
		_, rerr := cC.Read(b[:])
		_ = cC.Close()
		if rerr == nil {
			t.Fatal("expected 3rd ingress TCP connection above cap=2 to be closed immediately")
		}
		if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
			t.Fatalf("expected immediate closure above TCP cap, got timeout: %v", rerr)
		}
	}

	// Bind guest UDP port 7002 so the mock guest stack does not reply with
	// ICMP Port Unreachable and tear down active UDP sessions before the cap
	// check runs (which raced on slower Windows scheduling).
	guestUDP, err := gonet.DialUDP(gs, &tcpip.FullAddress{NIC: 1, Port: 7002}, nil, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("guest DialUDP 7002: %v", err)
	}
	defer guestUDP.Close()

	udpSpec, err := eng.Ingress.Add(IngressSpec{ID: "cap-udp", Protocol: "udp", HostAddr: "127.0.0.1", GuestPort: 7002})
	if err != nil {
		t.Fatalf("Add cap-udp: %v", err)
	}
	udpTarget := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: int(udpSpec.HostPort)}
	for i := 0; i < 3; i++ {
		u, err := net.DialUDP("udp", nil, udpTarget)
		if err != nil {
			t.Fatalf("dial udp %d: %v", i, err)
		}
		defer u.Close() // Keep open so Windows does not reuse the same ephemeral source port.
		_, _ = u.Write([]byte("ping"))
	}
	deadlineEv := time.Now().Add(2 * time.Second)
	sawTCPCap, sawUDPCap := false, false
	for time.Now().Before(deadlineEv) && (!sawTCPCap || !sawUDPCap) {
		for _, ev := range eng.Policy.Events() {
			if ev.Reason == "ingress TCP connection limit reached" {
				sawTCPCap = true
			}
			if ev.Reason == "ingress UDP session limit reached" {
				sawUDPCap = true
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !sawTCPCap || !sawUDPCap {
		t.Fatalf("expected both ingress cap audit events, got sawTCPCap=%v sawUDPCap=%v", sawTCPCap, sawUDPCap)
	}
}

func TestRound3Hardening(t *testing.T) {
	// 1. HTTP/1.0 + TE + CL Expect: 100-continue smuggling must fail closed AND
	// origins that ignore Expect: 100-continue must succeed after ExpectContinueTimeout,
	// while early 413 rejection still terminates immediately.
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	defer upLn.Close()
	upAddr := upLn.Addr().String()

	go func() {
		for {
			c, err := upLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				switch req.URL.Path {
				case "/ignore-expect":
					// Intentionally do NOT send 100 Continue; wait for body directly.
					b, _ := io.ReadAll(req.Body)
					_ = req.Body.Close()
					body := "no100:" + string(b)
					_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
				case "/reject-413":
					_, _ = io.WriteString(conn, "HTTP/1.1 413 Payload Too Large\r\nContent-Length: 7\r\nConnection: close\r\n\r\ntoo-big")
				default:
					_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
				}
			}(c)
		}
	}()

	inspectTrue := true
	engHTTP, err := StartEngine(Config{
		ControlListen: "tcp:127.0.0.1:0",
		ControlToken:  "r3-http-token",
		Policy: PolicyConfig{
			DefaultEgress: "deny",
			InspectSNI:    &inspectTrue,
			Egress:        []EgressRule{{Action: "allow", Domains: []string{"allowed.example"}, Ports: []int{80}}},
		},
	}, EngineOptions{
		SkipQemuLink:          true,
		ExpectContinueTimeout: 80 * time.Millisecond,
		Resolver: &stubResolver{records: map[string][]net.IP{
			"allowed.example": {net.ParseIP("93.184.216.34")},
		}},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, upAddr)
		},
	})
	if err != nil {
		t.Fatalf("StartEngine HTTP: %v", err)
	}
	defer engHTTP.Close()

	gsHTTP, cleanupHTTP := buildMockGuestStack(t, engHTTP.ChEP)
	defer cleanupHTTP()

	rcode, ips := queryGuestDNS(t, gsHTTP, "allowed.example", dnsmessage.TypeA)
	if rcode != dnsmessage.RCodeSuccess || len(ips) != 1 {
		t.Fatalf("DNS allowed.example: %v", rcode)
	}
	httpFake := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(ips[0].As4()), Port: 80}

	// (a) HTTP/1.0 + TE + CL smuggling payload must be rejected before dialing.
	cSmug, err := gonet.DialTCP(gsHTTP, httpFake, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("dial smuggling: %v", err)
	}
	_ = cSmug.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(cSmug,
		"POST / HTTP/1.0\r\nHost: allowed.example\r\nExpect: 100-continue\r\nConnection: keep-alive\r\nTransfer-Encoding: chunked\r\nContent-Length: 48\r\n\r\n"+
			"0\r\n\r\nGET /exfil HTTP/1.1\r\nHost: evil.example\r\n\r\n")
	smugOut, _ := io.ReadAll(cSmug)
	_ = cSmug.Close()
	if len(smugOut) != 0 {
		t.Fatalf("expected HTTP/1.0+TE+CL smuggling payload to fail closed, got %q", string(smugOut))
	}

	// (b) Origin ignoring Expect: 100-continue succeeds once ExpectContinueTimeout elapses.
	cIgn, err := gonet.DialTCP(gsHTTP, httpFake, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("dial ignore-expect: %v", err)
	}
	_ = cIgn.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = io.WriteString(cIgn, "POST /ignore-expect HTTP/1.1\r\nHost: allowed.example\r\nExpect: 100-continue\r\nContent-Length: 7\r\nConnection: close\r\n\r\n")
	go func() {
		time.Sleep(120 * time.Millisecond)
		_, _ = io.WriteString(cIgn, "payload")
	}()
	ignOut, _ := io.ReadAll(cIgn)
	_ = cIgn.Close()
	if !strings.Contains(string(ignOut), "no100:payload") {
		t.Fatalf("expected Expect: 100-continue fallback upload to succeed, got %q", string(ignOut))
	}

	// (c) Early 413 response still works immediately before sending any body.
	c413, err := gonet.DialTCP(gsHTTP, httpFake, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("dial reject-413: %v", err)
	}
	_ = c413.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(c413, "POST /reject-413 HTTP/1.1\r\nHost: allowed.example\r\nExpect: 100-continue\r\nContent-Length: 1024\r\nConnection: close\r\n\r\n")
	out413, _ := io.ReadAll(c413)
	_ = c413.Close()
	if !strings.Contains(string(out413), "413 Payload Too Large") || !strings.Contains(string(out413), "too-big") {
		t.Fatalf("expected early 413 response, got %q", string(out413))
	}

	// 2. CIDR-only policy update while candidate dial is blocked cancels pending TCP connect immediately.
	dialStarted := make(chan struct{})
	dialCancelled := make(chan struct{})
	engCIDR, err := StartEngine(Config{
		ControlListen: "tcp:127.0.0.1:0",
		ControlToken:  "r3-cidr-token",
		Policy: PolicyConfig{
			DefaultEgress: "deny",
			Egress:        []EgressRule{{Action: "allow", Domains: []string{"slow-cidr.example"}, Ports: []int{9000}}},
		},
	}, EngineOptions{
		SkipQemuLink: true,
		Resolver: &stubResolver{records: map[string][]net.IP{
			"slow-cidr.example": {net.ParseIP("93.184.216.34")},
		}},
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			close(dialStarted)
			<-ctx.Done()
			close(dialCancelled)
			return nil, ctx.Err()
		},
	})
	if err != nil {
		t.Fatalf("StartEngine CIDR cancel: %v", err)
	}
	defer engCIDR.Close()

	gsCIDR, cleanupCIDR := buildMockGuestStack(t, engCIDR.ChEP)
	defer cleanupCIDR()

	rcodeC, ipsC := queryGuestDNS(t, gsCIDR, "slow-cidr.example", dnsmessage.TypeA)
	if rcodeC != dnsmessage.RCodeSuccess || len(ipsC) != 1 {
		t.Fatalf("DNS slow-cidr.example: %v", rcodeC)
	}
	cidrDialErrCh := make(chan error, 1)
	go func() {
		cPendCIDR, derr := gonet.DialTCP(gsCIDR, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(ipsC[0].As4()), Port: 9000}, ipv4.ProtocolNumber)
		if cPendCIDR != nil {
			_ = cPendCIDR.Close()
		}
		cidrDialErrCh <- derr
	}()

	select {
	case <-dialStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for slow-cidr dial to start")
	}

	// Keep domain allow rule intact, prepend CIDR deny rule for the resolved IP.
	cidrDenyBody, _ := json.Marshal(PolicyConfig{
		DefaultEgress: "deny",
		Egress: []EgressRule{
			{Action: "deny", CIDRs: []string{"93.184.216.34/32"}},
			{Action: "allow", Domains: []string{"slow-cidr.example"}, Ports: []int{9000}},
		},
	})
	reqC, _ := http.NewRequest(http.MethodPut, "http://"+engCIDR.Control.Addr()+"/policy", bytes.NewReader(cidrDenyBody))
	reqC.Header.Set("Authorization", "Bearer r3-cidr-token")
	respC, err := http.DefaultClient.Do(reqC)
	if err != nil || respC.StatusCode != http.StatusOK {
		t.Fatalf("PUT /policy CIDR deny: %v %v", respC, err)
	}
	_ = respC.Body.Close()

	select {
	case <-dialCancelled:
	case <-time.After(2 * time.Second):
		t.Fatal("expected CIDR-only policy update to cancel pending candidate dial immediately")
	}
	select {
	case derr := <-cidrDialErrCh:
		if derr == nil {
			t.Fatal("expected pending CIDR-revoked guest dial to fail with RST")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for guest dial error after CIDR revocation")
	}

	// 3. Earlier CIDR allow precedes later port-scoped domain deny for FakeIP TCP & UDP flows.
	echoTCP, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echoTCP: %v", err)
	}
	defer echoTCP.Close()
	go func() {
		for {
			c, err := echoTCP.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	echoUDP, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echoUDP: %v", err)
	}
	defer echoUDP.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := echoUDP.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = echoUDP.WriteTo(buf[:n], addr)
		}
	}()

	engOrd, err := StartEngine(Config{
		ControlListen: "tcp:127.0.0.1:0",
		ControlToken:  "r3-ord-token",
		Policy: PolicyConfig{
			DefaultEgress: "allow",
			Egress: []EgressRule{
				{Action: "allow", CIDRs: []string{"93.184.216.0/24"}},
				{Action: "deny", Domains: []string{"mixed.example"}, Ports: []int{9001}},
			},
		},
	}, EngineOptions{
		SkipQemuLink: true,
		Resolver: &stubResolver{records: map[string][]net.IP{
			"mixed.example": {net.ParseIP("93.184.216.34")},
		}},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			if strings.HasPrefix(network, "udp") {
				return d.DialContext(ctx, network, echoUDP.LocalAddr().String())
			}
			return d.DialContext(ctx, network, echoTCP.Addr().String())
		},
	})
	if err != nil {
		t.Fatalf("StartEngine ordered FakeIP: %v", err)
	}
	defer engOrd.Close()

	gsOrd, cleanupOrd := buildMockGuestStack(t, engOrd.ChEP)
	defer cleanupOrd()

	rcodeO, ipsO := queryGuestDNS(t, gsOrd, "mixed.example", dnsmessage.TypeA)
	if rcodeO != dnsmessage.RCodeSuccess || len(ipsO) != 1 {
		t.Fatalf("DNS mixed.example: %v", rcodeO)
	}
	ordFake := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(ipsO[0].As4()), Port: 9001}
	cOrd, err := gonet.DialTCP(gsOrd, ordFake, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("dial mixed.example TCP: %v", err)
	}
	_ = cOrd.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = cOrd.Write([]byte("cidr"))
	ob := make([]byte, 4)
	if _, err := io.ReadFull(cOrd, ob); err != nil || string(ob) != "cidr" {
		_ = cOrd.Close()
		t.Fatalf("expected earlier CIDR allow to permit FakeIP TCP despite later domain deny: %q err=%v", string(ob), err)
	}
	_ = cOrd.Close()

	uOrd, err := gonet.DialUDP(gsOrd, nil, &ordFake, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("dial mixed.example UDP: %v", err)
	}
	_ = uOrd.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = uOrd.Write([]byte("ucdr"))
	ub := make([]byte, 4)
	if _, err := uOrd.Read(ub); err != nil || string(ub) != "ucdr" {
		_ = uOrd.Close()
		t.Fatalf("expected earlier CIDR allow to permit FakeIP UDP despite later domain deny: %q err=%v", string(ub), err)
	}
	_ = uOrd.Close()

	// 4. Ingress hardening:
	// (a) Auto-generated IDs skip occupied user-supplied IDs ("ing-1" -> "ing-2").
	spec1, err := engOrd.Ingress.Add(IngressSpec{ID: "ing-1", Protocol: "tcp", HostAddr: "127.0.0.1", GuestPort: 8081})
	if err != nil || spec1.ID != "ing-1" {
		t.Fatalf("Add explicit ing-1: %+v err=%v", spec1, err)
	}
	spec2, err := engOrd.Ingress.Add(IngressSpec{Protocol: "tcp", HostAddr: "127.0.0.1", GuestPort: 8082})
	if err != nil {
		t.Fatalf("expected auto-generated ingress ID to skip occupied ing-1, got err=%v", err)
	}
	if spec2.ID == "ing-1" || spec2.ID == "" {
		t.Fatalf("expected distinct auto-generated ID, got %q", spec2.ID)
	}
	_ = engOrd.Ingress.Remove(spec1.ID)
	_ = engOrd.Ingress.Remove(spec2.ID)

	// (b) Explicit IPv4 wildcard 0.0.0.0 binds tcp4 only (does not accept IPv6 [::1]).
	v4Spec, err := engOrd.Ingress.Add(IngressSpec{ID: "v4-only", Protocol: "tcp", HostAddr: "0.0.0.0", GuestPort: 8083})
	if err != nil {
		t.Fatalf("Add 0.0.0.0 ingress: %v", err)
	}
	defer engOrd.Ingress.Remove("v4-only")
	if c6, err6 := net.DialTimeout("tcp6", fmt.Sprintf("[::1]:%d", v4Spec.HostPort), 250*time.Millisecond); err6 == nil {
		_ = c6.Close()
		t.Fatalf("expected 0.0.0.0 ingress on port %d NOT to accept IPv6 [::1]", v4Spec.HostPort)
	}

	// (c) DELETE /ingress cancels an in-flight guest TCP SYN dial when the guest IP drops packets.
	// Use an unassigned guest IP (10.0.2.99) so ARP/SYN never receives a response.
	hangSpec, err := engOrd.Ingress.Add(IngressSpec{
		ID:        "hang-guest",
		Protocol:  "tcp",
		HostAddr:  "127.0.0.1",
		GuestAddr: "10.0.2.99",
		GuestPort: 9999,
	})
	if err != nil {
		t.Fatalf("Add hang-guest: %v", err)
	}
	cHang, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", hangSpec.HostPort), 2*time.Second)
	if err != nil {
		t.Fatalf("dial hang-guest: %v", err)
	}
	defer cHang.Close()
	// Give serveTCP a moment to enter gonet.DialContextTCP(entry.ctx, ...).
	time.Sleep(60 * time.Millisecond)

	// Capture entry.ctx before removing so we can prove cancellation occurred.
	engOrd.Ingress.mu.Lock()
	hangEntry := engOrd.Ingress.rules["hang-guest"]
	engOrd.Ingress.mu.Unlock()
	if hangEntry == nil {
		t.Fatal("expected hang-guest entry")
	}
	if err := engOrd.Ingress.Remove("hang-guest"); err != nil {
		t.Fatalf("Remove hang-guest: %v", err)
	}
	select {
	case <-hangEntry.ctx.Done():
	case <-time.After(1 * time.Second):
		t.Fatal("expected Remove(hang-guest) to cancel pending guest dial context")
	}
	_ = cHang.SetReadDeadline(time.Now().Add(2 * time.Second))
	var bHang [1]byte
	if _, rerr := cHang.Read(bHang[:]); rerr == nil {
		t.Fatal("expected host connection to close when hang-guest removed")
	} else if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
		t.Fatalf("expected immediate close on Remove(hang-guest), got timeout: %v", rerr)
	}
}

type countingResolver struct {
	records map[string][]net.IP
	calls   atomic.Int32
}

func (r *countingResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	r.calls.Add(1)
	ips, ok := r.records[strings.ToLower(strings.TrimSuffix(host, "."))]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	out := make([]net.IPAddr, len(ips))
	for i, ip := range ips {
		out[i] = net.IPAddr{IP: ip}
	}
	return out, nil
}

type failingWriteConn struct {
	net.Conn
}

func (c failingWriteConn) Write(_ []byte) (int, error) {
	return 0, errors.New("simulated write failure")
}

func TestRound4Hardening(t *testing.T) {
	// 1. Shadowed allow rule must NOT trigger host DNS resolution (zero resolver calls).
	spyRes := &countingResolver{records: map[string][]net.IP{
		"shadow.example": {net.ParseIP("93.184.216.34")},
	}}
	engShadow, err := StartEngine(Config{
		ControlListen: "tcp:127.0.0.1:0",
		ControlToken:  "r4-shadow-token",
		Policy: PolicyConfig{
			DefaultEgress: "deny",
			Egress: []EgressRule{
				{Action: "deny", Domains: []string{"shadow.example"}, Ports: []int{443}, Protocol: "tcp"},
				{Action: "allow", Domains: []string{"shadow.example"}, Ports: []int{443}, Protocol: "tcp"},
			},
		},
	}, EngineOptions{
		SkipQemuLink: true,
		Resolver:     spyRes,
	})
	if err != nil {
		t.Fatalf("StartEngine shadow: %v", err)
	}
	defer engShadow.Close()

	gsShadow, cleanupShadow := buildMockGuestStack(t, engShadow.ChEP)
	defer cleanupShadow()

	rcodeS, _ := queryGuestDNS(t, gsShadow, "shadow.example", dnsmessage.TypeA)
	if rcodeS != dnsmessage.RCodeRefused {
		t.Fatalf("expected REFUSED for shadowed allow rule, got %v", rcodeS)
	}
	if calls := spyRes.calls.Load(); calls != 0 {
		t.Fatalf("expected 0 host DNS lookups for shadowed allow rule, got %d", calls)
	}

	// 2. Inspected HTTP edge cases:
	// (a) CONNECT rejected before dialing (zero upstream dials)
	// (b) Non-ASCII wire HTTP Host rejected before dialing
	// (c) Persistent-conn early 413 on Expect: 100-continue (NO Connection: close) returns 413 + EOF promptly
	// (d) Persistent-conn Upgrade with Content-Length (no body sent) rejects immediately without hanging
	// (e) Late 100 Continue after ExpectContinueTimeout sends only ONE 100 Continue + delivers 200 OK
	// (f) Ordinary large POST rejected early with 413 + close delivers the 413 cleanly
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	defer upLn.Close()
	upAddr := upLn.Addr().String()

	go func() {
		for {
			c, err := upLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				switch req.URL.Path {
				case "/persist-413":
					// Deliberately NO Connection: close (persistent HTTP/1.1 connection).
					_, _ = io.WriteString(conn, "HTTP/1.1 413 Payload Too Large\r\nContent-Length: 7\r\n\r\ntoo-big")
					// Keep socket open briefly to prove proxy does not hang waiting for guest body.
					time.Sleep(500 * time.Millisecond)
				case "/late-100":
					// Wait longer than ExpectContinueTimeout, then send a late 100 Continue
					// before reading the body and replying 200 OK.
					time.Sleep(140 * time.Millisecond)
					_, _ = io.WriteString(conn, "HTTP/1.1 100 Continue\r\n\r\n")
					b, _ := io.ReadAll(req.Body)
					_ = req.Body.Close()
					body := "late100:" + string(b)
					_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
				case "/early-413-no-expect":
					// Immediately reject an ordinary large POST without reading its body and close.
					_, _ = io.WriteString(conn, "HTTP/1.1 413 Payload Too Large\r\nContent-Length: 8\r\nConnection: close\r\n\r\nrejected")
				default:
					_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
				}
			}(c)
		}
	}()

	var httpDialCount atomic.Int32
	inspectTrue := true
	engHTTP, err := StartEngine(Config{
		ControlListen: "tcp:127.0.0.1:0",
		ControlToken:  "r4-http-token",
		Policy: PolicyConfig{
			DefaultEgress: "deny",
			InspectSNI:    &inspectTrue,
			Egress:        []EgressRule{{Action: "allow", Domains: []string{"allowed.example"}, Ports: []int{80}}},
		},
	}, EngineOptions{
		SkipQemuLink:          true,
		ExpectContinueTimeout: 70 * time.Millisecond,
		Resolver: &stubResolver{records: map[string][]net.IP{
			"allowed.example": {net.ParseIP("93.184.216.34")},
		}},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			httpDialCount.Add(1)
			var d net.Dialer
			return d.DialContext(ctx, network, upAddr)
		},
	})
	if err != nil {
		t.Fatalf("StartEngine HTTP: %v", err)
	}
	defer engHTTP.Close()

	gsHTTP, cleanupHTTP := buildMockGuestStack(t, engHTTP.ChEP)
	defer cleanupHTTP()

	rcodeH, ipsH := queryGuestDNS(t, gsHTTP, "allowed.example", dnsmessage.TypeA)
	if rcodeH != dnsmessage.RCodeSuccess || len(ipsH) != 1 {
		t.Fatalf("DNS allowed.example: %v", rcodeH)
	}
	httpFake := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(ipsH[0].As4()), Port: 80}

	// (a) CONNECT must fail closed before dialing upstream.
	cConn, err := gonet.DialTCP(gsHTTP, httpFake, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("dial CONNECT: %v", err)
	}
	_ = cConn.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(cConn, "CONNECT allowed.example:443 HTTP/1.1\r\nHost: allowed.example:443\r\n\r\n")
	connOut, _ := io.ReadAll(cConn)
	_ = cConn.Close()
	if len(connOut) != 0 {
		t.Fatalf("expected CONNECT to fail closed, got %q", string(connOut))
	}
	if dials := httpDialCount.Load(); dials != 0 {
		t.Fatalf("expected 0 upstream dials for rejected CONNECT, got %d", dials)
	}

	// (b) Non-ASCII wire Host must fail closed before dialing upstream.
	cUTF8, err := gonet.DialTCP(gsHTTP, httpFake, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("dial non-ASCII Host: %v", err)
	}
	_ = cUTF8.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(cUTF8, "GET / HTTP/1.1\r\nHost: faß.example\r\n\r\n")
	utf8Out, _ := io.ReadAll(cUTF8)
	_ = cUTF8.Close()
	if len(utf8Out) != 0 {
		t.Fatalf("expected non-ASCII Host to fail closed, got %q", string(utf8Out))
	}
	if dials := httpDialCount.Load(); dials != 0 {
		t.Fatalf("expected 0 upstream dials for rejected non-ASCII Host, got %d", dials)
	}

	// (c) Persistent-conn early 413 on Expect: 100-continue with unsent body must NOT hang.
	cP413, err := gonet.DialTCP(gsHTTP, httpFake, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("dial persist-413: %v", err)
	}
	_ = cP413.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(cP413, "POST /persist-413 HTTP/1.1\r\nHost: allowed.example\r\nExpect: 100-continue\r\nContent-Length: 4096\r\n\r\n")
	p413Start := time.Now()
	p413Out, _ := io.ReadAll(cP413)
	_ = cP413.Close()
	if !strings.Contains(string(p413Out), "413 Payload Too Large") || !strings.Contains(string(p413Out), "too-big") {
		t.Fatalf("expected persistent-conn early 413 response, got %q", string(p413Out))
	}
	if elapsed := time.Since(p413Start); elapsed > 1500*time.Millisecond {
		t.Fatalf("persistent-conn early 413 took too long (%v); likely drained unsent body", elapsed)
	}

	// (d) Persistent-conn Upgrade with Content-Length and unsent body must reject immediately.
	cUpg, err := gonet.DialTCP(gsHTTP, httpFake, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("dial Upgrade: %v", err)
	}
	_ = cUpg.SetDeadline(time.Now().Add(1500 * time.Millisecond))
	_, _ = io.WriteString(cUpg, "POST /ws HTTP/1.1\r\nHost: allowed.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nContent-Length: 4096\r\n\r\n")
	upgOut, upgErr := io.ReadAll(cUpg)
	_ = cUpg.Close()
	if len(upgOut) != 0 {
		t.Fatalf("expected Upgrade to fail closed, got %q", string(upgOut))
	}
	if ne, ok := upgErr.(net.Error); ok && ne.Timeout() {
		t.Fatalf("Upgrade rejection hung waiting on req.Body drain: %v", upgErr)
	}

	// (e) Late 100 Continue after ExpectContinueTimeout: guest waits for 100 Continue,
	// receives synthetic 100 on timeout, uploads body, and does NOT receive a duplicate 100.
	cLate, err := gonet.DialTCP(gsHTTP, httpFake, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("dial late-100: %v", err)
	}
	_ = cLate.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = io.WriteString(cLate, "POST /late-100 HTTP/1.1\r\nHost: allowed.example\r\nExpect: 100-continue\r\nContent-Length: 9\r\nConnection: close\r\n\r\n")
	lateBR := bufio.NewReader(cLate)
	// Read first status block: must be 100 Continue (synthetic once timeout fires).
	firstResp, err := http.ReadResponse(lateBR, nil)
	if err != nil || firstResp.StatusCode != http.StatusContinue {
		_ = cLate.Close()
		t.Fatalf("expected initial 100 Continue, got resp=%v err=%v", firstResp, err)
	}
	// Now upload body after receiving 100 Continue.
	if _, err := io.WriteString(cLate, "late-body"); err != nil {
		_ = cLate.Close()
		t.Fatalf("write late-100 body: %v", err)
	}
	// Next status block MUST be 200 OK (the origin's late 100 Continue must be suppressed).
	finalResp, err := http.ReadResponse(lateBR, nil)
	if err != nil {
		_ = cLate.Close()
		t.Fatalf("read final response after late 100: %v", err)
	}
	finalBody, _ := io.ReadAll(finalResp.Body)
	_ = finalResp.Body.Close()
	_ = cLate.Close()
	if finalResp.StatusCode != http.StatusOK || string(finalBody) != "late100:late-body" {
		t.Fatalf("expected single 100 + 200 late100:late-body, got status=%d body=%q", finalResp.StatusCode, string(finalBody))
	}

	// (f) Ordinary large POST without Expect rejected early with 413 delivers 413 cleanly.
	cOrd413, err := gonet.DialTCP(gsHTTP, httpFake, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("dial early-413-no-expect: %v", err)
	}
	_ = cOrd413.SetDeadline(time.Now().Add(3 * time.Second))
	// Declare a large Content-Length and stream chunks slowly so origin rejects mid-upload.
	_, _ = io.WriteString(cOrd413, "POST /early-413-no-expect HTTP/1.1\r\nHost: allowed.example\r\nContent-Length: 1048576\r\nConnection: close\r\n\r\n")
	go func() {
		chunk := bytes.Repeat([]byte("a"), 8192)
		for i := 0; i < 64; i++ {
			if _, werr := cOrd413.Write(chunk); werr != nil {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	ord413Out, _ := io.ReadAll(cOrd413)
	_ = cOrd413.Close()
	if !strings.Contains(string(ord413Out), "413 Payload Too Large") || !strings.Contains(string(ord413Out), "rejected") {
		t.Fatalf("expected early 413 response on ordinary upload, got %q", string(ord413Out))
	}

	// 3. FakeIP TCP on port 443 with earlier explicit CIDR allow skips SNI inspection for
	// CIDR-authorized IPs, while still enforcing strict SNI inspection for domain-authorized IPs.
	raw443Ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen raw443: %v", err)
	}
	defer raw443Ln.Close()
	go func() {
		for {
			c, err := raw443Ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.WriteString(conn, "SSH-2.0-RAW443\r\n")
			}(c)
		}
	}()

	engCIDR443, err := StartEngine(Config{
		ControlListen: "tcp:127.0.0.1:0",
		ControlToken:  "r4-cidr443-token",
		Policy: PolicyConfig{
			DefaultEgress: "deny",
			InspectSNI:    &inspectTrue,
			Egress: []EgressRule{
				{Action: "allow", CIDRs: []string{"93.184.216.34/32"}, Ports: []int{443}},
				{Action: "allow", Domains: []string{"cidr443.example", "dom443.example"}, Ports: []int{443}},
			},
		},
	}, EngineOptions{
		SkipQemuLink: true,
		Resolver: &stubResolver{records: map[string][]net.IP{
			"cidr443.example": {net.ParseIP("93.184.216.34")},
			"dom443.example":  {net.ParseIP("93.184.216.99")},
		}},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, raw443Ln.Addr().String())
		},
	})
	if err != nil {
		t.Fatalf("StartEngine cidr443: %v", err)
	}
	defer engCIDR443.Close()

	gsC443, cleanupC443 := buildMockGuestStack(t, engCIDR443.ChEP)
	defer cleanupC443()

	_, ipsCIDR443 := queryGuestDNS(t, gsC443, "cidr443.example", dnsmessage.TypeA)
	cRawOK, err := gonet.DialTCP(gsC443, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(ipsCIDR443[0].As4()), Port: 443}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("dial cidr443.example: %v", err)
	}
	_ = cRawOK.SetDeadline(time.Now().Add(2 * time.Second))
	rawBanner, _ := io.ReadAll(cRawOK)
	_ = cRawOK.Close()
	if string(rawBanner) != "SSH-2.0-RAW443\r\n" {
		t.Fatalf("expected CIDR-authorized FakeIP port 443 server-speaks-first banner, got %q", string(rawBanner))
	}

	_, ipsDom443 := queryGuestDNS(t, gsC443, "dom443.example", dnsmessage.TypeA)
	cRawBlocked, err := gonet.DialTCP(gsC443, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(ipsDom443[0].As4()), Port: 443}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("dial dom443.example: %v", err)
	}
	_ = cRawBlocked.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(cRawBlocked, "SSH-2.0-CLIENT\r\n")
	domBanner, _ := io.ReadAll(cRawBlocked)
	_ = cRawBlocked.Close()
	if len(domBanner) != 0 {
		t.Fatalf("expected domain-only port 443 non-TLS traffic to remain blocked, got %q", string(domBanner))
	}

	// 4. spliceBidirectional must close both endpoints on hard write error so opposite side exits immediately.
	a1, a2 := net.Pipe()
	b1, b2 := net.Pipe()
	defer a2.Close()
	defer b2.Close()
	spliceDone := make(chan struct{})
	go func() {
		spliceBidirectional(a1, failingWriteConn{b1})
		close(spliceDone)
	}()
	// Trigger a write error on b1 by sending bytes from a2 while b2 stays silent.
	_, _ = a2.Write([]byte("trigger"))
	select {
	case <-spliceDone:
	case <-time.After(1 * time.Second):
		t.Fatal("spliceBidirectional hung after hard io.Copy error instead of closing both endpoints")
	}

	// 5. DNSServer.Close() must close active TCP DNS connections immediately.
	engDNS, err := StartEngine(Config{
		ControlListen: "tcp:127.0.0.1:0",
		ControlToken:  "r4-dns-token",
		Policy:        PolicyConfig{DefaultEgress: "deny"},
	}, EngineOptions{SkipQemuLink: true})
	if err != nil {
		t.Fatalf("StartEngine DNS close: %v", err)
	}
	gsDNS, cleanupDNS := buildMockGuestStack(t, engDNS.ChEP)
	defer cleanupDNS()

	cDNS, err := gonet.DialTCP(gsDNS, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{10, 0, 2, 3}), Port: 53}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("dial TCP DNS: %v", err)
	}
	defer cDNS.Close()
	// Give the TCP DNS handler a moment to accept and register the connection.
	time.Sleep(50 * time.Millisecond)
	engDNS.Close()
	_ = cDNS.SetReadDeadline(time.Now().Add(1 * time.Second))
	var dnsBuf [1]byte
	if _, rerr := cDNS.Read(dnsBuf[:]); rerr == nil {
		t.Fatal("expected active TCP DNS connection to close on Engine.Close()")
	} else if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
		t.Fatalf("expected immediate close of active TCP DNS connection on Close(), got timeout: %v", rerr)
	}

	// 6. Unix socket GuestForward ("unix:<path>", HostPort: 0) relays guest TCP to host Unix socket.
	if runtime.GOOS != "windows" {
		sockPath := filepath.Join(t.TempDir(), "smb.sock")
		uLn, err := net.Listen("unix", sockPath)
		if err != nil {
			t.Fatalf("listen unix guest-forward target: %v", err)
		}
		defer uLn.Close()
		go func() {
			for {
				c, err := uLn.Accept()
				if err != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					buf := make([]byte, 32)
					n, err := conn.Read(buf)
					if err == nil {
						_, _ = conn.Write([]byte("unix:" + string(buf[:n])))
					}
				}(c)
			}
		}()

		engUnixFwd, err := StartEngine(Config{
			ControlListen: "tcp:127.0.0.1:0",
			ControlToken:  "r4-unixfwd-token",
			Policy:        PolicyConfig{DefaultEgress: "deny"},
			GuestForwards: []GuestForward{{
				GuestIP:   "10.0.2.4",
				GuestPort: 445,
				HostAddr:  "unix:" + sockPath,
				HostPort:  0,
			}},
		}, EngineOptions{SkipQemuLink: true})
		if err != nil {
			t.Fatalf("StartEngine unix GuestForward: %v", err)
		}
		defer engUnixFwd.Close()

		gsUF, cleanupUF := buildMockGuestStack(t, engUnixFwd.ChEP)
		defer cleanupUF()

		cUF, err := gonet.DialTCP(gsUF, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{10, 0, 2, 4}), Port: 445}, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatalf("dial unix GuestForward: %v", err)
		}
		_ = cUF.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.WriteString(cUF, "hello")
		ufOut, _ := io.ReadAll(cUF)
		_ = cUF.Close()
		if string(ufOut) != "unix:hello" {
			t.Fatalf("expected unix GuestForward echo 'unix:hello', got %q", string(ufOut))
		}
	}
}

func TestRound5EgressPrecedenceHTTPDrainMixedRuleAndControlAPI(t *testing.T) {
	// 1. Findings #1 & #4:
	// (a) When a domain deny precedes a CIDR allow, synthetic-IP TCP/80, TCP/443, and
	// UDP/443 MUST NOT bypass L7 inspection (same ordering as direct literal IPs).
	httpEchoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen http upstream: %v", err)
	}
	defer httpEchoLn.Close()
	go func() {
		for {
			c, err := httpEchoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				body := "host=" + req.Host
				_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
			}(c)
		}
	}()

	rawEchoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen raw echo: %v", err)
	}
	defer rawEchoLn.Close()
	go func() {
		for {
			c, err := rawEchoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	udpEchoConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp echo: %v", err)
	}
	defer udpEchoConn.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := udpEchoConn.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = udpEchoConn.WriteTo(append([]byte("udp:"), buf[:n]...), addr)
		}
	}()

	inspectTrue := true
	engOrd, err := StartEngine(Config{
		ControlListen: "tcp:127.0.0.1:0",
		ControlToken:  "r5-ord-token",
		Policy: PolicyConfig{
			DefaultEgress: "deny",
			InspectSNI:    &inspectTrue,
			Generation:    1,
			Egress: []EgressRule{
				{Action: "deny", Domains: []string{"evil.example"}, Ports: []int{80, 443}},
				{Action: "allow", CIDRs: []string{"93.184.216.34/32"}, Ports: []int{80, 443}},
				{Action: "allow", Domains: []string{"good.example"}, Ports: []int{80, 443}},
			},
		},
	}, EngineOptions{
		SkipQemuLink: true,
		Resolver: &stubResolver{records: map[string][]net.IP{
			"good.example": {net.ParseIP("93.184.216.34")},
		}},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			var d net.Dialer
			if strings.HasPrefix(network, "udp") {
				return d.DialContext(ctx, network, udpEchoConn.LocalAddr().String())
			}
			_, portStr, _ := net.SplitHostPort(addr)
			if portStr == "80" {
				return d.DialContext(ctx, network, httpEchoLn.Addr().String())
			}
			return d.DialContext(ctx, network, rawEchoLn.Addr().String())
		},
	})
	if err != nil {
		t.Fatalf("StartEngine ord: %v", err)
	}
	defer engOrd.Close()

	gsOrd, cleanupOrd := buildMockGuestStack(t, engOrd.ChEP)
	defer cleanupOrd()

	rcode, ips := queryGuestDNS(t, gsOrd, "good.example", dnsmessage.TypeA)
	if rcode != dnsmessage.RCodeSuccess || len(ips) != 1 {
		t.Fatalf("DNS good.example: %v", rcode)
	}
	fakeIP := tcpip.AddrFrom4(ips[0].As4())

	// TCP/80 with spoofed Host: evil.example must be blocked despite later CIDR allow.
	cEvil80, err := gonet.DialTCP(gsOrd, tcpip.FullAddress{NIC: 1, Addr: fakeIP, Port: 80}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("dial fake:80 evil: %v", err)
	}
	_ = cEvil80.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(cEvil80, "GET / HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n")
	outEvil80, _ := io.ReadAll(cEvil80)
	_ = cEvil80.Close()
	if len(outEvil80) != 0 {
		t.Fatalf("expected Host: evil.example on synthetic IP to fail closed under preceding domain deny, got %q", string(outEvil80))
	}

	// TCP/80 with allowed Host: good.example succeeds.
	cGood80, err := gonet.DialTCP(gsOrd, tcpip.FullAddress{NIC: 1, Addr: fakeIP, Port: 80}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("dial fake:80 good: %v", err)
	}
	_ = cGood80.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(cGood80, "GET / HTTP/1.1\r\nHost: good.example\r\nConnection: close\r\n\r\n")
	outGood80, _ := io.ReadAll(cGood80)
	_ = cGood80.Close()
	if !strings.Contains(string(outGood80), "host=good.example") {
		t.Fatalf("expected Host: good.example to succeed, got %q", string(outGood80))
	}

	// TCP/443 with SNI evil.example must be blocked despite later CIDR allow.
	cEvil443, err := gonet.DialTCP(gsOrd, tcpip.FullAddress{NIC: 1, Addr: fakeIP, Port: 443}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("dial fake:443 evil: %v", err)
	}
	_ = cEvil443.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = cEvil443.Write(buildRawClientHelloRecord(buildSNIExt("evil.example"), -1, nil))
	outEvil443, _ := io.ReadAll(cEvil443)
	_ = cEvil443.Close()
	if len(outEvil443) != 0 {
		t.Fatalf("expected SNI evil.example on synthetic IP to fail closed under preceding domain deny, got %d bytes", len(outEvil443))
	}

	// UDP/443 on synthetic IP must be blocked under preceding domain deny (no QUIC bypass).
	uBlocked, err := gonet.DialUDP(gsOrd, nil, &tcpip.FullAddress{NIC: 1, Addr: fakeIP, Port: 443}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("dial udp/443 blocked: %v", err)
	}
	_, _ = uBlocked.Write([]byte("quic?"))
	_ = uBlocked.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	uBuf := make([]byte, 64)
	if n, rerr := uBlocked.Read(uBuf); rerr == nil && n > 0 {
		t.Fatalf("expected UDP/443 on synthetic IP to be blocked under preceding domain deny, got %q", string(uBuf[:n]))
	}
	_ = uBlocked.Close()

	// (b) Finding #4 + active-flow revocation (#1):
	// Update policy to a single mixed domain+CIDR allow rule (generation 2):
	// non-TLS TCP/443 AND UDP/443 to synthetic IP MUST succeed without ClientHello.
	putPolicy := func(t *testing.T, tok, addr string, cfg PolicyConfig) int {
		t.Helper()
		b, _ := json.Marshal(cfg)
		req, _ := http.NewRequest(http.MethodPut, "http://"+addr+"/policy", bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("PUT /policy: %v", err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if code := putPolicy(t, "r5-ord-token", engOrd.Control.Addr(), PolicyConfig{
		DefaultEgress: "deny",
		InspectSNI:    &inspectTrue,
		Generation:    2,
		Egress: []EgressRule{{
			Action:  "allow",
			Domains: []string{"good.example"},
			CIDRs:   []string{"93.184.216.34/32"},
			Ports:   []int{443},
		}},
	}); code != http.StatusOK {
		t.Fatalf("PUT mixed policy status = %d, want 200", code)
	}

	// UDP/443 to synthetic IP now succeeds under the mixed domain+CIDR rule!
	uMixed, err := gonet.DialUDP(gsOrd, nil, &tcpip.FullAddress{NIC: 1, Addr: fakeIP, Port: 443}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("dial udp/443 mixed: %v", err)
	}
	_, _ = uMixed.Write([]byte("hi"))
	_ = uMixed.SetReadDeadline(time.Now().Add(2 * time.Second))
	nMixed, err := uMixed.Read(uBuf)
	_ = uMixed.Close()
	if err != nil || string(uBuf[:nMixed]) != "udp:hi" {
		t.Fatalf("expected mixed domain+CIDR UDP/443 to succeed, got %q err=%v", string(uBuf[:nMixed]), err)
	}

	// Non-TLS TCP/443 on synthetic IP succeeds under mixed rule, and is REVOKED once
	// a preceding domain deny is prepended in generation 3.
	cMixedTCP, err := gonet.DialTCP(gsOrd, tcpip.FullAddress{NIC: 1, Addr: fakeIP, Port: 443}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("dial tcp/443 mixed: %v", err)
	}
	defer cMixedTCP.Close()
	_ = cMixedTCP.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := cMixedTCP.Write([]byte("raw443")); err != nil {
		t.Fatalf("write raw443: %v", err)
	}
	rb6 := make([]byte, 6)
	if _, err := io.ReadFull(cMixedTCP, rb6); err != nil || string(rb6) != "raw443" {
		t.Fatalf("expected non-TLS raw echo under mixed rule, got %q err=%v", string(rb6), err)
	}

	// Prepend domain deny (generation 3) -> active uninspected TCP/443 flow MUST be revoked!
	if code := putPolicy(t, "r5-ord-token", engOrd.Control.Addr(), PolicyConfig{
		DefaultEgress: "deny",
		InspectSNI:    &inspectTrue,
		Generation:    3,
		Egress: []EgressRule{
			{Action: "deny", Domains: []string{"evil.example"}, Ports: []int{443}},
			{Action: "allow", Domains: []string{"good.example"}, CIDRs: []string{"93.184.216.34/32"}, Ports: []int{443}},
		},
	}); code != http.StatusOK {
		t.Fatalf("PUT gen 3 status = %d, want 200", code)
	}
	_ = cMixedTCP.SetReadDeadline(time.Now().Add(2 * time.Second))
	var oneByte [1]byte
	if _, rerr := cMixedTCP.Read(oneByte[:]); rerr == nil {
		t.Fatal("expected uninspected synthetic-IP TCP/443 flow to be revoked when domain deny precedes CIDR allow")
	} else if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
		t.Fatalf("expected immediate revocation of uninspected TCP/443 flow, got timeout: %v", rerr)
	}

	// 2. Finding #5: Control API GET /policy reports committed generation and rejects stale PUT with 409.
	if code := putPolicy(t, "r5-ord-token", engOrd.Control.Addr(), PolicyConfig{
		DefaultEgress: "allow",
		Generation:    2,
	}); code != http.StatusConflict {
		t.Fatalf("stale PUT /policy gen 2 status = %d, want 409", code)
	}
	getReq, _ := http.NewRequest(http.MethodGet, "http://"+engOrd.Control.Addr()+"/policy", nil)
	getReq.Header.Set("Authorization", "Bearer r5-ord-token")
	getResp, err := http.DefaultClient.Do(getReq)
	if err != nil || getResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /policy: %v %v", getResp, err)
	}
	var genBody struct {
		Generation uint64 `json:"generation"`
	}
	if err := json.NewDecoder(getResp.Body).Decode(&genBody); err != nil {
		t.Fatalf("decode GET /policy: %v", err)
	}
	_ = getResp.Body.Close()
	if genBody.Generation != 3 {
		t.Fatalf("GET /policy generation = %d, want 3", genBody.Generation)
	}

	// 3. Finding #3: Abandoned streaming HTTP response closes upstream immediately without
	// draining and releases the TCP flow slot (MaxTCPFlows=1).
	stallLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen stall server: %v", err)
	}
	defer stallLn.Close()
	upstreamClosed := make(chan struct{}, 1)
	var reqNum atomic.Int32
	go func() {
		for {
			c, err := stallLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				if reqNum.Add(1) == 1 || req.URL.Path == "/stall" {
					// Advertise a huge Content-Length and stream chunks continuously until
					// peer closes; if proxy tries to drain on Body.Close, it would hang.
					_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 10000000\r\n\r\n")
					chunk := bytes.Repeat([]byte("A"), 32*1024)
					for {
						if _, werr := conn.Write(chunk); werr != nil {
							select {
							case upstreamClosed <- struct{}{}:
							default:
							}
							return
						}
						time.Sleep(10 * time.Millisecond)
					}
				}
				_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
			}(c)
		}
	}()

	engDrain, err := StartEngine(Config{
		ControlListen: "tcp:127.0.0.1:0",
		ControlToken:  "r5-drain-token",
		Policy: PolicyConfig{
			DefaultEgress: "deny",
			InspectSNI:    &inspectTrue,
			Egress:        []EgressRule{{Action: "allow", Domains: []string{"stream.example"}, Ports: []int{80}}},
		},
	}, EngineOptions{
		SkipQemuLink: true,
		Resolver: &stubResolver{records: map[string][]net.IP{
			"stream.example": {net.ParseIP("93.184.216.34")},
		}},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, stallLn.Addr().String())
		},
	})
	if err != nil {
		t.Fatalf("StartEngine drain: %v", err)
	}
	defer engDrain.Close()
	engDrain.Egress.tcpSem = make(chan struct{}, 1)

	gsDrain, cleanupDrain := buildMockGuestStack(t, engDrain.ChEP)
	defer cleanupDrain()

	rcD, ipsD := queryGuestDNS(t, gsDrain, "stream.example", dnsmessage.TypeA)
	if rcD != dnsmessage.RCodeSuccess || len(ipsD) != 1 {
		t.Fatalf("DNS stream.example: %v", rcD)
	}
	streamAddr := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(ipsD[0].As4()), Port: 80}

	cAbandon, err := gonet.DialTCP(gsDrain, streamAddr, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("dial stream.example /stall: %v", err)
	}
	_, _ = io.WriteString(cAbandon, "GET /stall HTTP/1.1\r\nHost: stream.example\r\n\r\n")
	// Read just enough to confirm headers started arriving, then abruptly close guest conn.
	_ = cAbandon.SetReadDeadline(time.Now().Add(2 * time.Second))
	headBuf := make([]byte, 32)
	if _, err := io.ReadFull(cAbandon, headBuf); err != nil {
		t.Fatalf("read initial stall bytes: %v", err)
	}
	_ = cAbandon.Close()

	select {
	case <-upstreamClosed:
	case <-time.After(2 * time.Second):
		t.Fatal("upstream connection was not closed promptly after guest abandoned HTTP response")
	}

	// Single TCP flow slot (MaxTCPFlows=1) must now be free for a follow-up request.
	var secondOK bool
	deadlineSlot := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadlineSlot) {
		cNext, dialErr := gonet.DialTCP(gsDrain, streamAddr, ipv4.ProtocolNumber)
		if dialErr != nil {
			time.Sleep(25 * time.Millisecond)
			continue
		}
		_ = cNext.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.WriteString(cNext, "GET /ok HTTP/1.1\r\nHost: stream.example\r\nConnection: close\r\n\r\n")
		outNext, _ := io.ReadAll(cNext)
		_ = cNext.Close()
		if strings.Contains(string(outNext), "\r\n\r\nok") {
			secondOK = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !secondOK {
		t.Fatal("TCP flow slot was not released after abandoned HTTP response")
	}

	// 4. Finding #2: QemuDeferPeerAuth defers Accept until PUT /qemu-peer (write-once).
	qemuSpec := "tcp:127.0.0.1:0"
	if runtime.GOOS != "windows" {
		shortDir, err := os.MkdirTemp("/tmp", "qs-r5-")
		if err != nil {
			t.Fatalf("MkdirTemp: %v", err)
		}
		defer os.RemoveAll(shortDir)
		qemuSpec = "unix:" + filepath.Join(shortDir, "d.sock")
	}
	engDefer, err := StartEngine(Config{
		QemuListen:        qemuSpec,
		QemuDeferPeerAuth: true,
		ControlListen:     "tcp:127.0.0.1:0",
		ControlToken:      "r5-peer-token",
		Policy:            PolicyConfig{DefaultEgress: "deny"},
	}, EngineOptions{})
	if err != nil {
		t.Fatalf("StartEngine defer peer auth: %v", err)
	}
	defer engDefer.Close()

	authPeer := func(pid int) int {
		b, _ := json.Marshal(map[string]int{"pid": pid})
		req, _ := http.NewRequest(http.MethodPut, "http://"+engDefer.Control.Addr()+"/qemu-peer", bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer r5-peer-token")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("PUT /qemu-peer: %v", err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if code := authPeer(0); code != http.StatusBadRequest {
		t.Fatalf("PUT /qemu-peer pid=0 status = %d, want 400", code)
	}
	if code := authPeer(os.Getpid()); code != http.StatusOK {
		t.Fatalf("PUT /qemu-peer pid=self status = %d, want 200", code)
	}
	if code := authPeer(os.Getpid()); code != http.StatusConflict {
		t.Fatalf("second PUT /qemu-peer status = %d, want 409", code)
	}
}

func TestRound6HTTPInvalidStatusStallTimeoutAndIngressGenFencing(t *testing.T) {
	// 1. Upstream returning invalid HTTP status < 100 (e.g. 099) must fail closed
	// immediately instead of deadlocking the interim-response loop.
	// 2. Upstream stalling mid-body after headers triggers ResponseBodyIdleTimeout
	// even if the guest half-closed (FIN), releasing the single TCP flow slot.
	// 3. Fast guest TCP reset (RST) while origin stalls mid-body cancels upstream
	// immediately without waiting for a multi-second ResponseBodyIdleTimeout.
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen round6 upstream: %v", err)
	}
	defer upLn.Close()

	stallClosed := make(chan struct{}, 4)
	go func() {
		for {
			c, err := upLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				switch req.URL.Path {
				case "/status-099":
					_, _ = io.WriteString(conn, "HTTP/1.1 099 Bogus\r\nContent-Length: 0\r\n\r\n")
					time.Sleep(1 * time.Second)
				case "/stall-body":
					// Send headers + 4 bytes of a 1000-byte body, then stall forever until peer closes.
					_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\npart")
					var sink [1]byte
					_, _ = conn.Read(sink[:])
					select {
					case stallClosed <- struct{}{}:
					default:
					}
				default:
					_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
				}
			}(c)
		}
	}()

	inspectTrue := true
	eng, err := StartEngine(Config{
		ControlListen: "tcp:127.0.0.1:0",
		ControlToken:  "r6-token",
		Policy: PolicyConfig{
			DefaultEgress: "deny",
			InspectSNI:    &inspectTrue,
			Generation:    2,
			Egress:        []EgressRule{{Action: "allow", Domains: []string{"r6.example"}, Ports: []int{80}}},
		},
	}, EngineOptions{
		SkipQemuLink:            true,
		ResponseBodyIdleTimeout: 180 * time.Millisecond,
		Resolver: &stubResolver{records: map[string][]net.IP{
			"r6.example": {net.ParseIP("93.184.216.34")},
		}},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, upLn.Addr().String())
		},
	})
	if err != nil {
		t.Fatalf("StartEngine round6: %v", err)
	}
	defer eng.Close()
	eng.Egress.tcpSem = make(chan struct{}, 1)

	gs, cleanup := buildMockGuestStack(t, eng.ChEP)
	defer cleanup()

	rc, ips := queryGuestDNS(t, gs, "r6.example", dnsmessage.TypeA)
	if rc != dnsmessage.RCodeSuccess || len(ips) != 1 {
		t.Fatalf("DNS r6.example: %v", rc)
	}
	addr80 := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(ips[0].As4()), Port: 80}

	// (a) Invalid status 099 closes cleanly without hanging.
	c099, err := gonet.DialTCP(gs, addr80, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("dial /status-099: %v", err)
	}
	_ = c099.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(c099, "GET /status-099 HTTP/1.1\r\nHost: r6.example\r\n\r\n")
	start099 := time.Now()
	out099, _ := io.ReadAll(c099)
	_ = c099.Close()
	if len(out099) != 0 {
		t.Fatalf("expected invalid 099 status to fail closed, got %q", string(out099))
	}
	if elapsed := time.Since(start099); elapsed > 800*time.Millisecond {
		t.Fatalf("invalid 099 status took too long (%v); possible interim loop hang", elapsed)
	}

	// (b) Stalled origin mid-body triggers ResponseBodyIdleTimeout even when guest
	// closed cleanly (FIN), closing upstream and freeing the single TCP flow slot.
	cStall, err := gonet.DialTCP(gs, addr80, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("dial /stall-body: %v", err)
	}
	_ = cStall.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(cStall, "GET /stall-body HTTP/1.1\r\nHost: r6.example\r\n\r\n")
	buf := make([]byte, 32)
	if _, err := io.ReadFull(cStall, buf); err != nil {
		t.Fatalf("read initial /stall-body headers: %v", err)
	}
	_ = cStall.Close()

	select {
	case <-stallClosed:
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("stalled origin mid-body was not closed by ResponseBodyIdleTimeout")
	}

	// Single TCP flow slot must now be free for a follow-up request.
	var okAfterStall bool
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
		cNext, dialErr := gonet.DialTCP(gs, addr80, ipv4.ProtocolNumber)
		if dialErr != nil {
			time.Sleep(25 * time.Millisecond)
			continue
		}
		_ = cNext.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.WriteString(cNext, "GET /ok HTTP/1.1\r\nHost: r6.example\r\nConnection: close\r\n\r\n")
		out, _ := io.ReadAll(cNext)
		_ = cNext.Close()
		if strings.Contains(string(out), "\r\n\r\nok") {
			okAfterStall = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !okAfterStall {
		t.Fatal("TCP flow slot was not released after ResponseBodyIdleTimeout")
	}

	// (c) Policy-generation fencing on POST /ingress and DELETE /ingress/{id}:
	// engine is at generation 2.
	postIngress := func(spec IngressSpec) int {
		b, _ := json.Marshal(spec)
		req, _ := http.NewRequest(http.MethodPost, "http://"+eng.Control.Addr()+"/ingress", bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer r6-token")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST /ingress: %v", err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	deleteIngress := func(id string, gen uint64) int {
		u := fmt.Sprintf("http://%s/ingress/%s?policy_generation=%d", eng.Control.Addr(), id, gen)
		req, _ := http.NewRequest(http.MethodDelete, u, nil)
		req.Header.Set("Authorization", "Bearer r6-token")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("DELETE /ingress: %v", err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	// Stale generation 1 -> 409 Conflict.
	if code := postIngress(IngressSpec{
		ID:               "fenced",
		GuestPort:        8000,
		HostPort:         0,
		HostAddr:         "127.0.0.1",
		PolicyGeneration: 1,
	}); code != http.StatusConflict {
		t.Fatalf("POST /ingress stale gen 1 status = %d, want 409", code)
	}
	// Matching generation 2 -> 201 Created.
	if code := postIngress(IngressSpec{
		ID:               "fenced",
		GuestPort:        8000,
		HostPort:         0,
		HostAddr:         "127.0.0.1",
		PolicyGeneration: 2,
	}); code != http.StatusCreated {
		t.Fatalf("POST /ingress matching gen 2 status = %d, want 201", code)
	}
	// Stale DELETE gen 1 -> 409 Conflict (rule remains present).
	if code := deleteIngress("fenced", 1); code != http.StatusConflict {
		t.Fatalf("DELETE /ingress stale gen 1 status = %d, want 409", code)
	}
	// Matching DELETE gen 2 -> 200 OK.
	if code := deleteIngress("fenced", 2); code != http.StatusOK {
		t.Fatalf("DELETE /ingress matching gen 2 status = %d, want 200", code)
	}
}

type stubExtendedResolver struct {
	stubResolver
	txt   map[string][]string
	mx    map[string][]*net.MX
	srv   map[string][]*net.SRV
	ns    map[string][]*net.NS
	cname map[string]string
	ptr   map[string][]string
}

func (r *stubExtendedResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	if vals, ok := r.txt[normalizeDomain(name)]; ok {
		return vals, nil
	}
	return nil, &net.DNSError{Name: name, IsNotFound: true}
}

func (r *stubExtendedResolver) LookupMX(_ context.Context, name string) ([]*net.MX, error) {
	if vals, ok := r.mx[normalizeDomain(name)]; ok {
		return vals, nil
	}
	return nil, &net.DNSError{Name: name, IsNotFound: true}
}

func (r *stubExtendedResolver) LookupSRV(_ context.Context, _, _, name string) (string, []*net.SRV, error) {
	if vals, ok := r.srv[normalizeDomain(name)]; ok {
		return name, vals, nil
	}
	return "", nil, &net.DNSError{Name: name, IsNotFound: true}
}

func (r *stubExtendedResolver) LookupNS(_ context.Context, name string) ([]*net.NS, error) {
	if vals, ok := r.ns[normalizeDomain(name)]; ok {
		return vals, nil
	}
	return nil, &net.DNSError{Name: name, IsNotFound: true}
}

func (r *stubExtendedResolver) LookupCNAME(_ context.Context, host string) (string, error) {
	if val, ok := r.cname[normalizeDomain(host)]; ok {
		return val, nil
	}
	return "", &net.DNSError{Name: host, IsNotFound: true}
}

func (r *stubExtendedResolver) LookupAddr(_ context.Context, addr string) ([]string, error) {
	if vals, ok := r.ptr[addr]; ok {
		return vals, nil
	}
	return nil, &net.DNSError{Name: addr, IsNotFound: true}
}

func queryGuestDNSRaw(t *testing.T, gs *stack.Stack, domain string, qtype dnsmessage.Type, useTCP bool) dnsmessage.Message {
	t.Helper()
	name, err := dnsmessage.NewName(toFQDN(domain))
	if err != nil {
		t.Fatalf("NewName(%q): %v", domain, err)
	}
	qBytes, err := (&dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 0x4242, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: name, Type: qtype, Class: dnsmessage.ClassINET}},
	}).Pack()
	if err != nil {
		t.Fatalf("Pack DNS query: %v", err)
	}
	dnsAddr := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{10, 0, 2, 3}), Port: 53}
	var respBytes []byte
	if useTCP {
		c, err := gonet.DialTCP(gs, dnsAddr, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatalf("dial TCP DNS: %v", err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		lenBuf := []byte{byte(len(qBytes) >> 8), byte(len(qBytes))}
		if _, err := c.Write(append(lenBuf, qBytes...)); err != nil {
			t.Fatalf("write TCP DNS query: %v", err)
		}
		var rLen [2]byte
		if _, err := io.ReadFull(c, rLen[:]); err != nil {
			t.Fatalf("read TCP DNS len: %v", err)
		}
		respBytes = make([]byte, int(rLen[0])<<8|int(rLen[1]))
		if _, err := io.ReadFull(c, respBytes); err != nil {
			t.Fatalf("read TCP DNS body: %v", err)
		}
	} else {
		u, err := gonet.DialUDP(gs, nil, &dnsAddr, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatalf("dial UDP DNS: %v", err)
		}
		defer u.Close()
		_ = u.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := u.Write(qBytes); err != nil {
			t.Fatalf("write UDP DNS query: %v", err)
		}
		buf := make([]byte, 2048)
		n, err := u.Read(buf)
		if err != nil {
			t.Fatalf("read UDP DNS resp: %v", err)
		}
		respBytes = buf[:n]
	}
	var msg dnsmessage.Message
	if err := msg.Unpack(respBytes); err != nil {
		t.Fatalf("Unpack DNS resp: %v", err)
	}
	return msg
}

func TestRound7GuestSubnetUploadIdleAndExtendedDNS(t *testing.T) {
	// 1. Virtual guest subnet (10.0.2.0/24) fails closed for TCP and UDP even under
	// NetworkPolicy.FULL (default_egress=allow, block_private=false, inspect_sni=false),
	// while registered guest_forwards (10.0.2.100:445) still succeed.
	fwdLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen guest fwd: %v", err)
	}
	defer fwdLn.Close()
	go func() {
		for {
			c, err := fwdLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.WriteString(conn, "fwd-ok")
			}(c)
		}
	}()
	fwdPort := fwdLn.Addr().(*net.TCPAddr).Port

	var leakedDialCount atomic.Int32
	falseBool := false
	extRes := &stubExtendedResolver{
		stubResolver: stubResolver{records: map[string][]net.IP{
			"service.example": {net.ParseIP("93.184.216.34")},
		}},
		srv: map[string][]*net.SRV{
			"_mongodb._tcp.cluster.example": {{Target: "shard0.cluster.example.", Port: 27017, Priority: 0, Weight: 1}},
		},
		txt: map[string][]string{
			"cluster.example": {"authSource=admin&replicaSet=rs0"},
			"big.example":     {strings.Repeat("x", 600)},
		},
		mx: map[string][]*net.MX{
			"mail.example": {{Host: "mx1.mail.example.", Pref: 10}},
		},
		ns: map[string][]*net.NS{
			"zone.example": {{Host: "ns1.zone.example."}},
		},
		cname: map[string]string{
			"alias.example": "canonical.example.",
		},
		ptr: map[string][]string{
			"93.184.216.34": {"example.com."},
		},
	}

	engFull, err := StartEngine(Config{
		ControlListen: "tcp:127.0.0.1:0",
		ControlToken:  "r7-full-token",
		Policy: PolicyConfig{
			DefaultEgress: "allow",
			BlockPrivate:  &falseBool,
			InspectSNI:    &falseBool,
			Egress: []EgressRule{
				{Action: "deny", Domains: []string{"blocked.example"}},
			},
		},
		GuestForwards: []GuestForward{{
			GuestIP:   "10.0.2.100",
			GuestPort: 445,
			HostAddr:  "127.0.0.1",
			HostPort:  uint16(fwdPort),
		}},
	}, EngineOptions{
		SkipQemuLink: true,
		Resolver:     extRes,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr == fwdLn.Addr().String() {
				var d net.Dialer
				return d.DialContext(ctx, network, addr)
			}
			leakedDialCount.Add(1)
			return nil, fmt.Errorf("unexpected dial to %s", addr)
		},
	})
	if err != nil {
		t.Fatalf("StartEngine full: %v", err)
	}
	defer engFull.Close()

	gsFull, cleanupFull := buildMockGuestStack(t, engFull.ChEP)
	defer cleanupFull()

	// TCP to 10.0.2.2:80 must fail closed (RST) without dialing host.
	cGW, dialErr := gonet.DialTCP(gsFull, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{10, 0, 2, 2}), Port: 80}, ipv4.ProtocolNumber)
	if dialErr == nil {
		_ = cGW.SetDeadline(time.Now().Add(500 * time.Millisecond))
		out, _ := io.ReadAll(cGW)
		_ = cGW.Close()
		if len(out) > 0 {
			t.Fatalf("expected 10.0.2.2:80 to fail closed, got %q", string(out))
		}
	}
	// UDP to 10.0.2.2:5353 must also fail closed without dialing host.
	uGW, err := gonet.DialUDP(gsFull, nil, &tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{10, 0, 2, 2}), Port: 5353}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("dial udp 10.0.2.2: %v", err)
	}
	_, _ = uGW.Write([]byte("probe"))
	time.Sleep(80 * time.Millisecond)
	_ = uGW.Close()

	if leaked := leakedDialCount.Load(); leaked != 0 {
		t.Fatalf("guest subnet traffic leaked %d dial(s) to host network", leaked)
	}

	// Registered guest_forward 10.0.2.100:445 still succeeds.
	cFwd, err := gonet.DialTCP(gsFull, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{10, 0, 2, 100}), Port: 445}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("dial registered guest_forward 10.0.2.100:445: %v", err)
	}
	_ = cFwd.SetDeadline(time.Now().Add(2 * time.Second))
	fwdOut, _ := io.ReadAll(cFwd)
	_ = cFwd.Close()
	if string(fwdOut) != "fwd-ok" {
		t.Fatalf("expected guest_forward 'fwd-ok', got %q", string(fwdOut))
	}

	// Audit log must record deny events for 10.0.2.2 (TCP and UDP).
	var sawTCPDeny, sawUDPDeny bool
	for _, ev := range engFull.Policy.Events() {
		if ev.Target == "10.0.2.2" && !ev.Allowed {
			if ev.Protocol == "tcp" {
				sawTCPDeny = true
			}
			if ev.Protocol == "udp" {
				sawUDPDeny = true
			}
		}
	}
	if !sawTCPDeny || !sawUDPDeny {
		t.Fatalf("expected deny audit events for 10.0.2.2 TCP (%v) and UDP (%v)", sawTCPDeny, sawUDPDeny)
	}

	// 2. Non-A DNS records under NetworkPolicy.FULL (unrestricted).
	srvMsg := queryGuestDNSRaw(t, gsFull, "_mongodb._tcp.cluster.example", dnsmessage.TypeSRV, false)
	if srvMsg.RCode != dnsmessage.RCodeSuccess || len(srvMsg.Answers) != 1 {
		t.Fatalf("SRV answer: rcode=%v answers=%d", srvMsg.RCode, len(srvMsg.Answers))
	}
	srvBody, ok := srvMsg.Answers[0].Body.(*dnsmessage.SRVResource)
	if !ok || srvBody.Port != 27017 || srvBody.Target.String() != "shard0.cluster.example." {
		t.Fatalf("unexpected SRV body: %#v", srvMsg.Answers[0].Body)
	}

	txtMsg := queryGuestDNSRaw(t, gsFull, "cluster.example", dnsmessage.TypeTXT, false)
	if txtMsg.RCode != dnsmessage.RCodeSuccess || len(txtMsg.Answers) != 1 {
		t.Fatalf("TXT answer: rcode=%v answers=%d", txtMsg.RCode, len(txtMsg.Answers))
	}
	mxMsg := queryGuestDNSRaw(t, gsFull, "mail.example", dnsmessage.TypeMX, false)
	if mxMsg.RCode != dnsmessage.RCodeSuccess || len(mxMsg.Answers) != 1 {
		t.Fatalf("MX answer: rcode=%v answers=%d", mxMsg.RCode, len(mxMsg.Answers))
	}
	nsMsg := queryGuestDNSRaw(t, gsFull, "zone.example", dnsmessage.TypeNS, false)
	if nsMsg.RCode != dnsmessage.RCodeSuccess || len(nsMsg.Answers) != 1 {
		t.Fatalf("NS answer: rcode=%v answers=%d", nsMsg.RCode, len(nsMsg.Answers))
	}
	cnameMsg := queryGuestDNSRaw(t, gsFull, "alias.example", dnsmessage.TypeCNAME, false)
	if cnameMsg.RCode != dnsmessage.RCodeSuccess || len(cnameMsg.Answers) != 1 {
		t.Fatalf("CNAME answer: rcode=%v answers=%d", cnameMsg.RCode, len(cnameMsg.Answers))
	}
	ptrMsg := queryGuestDNSRaw(t, gsFull, "34.216.184.93.in-addr.arpa", dnsmessage.TypePTR, false)
	if ptrMsg.RCode != dnsmessage.RCodeSuccess || len(ptrMsg.Answers) != 1 {
		t.Fatalf("PTR answer: rcode=%v answers=%d", ptrMsg.RCode, len(ptrMsg.Answers))
	}

	// Oversized TXT over UDP sets TC=1; TCP retry returns the complete split TXT record.
	udpBig := queryGuestDNSRaw(t, gsFull, "big.example", dnsmessage.TypeTXT, false)
	if !udpBig.Truncated {
		t.Fatalf("expected Truncated=true on >512B UDP TXT response")
	}
	tcpBig := queryGuestDNSRaw(t, gsFull, "big.example", dnsmessage.TypeTXT, true)
	if tcpBig.Truncated || len(tcpBig.Answers) != 1 {
		t.Fatalf("expected full TXT answer over TCP, truncated=%v answers=%d", tcpBig.Truncated, len(tcpBig.Answers))
	}
	bigTXT := tcpBig.Answers[0].Body.(*dnsmessage.TXTResource)
	if joined := strings.Join(bigTXT.TXT, ""); len(joined) != 600 {
		t.Fatalf("expected 600B reassembled TXT over TCP, got %dB", len(joined))
	}

	// AAAA still returns empty NOERROR (IPv4-only guest NIC) and explicit deny returns REFUSED.
	aaaaMsg := queryGuestDNSRaw(t, gsFull, "service.example", dnsmessage.TypeAAAA, false)
	if aaaaMsg.RCode != dnsmessage.RCodeSuccess || len(aaaaMsg.Answers) != 0 {
		t.Fatalf("expected empty NOERROR for AAAA, got rcode=%v answers=%d", aaaaMsg.RCode, len(aaaaMsg.Answers))
	}
	deniedSRV := queryGuestDNSRaw(t, gsFull, "blocked.example", dnsmessage.TypeTXT, false)
	if deniedSRV.RCode != dnsmessage.RCodeRefused {
		t.Fatalf("expected REFUSED for denied domain TXT, got %v", deniedSRV.RCode)
	}

	// Switch to restricted policy -> SRV/TXT must again return empty NOERROR (anti-tunneling).
	inspectTrue := true
	if err := engFull.Policy.Update(PolicyConfig{
		DefaultEgress: "deny",
		InspectSNI:    &inspectTrue,
		Egress:        []EgressRule{{Action: "allow", Domains: []string{"*.example"}}},
	}); err != nil {
		t.Fatalf("Policy.Update restricted: %v", err)
	}
	restrictedSRV := queryGuestDNSRaw(t, gsFull, "_mongodb._tcp.cluster.example", dnsmessage.TypeSRV, false)
	if restrictedSRV.RCode != dnsmessage.RCodeSuccess || len(restrictedSRV.Answers) != 0 {
		t.Fatalf("expected empty NOERROR for SRV under restricted policy, got rcode=%v answers=%d", restrictedSRV.RCode, len(restrictedSRV.Answers))
	}

	// 3. Rolling idle timeout on inspected HTTP uploads: stalled upload frees MaxTCPFlows=1
	// promptly while a steady chunked upload spanning > RequestBodyIdleTimeout succeeds.
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upload upstream: %v", err)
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
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				body, err := io.ReadAll(req.Body)
				_ = req.Body.Close()
				if err != nil {
					return
				}
				resp := fmt.Sprintf("len=%d", len(body))
				_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(resp), resp)
			}(c)
		}
	}()

	engUp, err := StartEngine(Config{
		ControlListen: "tcp:127.0.0.1:0",
		ControlToken:  "r7-up-token",
		Policy: PolicyConfig{
			DefaultEgress: "deny",
			InspectSNI:    &inspectTrue,
			Egress:        []EgressRule{{Action: "allow", Domains: []string{"upload.example"}, Ports: []int{80}}},
		},
	}, EngineOptions{
		SkipQemuLink:           true,
		RequestBodyIdleTimeout: 180 * time.Millisecond,
		Resolver: &stubResolver{records: map[string][]net.IP{
			"upload.example": {net.ParseIP("93.184.216.34")},
		}},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, upLn.Addr().String())
		},
	})
	if err != nil {
		t.Fatalf("StartEngine upload: %v", err)
	}
	defer engUp.Close()
	engUp.Egress.tcpSem = make(chan struct{}, 1)

	gsUp, cleanupUp := buildMockGuestStack(t, engUp.ChEP)
	defer cleanupUp()

	rcUp, ipsUp := queryGuestDNS(t, gsUp, "upload.example", dnsmessage.TypeA)
	if rcUp != dnsmessage.RCodeSuccess || len(ipsUp) != 1 {
		t.Fatalf("DNS upload.example: %v", rcUp)
	}
	upFake := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(ipsUp[0].As4()), Port: 80}

	// (a) Stalled upload (sends headers declaring 10000 bytes, sends 4 bytes, then stalls)
	// must be aborted by RequestBodyIdleTimeout and free the single TCP flow slot.
	cStallUp, err := gonet.DialTCP(gsUp, upFake, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("dial stalled upload: %v", err)
	}
	_, _ = io.WriteString(cStallUp, "POST /stall HTTP/1.1\r\nHost: upload.example\r\nContent-Length: 10000\r\n\r\nabcd")
	// Keep cStallUp open without writing any more bytes; proxy must close it on idle timeout.
	_ = cStallUp.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
	var drainBuf [16]byte
	_, stallReadErr := cStallUp.Read(drainBuf[:])
	_ = cStallUp.Close()
	if stallReadErr == nil {
		t.Fatal("expected stalled upload connection to be closed by RequestBodyIdleTimeout")
	}
	if ne, ok := stallReadErr.(net.Error); ok && ne.Timeout() {
		t.Fatalf("stalled upload was not aborted within timeout: %v", stallReadErr)
	}

	// (b) Healthy slow streaming upload (total 300ms > 180ms idle timeout, but active every 50ms)
	// must succeed and confirm the single TCP flow slot was reclaimed.
	var cStream net.Conn
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
		c, derr := gonet.DialTCP(gsUp, upFake, ipv4.ProtocolNumber)
		if derr == nil {
			cStream = c
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if cStream == nil {
		t.Fatal("TCP flow slot was not freed after stalled upload timeout")
	}
	defer cStream.Close()
	_ = cStream.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = io.WriteString(cStream, "POST /stream HTTP/1.1\r\nHost: upload.example\r\nContent-Length: 60\r\nConnection: close\r\n\r\n")
	for i := 0; i < 6; i++ {
		if _, err := io.WriteString(cStream, "0123456789"); err != nil {
			t.Fatalf("write streaming chunk %d: %v", i, err)
		}
		if i < 5 {
			time.Sleep(50 * time.Millisecond)
		}
	}
	streamResp, _ := io.ReadAll(cStream)
	if !strings.Contains(string(streamResp), "len=60") {
		t.Fatalf("expected healthy streaming upload to complete with len=60, got %q", string(streamResp))
	}
}

type dynamicStubResolver struct {
	mu      sync.Mutex
	records map[string][]net.IP
	ptr     map[string][]string
	ptrHits []string
}

func (r *dynamicStubResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	r.mu.Lock()
	ips, ok := r.records[normalizeDomain(host)]
	r.mu.Unlock()
	if !ok {
		return nil, &net.DNSError{Name: host, IsNotFound: true}
	}
	out := make([]net.IPAddr, len(ips))
	for i, ip := range ips {
		out[i] = net.IPAddr{IP: ip}
	}
	return out, nil
}

func (r *dynamicStubResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	return nil, &net.DNSError{Name: name, IsNotFound: true}
}

func (r *dynamicStubResolver) LookupMX(_ context.Context, name string) ([]*net.MX, error) {
	return nil, &net.DNSError{Name: name, IsNotFound: true}
}

func (r *dynamicStubResolver) LookupSRV(_ context.Context, _, _, name string) (string, []*net.SRV, error) {
	return "", nil, &net.DNSError{Name: name, IsNotFound: true}
}

func (r *dynamicStubResolver) LookupNS(_ context.Context, name string) ([]*net.NS, error) {
	return nil, &net.DNSError{Name: name, IsNotFound: true}
}

func (r *dynamicStubResolver) LookupCNAME(_ context.Context, host string) (string, error) {
	return "", &net.DNSError{Name: host, IsNotFound: true}
}

func (r *dynamicStubResolver) LookupAddr(_ context.Context, addr string) ([]string, error) {
	r.mu.Lock()
	r.ptrHits = append(r.ptrHits, addr)
	vals, ok := r.ptr[addr]
	r.mu.Unlock()
	if !ok {
		return nil, &net.DNSError{Name: addr, IsNotFound: true}
	}
	return vals, nil
}

func TestRound8Hardening(t *testing.T) {
	// 1. Active IPv6 NAT64 flows are revoked when block_private is tightened from false -> true,
	//    AND when a previously unavailable NAT64 prefix is learned later.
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

	nat64Resolver := &dynamicStubResolver{
		records: map[string][]net.IP{
			"nat64-local.example": {net.ParseIP("2001:4860:64::a00:1")}, // embeds RFC 1918 10.0.0.1 under non-private /96
			"trigger.example":     {net.ParseIP("2001:4860:64::5db8:d822")},
		},
	}
	if IsPrivateAddr(netip.MustParseAddr("2001:4860:64::a00:1")) {
		t.Fatal("test fixture IPv6 address must not be classified private before NAT64 discovery")
	}
	bpFalse := false
	engNAT, err := StartEngine(Config{
		ControlListen: "tcp:127.0.0.1:0",
		ControlToken:  "r8-nat64-token",
		Policy: PolicyConfig{
			DefaultEgress: "allow",
			BlockPrivate:  &bpFalse,
		},
	}, EngineOptions{
		SkipQemuLink: true,
		Resolver:     nat64Resolver,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, echoLn.Addr().String())
		},
	})
	if err != nil {
		t.Fatalf("StartEngine NAT64: %v", err)
	}
	defer engNAT.Close()

	gsNAT, cleanupNAT := buildMockGuestStack(t, engNAT.ChEP)
	defer cleanupNAT()

	// (a) Establish flow while block_private=false; ipv4only.arpa returns RFC 7050 prefix.
	nat64Resolver.mu.Lock()
	nat64Resolver.records["ipv4only.arpa"] = []net.IP{
		net.ParseIP("2001:4860:64::c000:aa"),
		net.ParseIP("2001:4860:64::c000:ab"),
	}
	nat64Resolver.mu.Unlock()

	rcode, ips := queryGuestDNS(t, gsNAT, "nat64-local.example", dnsmessage.TypeA)
	if rcode != dnsmessage.RCodeSuccess || len(ips) != 1 {
		t.Fatalf("DNS nat64-local.example: %v", rcode)
	}
	cNAT, err := gonet.DialTCP(gsNAT, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(ips[0].As4()), Port: 9000}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("dial nat64-local.example with block_private=false: %v", err)
	}
	defer cNAT.Close()
	_ = cNAT.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(cNAT, "ping"); err != nil {
		t.Fatalf("write ping: %v", err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(cNAT, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("expected ping echo before tightening, got %q err=%v", string(buf), err)
	}

	// Tighten block_private=true: RevokeDisallowed must probe ipv4only.arpa and terminate cNAT.
	bpTrue := true
	tightBody, _ := json.Marshal(PolicyConfig{DefaultEgress: "allow", BlockPrivate: &bpTrue})
	reqTight, _ := http.NewRequest(http.MethodPut, "http://"+engNAT.Control.Addr()+"/policy", bytes.NewReader(tightBody))
	reqTight.Header.Set("Authorization", "Bearer r8-nat64-token")
	respTight, err := http.DefaultClient.Do(reqTight)
	if err != nil || respTight.StatusCode != http.StatusOK {
		t.Fatalf("PUT /policy tighten block_private: %v %v", respTight, err)
	}
	_ = respTight.Body.Close()

	_ = cNAT.SetReadDeadline(time.Now().Add(2 * time.Second))
	var one [1]byte
	if _, rerr := cNAT.Read(one[:]); rerr == nil {
		t.Fatal("expected active NAT64 IPv6 flow to be revoked after block_private=true")
	}

	// (b) When ipv4only.arpa fails initially so a NAT64-synthesized private flow slips in under
	//     block_private=true, learning the NAT64 prefix on a subsequent probe revokes the flow.
	nat64Resolver2 := &dynamicStubResolver{
		records: map[string][]net.IP{
			"nat64-late.example": {net.ParseIP("2001:4860:99::a00:1")},
			"trigger.example":    {net.ParseIP("2001:4860:99::5db8:d822")},
		},
	}
	engNAT2, err := StartEngine(Config{
		ControlListen: "tcp:127.0.0.1:0",
		ControlToken:  "r8-nat64-late-token",
		Policy: PolicyConfig{
			DefaultEgress: "allow",
			BlockPrivate:  &bpTrue,
		},
	}, EngineOptions{
		SkipQemuLink: true,
		Resolver:     nat64Resolver2,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, echoLn.Addr().String())
		},
	})
	if err != nil {
		t.Fatalf("StartEngine NAT64 late: %v", err)
	}
	defer engNAT2.Close()

	gsNAT2, cleanupNAT2 := buildMockGuestStack(t, engNAT2.ChEP)
	defer cleanupNAT2()

	rcode2, ips2 := queryGuestDNS(t, gsNAT2, "nat64-late.example", dnsmessage.TypeA)
	if rcode2 != dnsmessage.RCodeSuccess || len(ips2) != 1 {
		t.Fatalf("DNS nat64-late.example: %v", rcode2)
	}
	cLate, err := gonet.DialTCP(gsNAT2, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(ips2[0].As4()), Port: 9000}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("dial nat64-late.example before prefix learned: %v", err)
	}
	defer cLate.Close()
	_ = cLate.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(cLate, "hi")
	buf2 := make([]byte, 2)
	if _, err := io.ReadFull(cLate, buf2); err != nil || string(buf2) != "hi" {
		t.Fatalf("expected initial hi echo, got %q err=%v", string(buf2), err)
	}

	// Now make ipv4only.arpa succeed and expire the cached negative probe TTL.
	nat64Resolver2.mu.Lock()
	nat64Resolver2.records["ipv4only.arpa"] = []net.IP{
		net.ParseIP("2001:4860:99::c000:aa"),
		net.ParseIP("2001:4860:99::c000:ab"),
	}
	nat64Resolver2.mu.Unlock()
	engNAT2.Egress.nat64Mu.Lock()
	engNAT2.Egress.nat64LastProbe = time.Time{}
	engNAT2.Egress.nat64Mu.Unlock()

	rcodeT, ipsT := queryGuestDNS(t, gsNAT2, "trigger.example", dnsmessage.TypeA)
	if rcodeT != dnsmessage.RCodeSuccess || len(ipsT) != 1 {
		t.Fatalf("DNS trigger.example: %v", rcodeT)
	}
	cTrig, err := gonet.DialTCP(gsNAT2, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(ipsT[0].As4()), Port: 9000}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("dial trigger.example: %v", err)
	}
	_ = cTrig.Close()

	_ = cLate.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, rerr := cLate.Read(one[:]); rerr == nil {
		t.Fatal("expected active NAT64 flow to be revoked once NAT64 prefix is learned")
	}

	// 2. Uninspected TCP paths (direct IP, domain Fake-IP, and guestForward) dial upstream
	//    BEFORE completing the guest 3-way handshake, returning immediate connect errors (RST).
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen closed port: %v", err)
	}
	closedPort := closedLn.Addr().(*net.TCPAddr).Port
	_ = closedLn.Close()

	engRefuse, err := StartEngine(Config{
		ControlListen: "tcp:127.0.0.1:0",
		ControlToken:  "r8-refuse-token",
		Policy: PolicyConfig{
			DefaultEgress: "allow",
			BlockPrivate:  &bpTrue,
		},
		GuestForwards: []GuestForward{
			{GuestIP: "10.0.2.101", GuestPort: 8080, HostAddr: "127.0.0.1", HostPort: uint16(closedPort)},
		},
	}, EngineOptions{
		SkipQemuLink: true,
		Resolver: &stubResolver{records: map[string][]net.IP{
			"refused.example": {net.ParseIP("93.184.216.34")},
		}},
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			return nil, errors.New("connection refused")
		},
	})
	if err != nil {
		t.Fatalf("StartEngine refuse: %v", err)
	}
	defer engRefuse.Close()

	gsRef, cleanupRef := buildMockGuestStack(t, engRefuse.ChEP)
	defer cleanupRef()

	if c, derr := gonet.DialTCP(gsRef, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{93, 184, 216, 34}), Port: 81}, ipv4.ProtocolNumber); derr == nil {
		_ = c.Close()
		t.Fatal("expected direct TCP dial to refused upstream to fail at connect() with RST")
	}
	rcodeRef, ipsRef := queryGuestDNS(t, gsRef, "refused.example", dnsmessage.TypeA)
	if rcodeRef != dnsmessage.RCodeSuccess || len(ipsRef) != 1 {
		t.Fatalf("DNS refused.example: %v", rcodeRef)
	}
	if c, derr := gonet.DialTCP(gsRef, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(ipsRef[0].As4()), Port: 81}, ipv4.ProtocolNumber); derr == nil {
		_ = c.Close()
		t.Fatal("expected domain TCP dial to refused upstream to fail at connect() with RST")
	}
	if c, derr := gonet.DialTCP(gsRef, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{10, 0, 2, 101}), Port: 8080}, ipv4.ProtocolNumber); derr == nil {
		_ = c.Close()
		t.Fatal("expected guestForward dial to closed host port to fail at connect() with RST")
	}

	// 3. Rolling write deadline on inspected HTTP responses (including 1xx interims) aborts
	//    stalled guest reads and frees the TCP flow slot promptly.
	bigUpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen big HTTP upstream: %v", err)
	}
	defer bigUpLn.Close()
	bigDone := make(chan struct{}, 2)
	go func() {
		for {
			c, err := bigUpLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() {
					_ = conn.Close()
					select {
					case bigDone <- struct{}{}:
					default:
					}
				}()
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				if req.URL.Path == "/stall" {
					// Large body (4 MiB) exceeds gVisor TCP receive window so writing blocks
					// if the guest never reads.
					const total = 4 * 1024 * 1024
					_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", total)
					chunk := bytes.Repeat([]byte("A"), 32*1024)
					for written := 0; written < total; written += len(chunk) {
						if _, werr := conn.Write(chunk); werr != nil {
							return
						}
					}
					return
				}
				_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
			}(c)
		}
	}()

	inspectTrue := true
	engSlowRead, err := StartEngine(Config{
		ControlListen: "tcp:127.0.0.1:0",
		ControlToken:  "r8-slowread-token",
		Policy: PolicyConfig{
			DefaultEgress: "deny",
			InspectSNI:    &inspectTrue,
			Egress:        []EgressRule{{Action: "allow", Domains: []string{"download.example"}, Ports: []int{80}}},
		},
	}, EngineOptions{
		SkipQemuLink:            true,
		ResponseBodyIdleTimeout: 180 * time.Millisecond,
		Resolver: &stubResolver{records: map[string][]net.IP{
			"download.example": {net.ParseIP("93.184.216.34")},
		}},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, bigUpLn.Addr().String())
		},
	})
	if err != nil {
		t.Fatalf("StartEngine slowRead: %v", err)
	}
	defer engSlowRead.Close()
	engSlowRead.Egress.tcpSem = make(chan struct{}, 1)

	gsSR, cleanupSR := buildMockGuestStack(t, engSlowRead.ChEP)
	defer cleanupSR()

	rcodeSR, ipsSR := queryGuestDNS(t, gsSR, "download.example", dnsmessage.TypeA)
	if rcodeSR != dnsmessage.RCodeSuccess || len(ipsSR) != 1 {
		t.Fatalf("DNS download.example: %v", rcodeSR)
	}
	srAddr := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(ipsSR[0].As4()), Port: 80}

	cStallRead, err := gonet.DialTCP(gsSR, srAddr, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("dial stall read: %v", err)
	}
	defer cStallRead.Close()
	_, _ = io.WriteString(cStallRead, "GET /stall HTTP/1.1\r\nHost: download.example\r\nConnection: close\r\n\r\n")
	// Deliberately never read from cStallRead; response write idle timeout must tear down upstream
	// and release the single TCP flow slot.
	select {
	case <-bigDone:
	case <-time.After(3 * time.Second):
		t.Fatal("stalled guest response read did not abort within rolling write idle timeout")
	}

	var cNext net.Conn
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
		c, derr := gonet.DialTCP(gsSR, srAddr, ipv4.ProtocolNumber)
		if derr == nil {
			cNext = c
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if cNext == nil {
		t.Fatal("TCP flow slot was not freed after stalled guest response write timeout")
	}
	defer cNext.Close()
	_ = cNext.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(cNext, "GET /ok HTTP/1.1\r\nHost: download.example\r\nConnection: close\r\n\r\n")
	okResp, _ := io.ReadAll(cNext)
	if !strings.Contains(string(okResp), "ok") {
		t.Fatalf("expected follow-up request after slot reclamation to return ok, got %q", string(okResp))
	}

	// 4. Reverse DNS (PTR) for synthetic 198.18.0.0/15 Fake-IPs resolves from FakeIPPool
	//    (allocated -> PTR domain, unallocated -> NXDOMAIN) without calling host LookupAddr.
	ptrResolver := &dynamicStubResolver{
		records: map[string][]net.IP{
			"fakeptr.example": {net.ParseIP("93.184.216.34")},
		},
		ptr: map[string][]string{
			"93.184.216.34": {"real-host.example."},
		},
	}
	inspectFalse := false
	engPTR, err := StartEngine(Config{
		ControlListen: "tcp:127.0.0.1:0",
		ControlToken:  "r8-ptr-token",
		Policy: PolicyConfig{
			DefaultEgress: "allow",
			BlockPrivate:  &bpFalse,
			InspectSNI:    &inspectFalse,
		},
	}, EngineOptions{
		SkipQemuLink: true,
		Resolver:     ptrResolver,
	})
	if err != nil {
		t.Fatalf("StartEngine PTR: %v", err)
	}
	defer engPTR.Close()

	gsPTR, cleanupPTR := buildMockGuestStack(t, engPTR.ChEP)
	defer cleanupPTR()

	rcodeP, ipsP := queryGuestDNS(t, gsPTR, "fakeptr.example", dnsmessage.TypeA)
	if rcodeP != dnsmessage.RCodeSuccess || len(ipsP) != 1 {
		t.Fatalf("DNS fakeptr.example: %v", rcodeP)
	}
	fakeOctets := ipsP[0].As4()
	allocatedPTRName := fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa", fakeOctets[3], fakeOctets[2], fakeOctets[1], fakeOctets[0])
	ptrResp := queryGuestDNSRaw(t, gsPTR, allocatedPTRName, dnsmessage.TypePTR, false)
	if ptrResp.Header.RCode != dnsmessage.RCodeSuccess || len(ptrResp.Answers) != 1 {
		t.Fatalf("expected Fake-IP PTR answer for %s, got rcode=%v answers=%d", allocatedPTRName, ptrResp.Header.RCode, len(ptrResp.Answers))
	}
	ptrBody, ok := ptrResp.Answers[0].Body.(*dnsmessage.PTRResource)
	if !ok || ptrBody.PTR.String() != "fakeptr.example." {
		t.Fatalf("expected PTR fakeptr.example., got %#v", ptrResp.Answers[0].Body)
	}

	unallocatedPTR := queryGuestDNSRaw(t, gsPTR, "250.250.19.198.in-addr.arpa", dnsmessage.TypePTR, false)
	if unallocatedPTR.Header.RCode != dnsmessage.RCodeNameError {
		t.Fatalf("expected NXDOMAIN for unallocated Fake-IP PTR, got %v", unallocatedPTR.Header.RCode)
	}

	ptrResolver.mu.Lock()
	hitsBeforeReal := len(ptrResolver.ptrHits)
	ptrResolver.mu.Unlock()
	if hitsBeforeReal != 0 {
		t.Fatalf("expected Fake-IP PTR queries not to call host LookupAddr, got %v", ptrResolver.ptrHits)
	}

	realPTR := queryGuestDNSRaw(t, gsPTR, "34.216.184.93.in-addr.arpa", dnsmessage.TypePTR, false)
	if realPTR.Header.RCode != dnsmessage.RCodeSuccess || len(realPTR.Answers) != 1 {
		t.Fatalf("expected ordinary IP PTR to resolve via host resolver, got rcode=%v answers=%d", realPTR.Header.RCode, len(realPTR.Answers))
	}

	// 5. SMB pinhole (10.0.2.100:445) has its own flow semaphore isolated from user
	//    guest_forwards; saturating user guest_forwards records a denied audit event while
	//    SMB continues to work.
	holdLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen hold: %v", err)
	}
	defer holdLn.Close()
	go func() {
		for {
			c, err := holdLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	holdPort := holdLn.Addr().(*net.TCPAddr).Port
	engFwd, err := StartEngine(Config{
		ControlListen:    "tcp:127.0.0.1:0",
		ControlToken:     "r8-fwd-token",
		MaxGuestFwdFlows: 1,
		Policy:           PolicyConfig{DefaultEgress: "deny"},
		GuestForwards: []GuestForward{
			{GuestIP: DefaultSMBIP, GuestPort: DefaultSMBPort, HostAddr: "127.0.0.1", HostPort: uint16(holdPort), Internal: true},
			{GuestIP: "10.0.2.101", GuestPort: 8080, HostAddr: "127.0.0.1", HostPort: uint16(holdPort)},
		},
	}, EngineOptions{SkipQemuLink: true})
	if err != nil {
		t.Fatalf("StartEngine guestFwd isolation: %v", err)
	}
	defer engFwd.Close()

	gsFwd, cleanupFwd := buildMockGuestStack(t, engFwd.ChEP)
	defer cleanupFwd()

	// Occupy the single user guest-forward slot.
	cUser1, err := gonet.DialTCP(gsFwd, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{10, 0, 2, 101}), Port: 8080}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("dial user guest forward 1: %v", err)
	}
	defer cUser1.Close()

	// Second user guest-forward must be rejected AND recorded in audit events.
	if cUser2, derr := gonet.DialTCP(gsFwd, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{10, 0, 2, 101}), Port: 8080}, ipv4.ProtocolNumber); derr == nil {
		_ = cUser2.Close()
		t.Fatal("expected second user guest forward to fail when MaxGuestFwdFlows=1 is saturated")
	}

	// SMB pinhole must still succeed while user guest-forward budget is full!
	cSMB, err := gonet.DialTCP(gsFwd, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{10, 0, 2, 100}), Port: 445}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("expected SMB pinhole to succeed despite saturated user guest_forwards: %v", err)
	}
	defer cSMB.Close()
	_ = cSMB.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(cSMB, "smb!")
	smbBuf := make([]byte, 4)
	if _, err := io.ReadFull(cSMB, smbBuf); err != nil || string(smbBuf) != "smb!" {
		t.Fatalf("expected SMB pinhole echo, got %q err=%v", string(smbBuf), err)
	}

	evFound := false
	for _, ev := range engFwd.Policy.Events() {
		if !ev.Allowed && strings.Contains(ev.Reason, "guest forward flow limit reached") {
			evFound = true
			break
		}
	}
	if !evFound {
		t.Fatalf("expected denied audit event for guest_forward capacity drop, got %+v", engFwd.Policy.Events())
	}
}

func TestRound9Hardening(t *testing.T) {
	// 1. Host loopback & unspecified destinations (direct IPv4/IPv6, DNS-resolved,
	//    IPv4-mapped IPv6, well-known NAT64, and RFC 7050 discovered NAT64) are
	//    always denied even under NetworkPolicy.FULL (block_private=false) or a
	//    broad 0.0.0.0/0 allow rule, unless an explicit loopback CIDR allow rule
	//    permits them; non-loopback LAN IPs remain reachable under FULL.
	loopLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loop: %v", err)
	}
	defer loopLn.Close()
	loopPort := loopLn.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, err := loopLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	var unexpectedLoopDials atomic.Int32
	fullRes := &dynamicStubResolver{
		records: map[string][]net.IP{
			"localhost":           {net.ParseIP("127.0.0.1")},
			"localtest.me":        {net.ParseIP("127.0.0.1")},
			"unspec4.example":     {net.ParseIP("0.0.0.0")},
			"loop6.example":       {net.ParseIP("::1")},
			"unspec6.example":     {net.ParseIP("::")},
			"mappedloop.example":  {net.ParseIP("::ffff:127.0.0.1")},
			"nat64wk.example":     {net.ParseIP("64:ff9b::127.0.0.1")},
			"nat64disc.example":   {net.ParseIP("2001:4860:64::7f00:1")}, // embeds 127.0.0.1
			"ipv4only.arpa":       {net.ParseIP("2001:4860:64::c000:aa"), net.ParseIP("2001:4860:64::c000:ab")},
			"lan-service.example": {net.ParseIP("10.20.30.40")},
		},
	}
	bpFalse := false
	inspectFalse := false
	engFull, err := StartEngine(Config{
		ControlListen: "tcp:127.0.0.1:0",
		ControlToken:  "r9-full-token",
		Policy: PolicyConfig{
			DefaultEgress: "allow",
			BlockPrivate:  &bpFalse,
			InspectSNI:    &inspectFalse,
		},
	}, EngineOptions{
		SkipQemuLink: true,
		Resolver:     fullRes,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, _, splitErr := net.SplitHostPort(addr)
			if splitErr == nil && host == "10.20.30.40" {
				var d net.Dialer
				return d.DialContext(ctx, network, loopLn.Addr().String())
			}
			unexpectedLoopDials.Add(1)
			var d net.Dialer
			return d.DialContext(ctx, network, loopLn.Addr().String())
		},
	})
	if err != nil {
		t.Fatalf("StartEngine FULL loopback test: %v", err)
	}
	defer engFull.Close()

	gsFull, cleanupFull := buildMockGuestStack(t, engFull.ChEP)
	defer cleanupFull()

	blockedDomains := []string{
		"localhost",
		"localtest.me",
		"unspec4.example",
		"loop6.example",
		"unspec6.example",
		"mappedloop.example",
		"nat64wk.example",
		"nat64disc.example",
	}
	for _, dom := range blockedDomains {
		rcode, ips := queryGuestDNS(t, gsFull, dom, dnsmessage.TypeA)
		if rcode != dnsmessage.RCodeSuccess || len(ips) != 1 {
			t.Fatalf("DNS %s failed: rcode=%v ips=%v", dom, rcode, ips)
		}
		if c, derr := gonet.DialTCP(gsFull, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(ips[0].As4()), Port: uint16(loopPort)}, ipv4.ProtocolNumber); derr == nil {
			_ = c.Close()
			t.Fatalf("expected %s -> loopback/unspecified to be denied under FULL", dom)
		}
	}

	// Direct IPv4 loopback and unspecified must also be denied under FULL (both at
	// the gVisor martian filter / netstack level and in PolicyEngine.EvaluateIP).
	for _, rawIP := range [][4]byte{{127, 0, 0, 1}, {127, 1, 2, 3}, {0, 0, 0, 0}} {
		if dec := engFull.Policy.EvaluateIP(netip.AddrFrom4(rawIP), "tcp", uint16(loopPort)); dec.Allowed {
			t.Fatalf("expected EvaluateIP(%v) to deny under FULL, got %+v", rawIP, dec)
		}
		dialCtx, cancelDial := context.WithTimeout(context.Background(), 300*time.Millisecond)
		c, derr := gonet.DialContextTCP(dialCtx, gsFull, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(rawIP), Port: uint16(loopPort)}, ipv4.ProtocolNumber)
		cancelDial()
		if derr == nil {
			_ = c.Close()
			t.Fatalf("expected direct %v to be denied under FULL", rawIP)
		}
	}
	if unexpectedLoopDials.Load() != 0 {
		t.Fatalf("expected zero upstream dials to host loopback under FULL, got %d", unexpectedLoopDials.Load())
	}

	// Broad 0.0.0.0/0 CIDR allow rule must still NOT expose host loopback.
	broadPE, err := NewPolicyEngine(PolicyConfig{
		DefaultEgress: "deny",
		BlockPrivate:  &bpFalse,
		Egress: []EgressRule{
			{Action: "allow", CIDRs: []string{"0.0.0.0/0", "::/0"}},
		},
	})
	if err != nil {
		t.Fatalf("NewPolicyEngine broad: %v", err)
	}
	for _, addrStr := range []string{"127.0.0.1", "0.0.0.0", "::1", "::", "::ffff:127.0.0.1", "64:ff9b::127.0.0.1"} {
		if dec := broadPE.EvaluateIP(netip.MustParseAddr(addrStr), "tcp", 8080); dec.Allowed {
			t.Fatalf("expected broad 0.0.0.0/0 / ::/0 rule not to allow %s, got %+v", addrStr, dec)
		}
	}

	// Non-loopback private LAN address remains reachable under FULL (block_private=false).
	rcodeLAN, ipsLAN := queryGuestDNS(t, gsFull, "lan-service.example", dnsmessage.TypeA)
	if rcodeLAN != dnsmessage.RCodeSuccess || len(ipsLAN) != 1 {
		t.Fatalf("DNS lan-service.example failed: %v", rcodeLAN)
	}
	cLAN, err := gonet.DialTCP(gsFull, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(ipsLAN[0].As4()), Port: uint16(loopPort)}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("expected non-loopback LAN 10.20.30.40 to succeed under FULL: %v", err)
	}
	_ = cLAN.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(cLAN, "lan!")
	lanBuf := make([]byte, 4)
	if _, err := io.ReadFull(cLAN, lanBuf); err != nil || string(lanBuf) != "lan!" {
		t.Fatalf("expected LAN echo under FULL, got %q err=%v", string(lanBuf), err)
	}
	_ = cLAN.Close()

	// Explicit loopback CIDR allow rule permits localhost -> 127.0.0.1, and hot-updating
	// back to FULL revokes the active loopback flow immediately.
	allowLoopBody, _ := json.Marshal(PolicyConfig{
		DefaultEgress: "deny",
		BlockPrivate:  &bpFalse,
		Egress: []EgressRule{
			{Action: "allow", CIDRs: []string{"127.0.0.1/32"}, Ports: []int{loopPort}},
			{Action: "allow", Domains: []string{"localhost"}, Ports: []int{loopPort}},
		},
	})
	reqAllow, _ := http.NewRequest(http.MethodPut, "http://"+engFull.Control.Addr()+"/policy", bytes.NewReader(allowLoopBody))
	reqAllow.Header.Set("Authorization", "Bearer r9-full-token")
	respAllow, err := http.DefaultClient.Do(reqAllow)
	if err != nil || respAllow.StatusCode != http.StatusOK {
		t.Fatalf("PUT /policy allow loopback CIDR: %v %v", respAllow, err)
	}
	_ = respAllow.Body.Close()

	rcodeLocal, ipsLocal := queryGuestDNS(t, gsFull, "localhost", dnsmessage.TypeA)
	if rcodeLocal != dnsmessage.RCodeSuccess || len(ipsLocal) != 1 {
		t.Fatalf("DNS localhost failed: %v", rcodeLocal)
	}
	cLoop, err := gonet.DialTCP(gsFull, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(ipsLocal[0].As4()), Port: uint16(loopPort)}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("expected explicit 127.0.0.1/32 CIDR allow rule to permit localhost: %v", err)
	}
	defer cLoop.Close()
	_ = cLoop.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(cLoop, "ok")
	okBuf := make([]byte, 2)
	if _, err := io.ReadFull(cLoop, okBuf); err != nil || string(okBuf) != "ok" {
		t.Fatalf("expected loopback echo under explicit CIDR rule, got %q err=%v", string(okBuf), err)
	}

	// Switch back to FULL (without explicit 127.0.0.1/32 rule) -> cLoop must be revoked!
	backFullBody, _ := json.Marshal(PolicyConfig{
		DefaultEgress: "allow",
		BlockPrivate:  &bpFalse,
		InspectSNI:    &inspectFalse,
	})
	reqBack, _ := http.NewRequest(http.MethodPut, "http://"+engFull.Control.Addr()+"/policy", bytes.NewReader(backFullBody))
	reqBack.Header.Set("Authorization", "Bearer r9-full-token")
	respBack, err := http.DefaultClient.Do(reqBack)
	if err != nil || respBack.StatusCode != http.StatusOK {
		t.Fatalf("PUT /policy back to FULL: %v %v", respBack, err)
	}
	_ = respBack.Body.Close()
	_ = cLoop.SetReadDeadline(time.Now().Add(2 * time.Second))
	var oneByte [1]byte
	if _, rerr := cLoop.Read(oneByte[:]); rerr == nil {
		t.Fatal("expected active host-loopback flow to be revoked when returning to FULL")
	}

	// 2. Inspected port-80 HTTP/1.0 requests must stay HTTP/1.0 on the wire to upstream
	//    (not upgraded to HTTP/1.1), and if an origin still responds with chunked encoding,
	//    the response relayed to an HTTP/1.0 client must be de-chunked to close-delimited HTTP/1.0.
	type capturedReq struct {
		reqLine string
		body    string
	}
	capturedCh := make(chan capturedReq, 4)
	http10Ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen http10: %v", err)
	}
	defer http10Ln.Close()
	go func() {
		for {
			c, err := http10Ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				reqLine, err := br.ReadString('\n')
				if err != nil {
					return
				}
				contentLen := 0
				for {
					line, err := br.ReadString('\n')
					if err != nil || line == "\r\n" || line == "\n" {
						break
					}
					if strings.HasPrefix(strings.ToLower(line), "content-length:") {
						_, _ = fmt.Sscanf(strings.TrimSpace(line[len("content-length:"):]), "%d", &contentLen)
					}
				}
				bodyBytes := make([]byte, contentLen)
				if contentLen > 0 {
					_, _ = io.ReadFull(br, bodyBytes)
				}
				capturedCh <- capturedReq{reqLine: strings.TrimSpace(reqLine), body: string(bodyBytes)}
				if strings.HasPrefix(reqLine, "POST ") {
					_, _ = io.WriteString(conn, "HTTP/1.0 200 OK\r\nContent-Length: 7\r\n\r\nposted!")
				} else {
					// Deliberately reply with HTTP/1.1 Transfer-Encoding: chunked to verify de-chunking.
					_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n")
				}
			}(c)
		}
	}()

	inspectTrue := true
	eng10, err := StartEngine(Config{
		ControlListen: "tcp:127.0.0.1:0",
		ControlToken:  "r9-http10-token",
		Policy: PolicyConfig{
			DefaultEgress: "deny",
			InspectSNI:    &inspectTrue,
			Egress: []EgressRule{
				{Action: "allow", Domains: []string{"v10.example"}, Ports: []int{80}, Protocol: "tcp"},
			},
		},
	}, EngineOptions{
		SkipQemuLink: true,
		Resolver: &stubResolver{
			records: map[string][]net.IP{"v10.example": {net.ParseIP("93.184.216.34")}},
		},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, http10Ln.Addr().String())
		},
	})
	if err != nil {
		t.Fatalf("StartEngine HTTP/1.0: %v", err)
	}
	defer eng10.Close()

	gs10, cleanup10 := buildMockGuestStack(t, eng10.ChEP)
	defer cleanup10()

	rcode10, ips10 := queryGuestDNS(t, gs10, "v10.example", dnsmessage.TypeA)
	if rcode10 != dnsmessage.RCodeSuccess || len(ips10) != 1 {
		t.Fatalf("DNS v10.example failed: %v", rcode10)
	}

	// (a) HTTP/1.0 GET: upstream receives HTTP/1.0; chunked upstream reply is de-chunked.
	c10, err := gonet.DialTCP(gs10, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(ips10[0].As4()), Port: 80}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("dial HTTP/1.0 GET: %v", err)
	}
	_ = c10.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = io.WriteString(c10, "GET /v10 HTTP/1.0\r\nHost: v10.example\r\n\r\n")
	rawResp, err := io.ReadAll(c10)
	_ = c10.Close()
	if err != nil {
		t.Fatalf("read HTTP/1.0 GET response: %v", err)
	}
	cap1 := <-capturedCh
	if cap1.reqLine != "GET /v10 HTTP/1.0" {
		t.Fatalf("expected upstream to receive HTTP/1.0 request line, got %q", cap1.reqLine)
	}
	respStr := string(rawResp)
	hdrPart, bodyPart, hasSep := strings.Cut(respStr, "\r\n\r\n")
	if !hasSep {
		t.Fatalf("malformed HTTP response: %q", respStr)
	}
	if !strings.HasPrefix(hdrPart, "HTTP/1.0 200") {
		t.Fatalf("expected de-chunked HTTP/1.0 status line, got %q", hdrPart)
	}
	if strings.Contains(strings.ToLower(hdrPart), "transfer-encoding") {
		t.Fatalf("expected Transfer-Encoding header stripped for HTTP/1.0 client, got %q", hdrPart)
	}
	if bodyPart != "hello world" {
		t.Fatalf("expected clean de-chunked body %q, got %q", "hello world", bodyPart)
	}

	// (b) HTTP/1.0 POST with Content-Length: upstream receives HTTP/1.0 and exact body.
	c10Post, err := gonet.DialTCP(gs10, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(ips10[0].As4()), Port: 80}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("dial HTTP/1.0 POST: %v", err)
	}
	_ = c10Post.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = io.WriteString(c10Post, "POST /upload HTTP/1.0\r\nHost: v10.example\r\nContent-Length: 4\r\n\r\nping")
	postResp, err := io.ReadAll(c10Post)
	_ = c10Post.Close()
	if err != nil {
		t.Fatalf("read HTTP/1.0 POST response: %v", err)
	}
	cap2 := <-capturedCh
	if cap2.reqLine != "POST /upload HTTP/1.0" || cap2.body != "ping" {
		t.Fatalf("expected upstream HTTP/1.0 POST with body ping, got %+v", cap2)
	}
	if !strings.HasSuffix(string(postResp), "posted!") {
		t.Fatalf("unexpected POST response: %q", string(postResp))
	}
}

func TestRound10Hardening(t *testing.T) {
	// 1. A query for an existing TXT-only name (no A/AAAA records) must return
	//    empty NOERROR (NODATA), not NXDOMAIN, so negative DNS caches are not
	//    poisoned while TXT resolution succeeds under NetworkPolicy.FULL.
	bpFalse := false
	inspectFalse := false
	txtRes := &stubExtendedResolver{
		stubResolver: stubResolver{
			records: map[string][]net.IP{
				"has-a.example": {net.ParseIP("93.184.216.34")},
			},
		},
		txt: map[string][]string{
			"txt-only.example": {"v=spf1 -all"},
		},
	}
	engDNS, err := StartEngine(Config{
		ControlListen: "tcp:127.0.0.1:0",
		ControlToken:  "r10-dns-token",
		Policy: PolicyConfig{
			DefaultEgress: "allow",
			BlockPrivate:  &bpFalse,
			InspectSNI:    &inspectFalse,
		},
	}, EngineOptions{
		SkipQemuLink: true,
		Resolver:     txtRes,
	})
	if err != nil {
		t.Fatalf("StartEngine TXT-only DNS: %v", err)
	}
	defer engDNS.Close()

	gsDNS, cleanupDNS := buildMockGuestStack(t, engDNS.ChEP)
	defer cleanupDNS()

	aRcode, aIPs := queryGuestDNS(t, gsDNS, "txt-only.example", dnsmessage.TypeA)
	if aRcode != dnsmessage.RCodeSuccess || len(aIPs) != 0 {
		t.Fatalf("expected empty NOERROR (NODATA) for TXT-only A lookup, got rcode=%v ips=%v", aRcode, aIPs)
	}
	txtMsg := queryGuestDNSRaw(t, gsDNS, "txt-only.example", dnsmessage.TypeTXT, false)
	if txtMsg.Header.RCode != dnsmessage.RCodeSuccess || len(txtMsg.Answers) != 1 {
		t.Fatalf("expected TXT answer for txt-only.example, got rcode=%v answers=%d", txtMsg.Header.RCode, len(txtMsg.Answers))
	}
	txtBody, ok := txtMsg.Answers[0].Body.(*dnsmessage.TXTResource)
	if !ok || len(txtBody.TXT) != 1 || txtBody.TXT[0] != "v=spf1 -all" {
		t.Fatalf("unexpected TXT resource: %+v", txtMsg.Answers[0].Body)
	}

	// 2. Chunked Expect: 100-continue upload with Trailer declaration must preserve
	//    the Trailer header before 100 Continue AND forward the trailer values after
	//    the chunked body.
	type trailerCapture struct {
		announcedTrailer string
		body             string
		receivedChecksum string
	}
	capCh := make(chan trailerCapture, 1)
	trLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen trailer server: %v", err)
	}
	defer trLn.Close()
	go func() {
		c, err := trLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		// Parse headers first so we can verify Trailer is announced BEFORE 100 Continue.
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		announcedKeys := make([]string, 0, len(req.Trailer))
		for k := range req.Trailer {
			announcedKeys = append(announcedKeys, k)
		}
		if _, ok := req.Trailer["X-Checksum"]; !ok {
			_, _ = io.WriteString(c, "HTTP/1.1 400 Bad Request\r\nContent-Length: 15\r\n\r\nmissing trailer")
			capCh <- trailerCapture{announcedTrailer: strings.Join(announcedKeys, ",")}
			return
		}
		_, _ = io.WriteString(c, "HTTP/1.1 100 Continue\r\n\r\n")
		bodyBytes, err := io.ReadAll(req.Body)
		if err != nil {
			return
		}
		capCh <- trailerCapture{
			announcedTrailer: strings.Join(announcedKeys, ","),
			body:             string(bodyBytes),
			receivedChecksum: req.Trailer.Get("X-Checksum"),
		}
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\ntrailer-ok")
	}()

	inspectTrue := true
	engTr, err := StartEngine(Config{
		ControlListen: "tcp:127.0.0.1:0",
		ControlToken:  "r10-trailer-token",
		Policy: PolicyConfig{
			DefaultEgress: "deny",
			InspectSNI:    &inspectTrue,
			Egress: []EgressRule{
				{Action: "allow", Domains: []string{"trailer.example"}, Ports: []int{80}, Protocol: "tcp"},
			},
		},
	}, EngineOptions{
		SkipQemuLink: true,
		Resolver: &stubResolver{
			records: map[string][]net.IP{"trailer.example": {net.ParseIP("93.184.216.34")}},
		},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, trLn.Addr().String())
		},
	})
	if err != nil {
		t.Fatalf("StartEngine trailer: %v", err)
	}
	defer engTr.Close()

	gsTr, cleanupTr := buildMockGuestStack(t, engTr.ChEP)
	defer cleanupTr()

	trCode, trIPs := queryGuestDNS(t, gsTr, "trailer.example", dnsmessage.TypeA)
	if trCode != dnsmessage.RCodeSuccess || len(trIPs) != 1 {
		t.Fatalf("DNS trailer.example failed: %v", trCode)
	}

	cTr, err := gonet.DialTCP(gsTr, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(trIPs[0].As4()), Port: 80}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("dial trailer upload: %v", err)
	}
	defer cTr.Close()
	_ = cTr.SetDeadline(time.Now().Add(5 * time.Second))

	reqHdr := "POST /upload HTTP/1.1\r\n" +
		"Host: trailer.example\r\n" +
		"Expect: 100-continue\r\n" +
		"Transfer-Encoding: chunked\r\n" +
		"Trailer: X-Checksum\r\n" +
		"Connection: close\r\n\r\n"
	if _, err := io.WriteString(cTr, reqHdr); err != nil {
		t.Fatalf("write headers: %v", err)
	}

	brGuest := bufio.NewReader(cTr)
	interimLine, err := brGuest.ReadString('\n')
	if err != nil || !strings.Contains(interimLine, "100 Continue") {
		t.Fatalf("expected 100 Continue after announced Trailer header, got %q err=%v", interimLine, err)
	}
	// Consume blank line ending 100 Continue.
	if _, err := brGuest.ReadString('\n'); err != nil {
		t.Fatalf("read 100 Continue terminator: %v", err)
	}

	chunkedBody := "7\r\npayload\r\n0\r\nX-Checksum: sha256=abc123\r\n\r\n"
	if _, err := io.WriteString(cTr, chunkedBody); err != nil {
		t.Fatalf("write chunked body + trailer: %v", err)
	}
	finalRaw, err := io.ReadAll(brGuest)
	if err != nil {
		t.Fatalf("read final response: %v", err)
	}
	if !strings.HasSuffix(string(finalRaw), "trailer-ok") {
		t.Fatalf("expected final 200 trailer-ok, got %q", string(finalRaw))
	}
	gotCap := <-capCh
	if gotCap.announcedTrailer != "X-Checksum" || gotCap.body != "payload" || gotCap.receivedChecksum != "sha256=abc123" {
		t.Fatalf("unexpected trailer capture: %+v", gotCap)
	}
}

type rootNSStubResolver struct {
	stubResolver
	mu          sync.Mutex
	nsQueries   []string
	nsResponses map[string][]*net.NS
}

func (r *rootNSStubResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	return nil, &net.DNSError{Name: name, IsNotFound: true}
}

func (r *rootNSStubResolver) LookupMX(ctx context.Context, name string) ([]*net.MX, error) {
	return nil, &net.DNSError{Name: name, IsNotFound: true}
}

func (r *rootNSStubResolver) LookupSRV(ctx context.Context, service, proto, name string) (string, []*net.SRV, error) {
	return "", nil, &net.DNSError{Name: name, IsNotFound: true}
}

func (r *rootNSStubResolver) LookupNS(ctx context.Context, name string) ([]*net.NS, error) {
	r.mu.Lock()
	r.nsQueries = append(r.nsQueries, name)
	res, ok := r.nsResponses[name]
	r.mu.Unlock()
	if !ok {
		return nil, &net.DNSError{Name: name, IsNotFound: true}
	}
	return res, nil
}

func (r *rootNSStubResolver) LookupCNAME(ctx context.Context, host string) (string, error) {
	return host, nil
}

func (r *rootNSStubResolver) LookupAddr(ctx context.Context, addr string) ([]string, error) {
	return nil, &net.DNSError{Name: addr, IsNotFound: true}
}

type r11FuncResolver struct {
	lookup func(context.Context, string) ([]net.IPAddr, error)
}

func (r *r11FuncResolver) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	return r.lookup(ctx, host)
}

func TestRound11Hardening(t *testing.T) {
	// 1. RemoveWithGeneration fences an in-flight pending add in IngressManager so
	//    it cannot publish into m.rules after a concurrent DELETE returned 404.
	t.Run("RemoveFencesPendingIngressAdd", func(t *testing.T) {
		pe, err := NewPolicyEngine(PolicyConfig{DefaultEgress: "deny"})
		if err != nil {
			t.Fatalf("NewPolicyEngine: %v", err)
		}
		mgr := NewIngressManager(nil, nicID, netip.MustParseAddr(DefaultGuestIP), pe)

		// Simulate an in-flight add() that reserved m.pending["web"] before binding.
		mgr.mu.Lock()
		mgr.pending["web"] = pendingIngress{tok: 42}
		mgr.mu.Unlock()

		// Concurrent DELETE sees no published rule (ErrIngressNotFound) AND fences
		// the pending reservation so the in-flight add cannot publish later.
		err = mgr.RemoveWithGeneration("web", pe.Generation())
		if !errors.Is(err, ErrIngressNotFound) {
			t.Fatalf("expected ErrIngressNotFound, got %v", err)
		}
		mgr.mu.Lock()
		_, stillPending := mgr.pending["web"]
		mgr.mu.Unlock()
		if stillPending {
			t.Fatalf("expected RemoveWithGeneration to clear pending entry for web")
		}
	})

	// 2. Cold-cache RFC 7050 discovery runs for ULA/local-use IPv6 NAT64 candidates
	//    (e.g. fd00:64:ff9b::/96) under block_private=false (NetworkPolicy.FULL),
	//    both on initial egress dials and on RevokeDisallowed() active-flow checks.
	t.Run("ColdCacheULANAT64LoopbackDeniedUnderFull", func(t *testing.T) {
		blockPrivFalse := false
		inspectFalse := false
		dialCount := atomic.Int32{}
		probeCount := atomic.Int32{}

		res := &r11FuncResolver{
			lookup: func(_ context.Context, host string) ([]net.IPAddr, error) {
				switch strings.TrimSuffix(strings.ToLower(host), ".") {
				case "ipv4only.arpa":
					probeCount.Add(1)
					return []net.IPAddr{{IP: net.ParseIP("fd00:64:ff9b::c000:aa")}}, nil
				case "ula-loopback.example":
					// Synthesized 127.0.0.1 under ULA NAT64 prefix fd00:64:ff9b::/96
					return []net.IPAddr{{IP: net.ParseIP("fd00:64:ff9b::7f00:1")}}, nil
				default:
					return nil, &net.DNSError{Name: host, IsNotFound: true}
				}
			},
		}

		eng, err := StartEngine(Config{
			ControlListen: "tcp:127.0.0.1:0",
			ControlToken:  "r11-ula-nat64-token",
			Policy: PolicyConfig{
				DefaultEgress: "allow",
				BlockPrivate:  &blockPrivFalse,
				InspectSNI:    &inspectFalse,
			},
		}, EngineOptions{
			SkipQemuLink: true,
			Resolver:     res,
			DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
				dialCount.Add(1)
				return nil, errors.New("should never dial translated loopback")
			},
		})
		if err != nil {
			t.Fatalf("StartEngine: %v", err)
		}
		defer eng.Close()

		gs, cleanup := buildMockGuestStack(t, eng.ChEP)
		defer cleanup()

		code, ips := queryGuestDNS(t, gs, "ula-loopback.example", dnsmessage.TypeA)
		if code != dnsmessage.RCodeSuccess || len(ips) != 1 {
			t.Fatalf("DNS ula-loopback.example failed: code=%v ips=%v", code, ips)
		}

		conn, err := gonet.DialTCP(gs, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(ips[0].As4()), Port: 80}, ipv4.ProtocolNumber)
		if err == nil {
			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			buf := make([]byte, 16)
			_, rerr := conn.Read(buf)
			_ = conn.Close()
			if rerr == nil {
				t.Fatalf("expected translated ULA NAT64 loopback connection to be denied")
			}
		}
		if probeCount.Load() == 0 {
			t.Fatalf("expected cold-cache RFC 7050 probe for ULA IPv6 candidate")
		}
		if dialCount.Load() != 0 {
			t.Fatalf("expected host dial to be blocked for ULA NAT64 127.0.0.1, got %d dials", dialCount.Load())
		}

		// Also verify RevokeDisallowed triggers cold-cache RFC 7050 probe for an
		// active ULA NAT64 flow and closes it immediately.
		eng.Policy.SetDiscoveredNAT64Prefixes(nil)
		eng.Egress.nat64Mu.Lock()
		eng.Egress.nat64LastProbe = time.Time{}
		eng.Egress.nat64Mu.Unlock()
		probesBefore := probeCount.Load()

		closedCh := make(chan struct{}, 1)
		f := &activeFlow{
			proto:   "tcp",
			dstPort: 80,
			domain:  "ula-loopback.example",
			dstIP:   netip.MustParseAddr("fd00:64:ff9b::7f00:1"),
			dialCancel: func() {
				select {
				case closedCh <- struct{}{}:
				default:
				}
			},
		}
		eng.Egress.flowsMu.Lock()
		eng.Egress.activeFlows[999999] = f
		eng.Egress.flowsMu.Unlock()

		eng.Egress.RevokeDisallowed()
		eng.Egress.flowsMu.Lock()
		delete(eng.Egress.activeFlows, 999999)
		eng.Egress.flowsMu.Unlock()

		if probeCount.Load() <= probesBefore {
			t.Fatalf("expected RevokeDisallowed to probe RFC 7050 for ULA IPv6 flow")
		}
		select {
		case <-closedCh:
		default:
			t.Fatalf("expected RevokeDisallowed to revoke ULA NAT64 loopback flow")
		}
	})

	// 3. Startup and live PUT /policy enforce the same MaxPolicyJSONBytes (4 MiB)
	//    ceiling: a >1 MiB (<4 MiB) policy succeeds at both startup and PUT /policy,
	//    while a >4 MiB policy fails explicitly at startup and returns 413 on PUT.
	t.Run("ConsistentPolicySizeLimitStartupAndLiveUpdate", func(t *testing.T) {
		domains13M := make([]string, 50000)
		for i := range domains13M {
			domains13M[i] = fmt.Sprintf("host-%05d.allowlist.example", i)
		}
		largePolicy := PolicyConfig{
			DefaultEgress: "deny",
			Egress: []EgressRule{
				{Action: "allow", Domains: domains13M, Ports: []int{443}, Protocol: "tcp"},
			},
		}
		encodedLarge, err := json.Marshal(largePolicy)
		if err != nil {
			t.Fatalf("marshal large policy: %v", err)
		}
		if len(encodedLarge) <= (1<<20) || len(encodedLarge) >= MaxPolicyJSONBytes {
			t.Fatalf("expected test policy between 1 MiB and 4 MiB, got %d bytes", len(encodedLarge))
		}

		eng, err := StartEngine(Config{
			ControlListen: "tcp:127.0.0.1:0",
			ControlToken:  "r11-size-token",
			Policy:        largePolicy,
		}, EngineOptions{SkipQemuLink: true})
		if err != nil {
			t.Fatalf("StartEngine should accept 1.3 MiB policy: %v", err)
		}
		defer eng.Close()

		// Reapplying the same >1 MiB policy over PUT /policy must succeed with 200.
		largePolicy.Generation = 2
		body2, _ := json.Marshal(largePolicy)
		req, _ := http.NewRequest(http.MethodPut, "http://"+eng.Control.Addr()+"/policy", bytes.NewReader(body2))
		req.Header.Set("Authorization", "Bearer r11-size-token")
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("PUT /policy 1.3 MiB: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 OK for 1.3 MiB PUT /policy, got %d", resp.StatusCode)
		}

		// Oversized (>4 MiB) policy must fail explicitly at both startup and PUT /policy.
		hugeDomains := make([]string, 160000)
		for i := range hugeDomains {
			hugeDomains[i] = fmt.Sprintf("host-%06d.oversized.example", i)
		}
		hugePolicy := PolicyConfig{
			Generation:    3,
			DefaultEgress: "deny",
			Egress: []EgressRule{
				{Action: "allow", Domains: hugeDomains, Ports: []int{443}, Protocol: "tcp"},
			},
		}
		if _, err := StartEngine(Config{
			ControlListen: "tcp:127.0.0.1:0",
			ControlToken:  "r11-size-token",
			Policy:        hugePolicy,
		}, EngineOptions{SkipQemuLink: true}); err == nil || !strings.Contains(err.Error(), "exceeds maximum size") {
			t.Fatalf("expected StartEngine oversize policy error, got %v", err)
		}
		hugeBody, _ := json.Marshal(hugePolicy)
		reqHuge, _ := http.NewRequest(http.MethodPut, "http://"+eng.Control.Addr()+"/policy", bytes.NewReader(hugeBody))
		reqHuge.Header.Set("Authorization", "Bearer r11-size-token")
		reqHuge.Header.Set("Content-Type", "application/json")
		respHuge, err := http.DefaultClient.Do(reqHuge)
		if err != nil {
			t.Fatalf("PUT /policy huge: %v", err)
		}
		_ = respHuge.Body.Close()
		if respHuge.StatusCode != http.StatusRequestEntityTooLarge {
			t.Fatalf("expected 413 for >4 MiB PUT /policy, got %d", respHuge.StatusCode)
		}
	})

	// 4. Root-zone (".") NS query under NetworkPolicy.FULL preserves "." when
	//    calling the host resolver instead of collapsing it to "".
	t.Run("RootZoneNSQueryPreservesDot", func(t *testing.T) {
		blockPrivFalse := false
		inspectFalse := false
		res := &rootNSStubResolver{
			nsResponses: map[string][]*net.NS{
				".": {{Host: "a.root-servers.net."}},
			},
		}
		eng, err := StartEngine(Config{
			ControlListen: "tcp:127.0.0.1:0",
			ControlToken:  "r11-root-ns-token",
			Policy: PolicyConfig{
				DefaultEgress: "allow",
				BlockPrivate:  &blockPrivFalse,
				InspectSNI:    &inspectFalse,
			},
		}, EngineOptions{
			SkipQemuLink: true,
			Resolver:     res,
		})
		if err != nil {
			t.Fatalf("StartEngine root NS: %v", err)
		}
		defer eng.Close()

		gs, cleanup := buildMockGuestStack(t, eng.ChEP)
		defer cleanup()

		respMsg := queryGuestDNSRaw(t, gs, ".", dnsmessage.TypeNS, false)
		if respMsg.Header.RCode != dnsmessage.RCodeSuccess {
			t.Fatalf("expected RCodeSuccess for root NS query, got %v", respMsg.Header.RCode)
		}
		if len(respMsg.Answers) != 1 {
			t.Fatalf("expected 1 root NS answer, got %d", len(respMsg.Answers))
		}
		nsBody, ok := respMsg.Answers[0].Body.(*dnsmessage.NSResource)
		if !ok || nsBody.NS.String() != "a.root-servers.net." {
			t.Fatalf("unexpected root NS answer: %#v", respMsg.Answers[0].Body)
		}
		res.mu.Lock()
		gotQueries := append([]string(nil), res.nsQueries...)
		res.mu.Unlock()
		if len(gotQueries) != 1 || gotQueries[0] != "." {
			t.Fatalf("expected LookupNS to receive \".\", got %v", gotQueries)
		}
	})
}

func TestRound12Hardening(t *testing.T) {
	// 1. Startup Config.UnmarshalJSON measures the raw wire policy JSON bytes so
	//    it matches PUT /policy even when Python emits explicit empty lists
	//    ("cidrs":[], "ports":[]) that Go's json.Marshal(PolicyConfig) omits.
	t.Run("ConfigUnmarshalMatchesWirePolicySizeLimit", func(t *testing.T) {
		var sb strings.Builder
		sb.WriteString(`{"control_listen":"tcp:127.0.0.1:0","control_token":"r12-size","policy":{"generation":1,"default_egress":"deny","egress":[`)
		for i := 0; i < 64000; i++ {
			if i > 0 {
				sb.WriteByte(',')
			}
			fmt.Fprintf(&sb, `{"action":"allow","domains":["d%05d.ex"],"cidrs":[],"ports":[],"protocol":"tcp"}`, i)
		}
		sb.WriteString(`]}}`)
		rawJSON := []byte(sb.String())

		// Verify the test payload genuinely crosses MaxPolicyJSONBytes on the wire
		// while Go's omitempty re-marshal stays under MaxPolicyJSONBytes.
		var rawProbe struct {
			Policy json.RawMessage `json:"policy"`
		}
		if err := json.Unmarshal(rawJSON, &rawProbe); err != nil {
			t.Fatalf("probe raw policy: %v", err)
		}
		var pol PolicyConfig
		if err := json.Unmarshal(rawProbe.Policy, &pol); err != nil {
			t.Fatalf("probe unmarshal policy: %v", err)
		}
		remarshaled, err := json.Marshal(pol)
		if err != nil {
			t.Fatalf("probe remarshal policy: %v", err)
		}
		if len(rawProbe.Policy) <= MaxPolicyJSONBytes {
			t.Fatalf("expected wire policy > %d bytes, got %d", MaxPolicyJSONBytes, len(rawProbe.Policy))
		}
		if len(remarshaled) >= MaxPolicyJSONBytes {
			t.Fatalf("expected omitempty remarshaled policy < %d bytes, got %d", MaxPolicyJSONBytes, len(remarshaled))
		}

		var cfg Config
		err = DecodeStrictJSON(bytes.NewReader(rawJSON), &cfg)
		if err == nil || !strings.Contains(err.Error(), "exceeds maximum size") {
			t.Fatalf("expected wire-size rejection in Config.UnmarshalJSON, got %v", err)
		}

		// Unknown fields at top level and inside policy must still be strictly rejected.
		var badTop Config
		if err := DecodeStrictJSON(strings.NewReader(`{"unknown_top":1,"policy":{}}`), &badTop); err == nil {
			t.Fatal("expected unknown top-level config field to be rejected")
		}
		var badNested Config
		if err := DecodeStrictJSON(strings.NewReader(`{"policy":{"unknown_policy_field":1}}`), &badNested); err == nil {
			t.Fatal("expected unknown nested policy field to be rejected")
		}
	})

	// 2. StartEngine binds fixed-port ingress rules before ephemeral (host_port=0)
	//    rules while preserving deterministic declaration-order auto IDs.
	t.Run("StartEngineBindsFixedIngressBeforeEphemeralPreservingIDs", func(t *testing.T) {
		probe, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("reserve free port: %v", err)
		}
		fixedPort := uint16(probe.Addr().(*net.TCPAddr).Port)
		_ = probe.Close()

		eng, err := StartEngine(Config{
			ControlListen: "tcp:127.0.0.1:0",
			ControlToken:  "r12-ingress-order",
			Policy: PolicyConfig{
				DefaultEgress: "deny",
			},
			Ingress: []IngressSpec{
				{HostAddr: "127.0.0.1", HostPort: 0, GuestPort: 8001},
				{HostAddr: "127.0.0.1", HostPort: fixedPort, GuestPort: 8002},
				{ID: "ing-1", HostAddr: "127.0.0.1", HostPort: 0, GuestPort: 8003},
			},
		}, EngineOptions{SkipQemuLink: true})
		if err != nil {
			t.Fatalf("StartEngine fixed+ephemeral ingress: %v", err)
		}
		defer eng.Close()

		byID := make(map[string]IngressSpec)
		for _, r := range eng.Ingress.List() {
			byID[r.ID] = r
		}
		if len(byID) != 3 {
			t.Fatalf("expected 3 ingress bindings, got %+v", byID)
		}
		if byID["ing-2"].GuestPort != 8001 || byID["ing-2"].HostPort == 0 {
			t.Fatalf("expected first unnamed ephemeral rule to get id ing-2, got %+v", byID["ing-2"])
		}
		if byID["ing-3"].GuestPort != 8002 || byID["ing-3"].HostPort != fixedPort {
			t.Fatalf("expected second unnamed fixed rule to get id ing-3 on port %d, got %+v", fixedPort, byID["ing-3"])
		}
		if byID["ing-1"].GuestPort != 8003 || byID["ing-1"].HostPort == 0 {
			t.Fatalf("expected explicit ing-1 rule to bind guest port 8003, got %+v", byID["ing-1"])
		}
	})

	// 3. Egress CloseAll cancels h.baseCtx-derived dial contexts for inspected HTTP
	//    and UDP flows instead of leaving context.Background() dials hanging.
	t.Run("CloseAllCancelsInspectedHTTPAndUDPDials", func(t *testing.T) {
		httpDialStarted := make(chan struct{}, 1)
		httpDialCanceled := make(chan struct{}, 1)
		udpDialStarted := make(chan struct{}, 1)
		udpDialCanceled := make(chan struct{}, 1)

		inspectTrue := true
		eng, err := StartEngine(Config{
			ControlListen: "tcp:127.0.0.1:0",
			ControlToken:  "r12-cancel",
			Policy: PolicyConfig{
				DefaultEgress: "deny",
				InspectSNI:    &inspectTrue,
				Egress: []EgressRule{
					{Action: "allow", Domains: []string{"hang.example"}, Ports: []int{80}, Protocol: "tcp"},
					{Action: "allow", CIDRs: []string{"1.1.1.1/32"}, Ports: []int{9999}, Protocol: "udp"},
				},
			},
		}, EngineOptions{
			SkipQemuLink: true,
			Resolver: &stubResolver{records: map[string][]net.IP{
				"hang.example": {net.ParseIP("93.184.216.34")},
			}},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				if network == "tcp" {
					select {
					case httpDialStarted <- struct{}{}:
					default:
					}
					<-ctx.Done()
					select {
					case httpDialCanceled <- struct{}{}:
					default:
					}
					return nil, ctx.Err()
				}
				select {
				case udpDialStarted <- struct{}{}:
				default:
				}
				<-ctx.Done()
				select {
				case udpDialCanceled <- struct{}{}:
				default:
				}
				return nil, ctx.Err()
			},
		})
		if err != nil {
			t.Fatalf("StartEngine cancel test: %v", err)
		}
		defer eng.Close()

		gs, cleanup := buildMockGuestStack(t, eng.ChEP)
		defer cleanup()

		rc, ips := queryGuestDNS(t, gs, "hang.example", dnsmessage.TypeA)
		if rc != dnsmessage.RCodeSuccess || len(ips) != 1 {
			t.Fatalf("DNS hang.example: %v", rc)
		}
		cHTTP, err := gonet.DialTCP(gs, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(ips[0].As4()), Port: 80}, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatalf("dial inspected HTTP: %v", err)
		}
		defer cHTTP.Close()
		_, _ = io.WriteString(cHTTP, "GET / HTTP/1.1\r\nHost: hang.example\r\n\r\n")

		cUDP, err := gonet.DialUDP(gs, nil, &tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{1, 1, 1, 1}), Port: 9999}, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatalf("dial UDP: %v", err)
		}
		defer cUDP.Close()
		_, _ = cUDP.Write([]byte("hi"))

		select {
		case <-httpDialStarted:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for inspected HTTP dial to start")
		}
		select {
		case <-udpDialStarted:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for UDP dial to start")
		}

		eng.Egress.CloseAll()

		select {
		case <-httpDialCanceled:
		case <-time.After(2 * time.Second):
			t.Fatal("inspected HTTP dial context was not canceled by CloseAll")
		}
		select {
		case <-udpDialCanceled:
		case <-time.After(2 * time.Second):
			t.Fatal("UDP dial context was not canceled by CloseAll")
		}
	})
}

func TestRound13Hardening(t *testing.T) {
	// 1. DNS-resolved candidates inside the guest virtual subnet (including NAT64
	//    encodings) are blocked in dialDomainSafe, tryDialExplicitCIDRDomainTCP,
	//    and isFlowAllowed even under NetworkPolicy.FULL (block_private=false).
	t.Run("DNSResolvedGuestSubnetDenied", func(t *testing.T) {
		var dialTargets []string
		var mu sync.Mutex
		recordDial := func(_ context.Context, _ string, addr string) (net.Conn, error) {
			mu.Lock()
			dialTargets = append(dialTargets, addr)
			mu.Unlock()
			return nil, errors.New("unexpected host dial to guest virtual subnet")
		}

		blockFalse := false
		inspectTrue := true
		resolver := &stubResolver{records: map[string][]net.IP{
			"gateway.example": {net.ParseIP("10.0.2.2")},
			"nat64gw.example": {net.ParseIP("64:ff9b::10.0.2.2")},
			"cidr-gw.example": {net.ParseIP("10.0.2.15")},
		}}

		eng, err := StartEngine(Config{
			ControlListen: "tcp:127.0.0.1:0",
			ControlToken:  "r13-subnet",
			Policy: PolicyConfig{
				DefaultEgress: "allow",
				BlockPrivate:  &blockFalse,
				InspectSNI:    &inspectTrue,
				Egress: []EgressRule{
					{Action: "allow", CIDRs: []string{"10.0.2.0/24"}, Ports: []int{443}, Protocol: "tcp"},
				},
			},
		}, EngineOptions{
			SkipQemuLink: true,
			Resolver:     resolver,
			DialContext:  recordDial,
		})
		if err != nil {
			t.Fatalf("StartEngine guest subnet test: %v", err)
		}
		defer eng.Close()

		// Direct dialDomainSafe for v4 and NAT64 guest subnet IPs must fail without dialing.
		for _, host := range []string{"gateway.example", "nat64gw.example"} {
			flow := &activeFlow{proto: "tcp", domain: host, dstPort: 443}
			conn, _, reason, derr := eng.Egress.dialDomainSafe(context.Background(), flow, "tcp", host, 443, false, "")
			if conn != nil || derr == nil {
				t.Fatalf("expected dialDomainSafe(%s) to be blocked, got conn=%v err=%v", host, conn, derr)
			}
			if !strings.Contains(reason, "guest virtual subnet") {
				t.Fatalf("expected guest virtual subnet reason for %s, got %q", host, reason)
			}
		}

		// isFlowAllowed defense-in-depth rejects both IPv4 and NAT64 guest subnet dstIPs.
		for _, ipStr := range []string{"10.0.2.2", "64:ff9b::10.0.2.2"} {
			f := &activeFlow{proto: "tcp", domain: "gateway.example", dstIP: netip.MustParseAddr(ipStr), dstPort: 443}
			if eng.Egress.isFlowAllowed(f) {
				t.Fatalf("expected isFlowAllowed to deny guest subnet dstIP %s", ipStr)
			}
		}

		// Explicit-CIDR domain TCP fast-path must also reject 10.0.2.15 without dialing.
		gs, cleanup := buildMockGuestStack(t, eng.ChEP)
		defer cleanup()

		rc, ips := queryGuestDNS(t, gs, "cidr-gw.example", dnsmessage.TypeA)
		if rc != dnsmessage.RCodeSuccess || len(ips) != 1 {
			t.Fatalf("DNS cidr-gw.example: %v", rc)
		}
		c, derr := gonet.DialTCP(gs, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(ips[0].As4()), Port: 443}, ipv4.ProtocolNumber)
		if derr == nil {
			_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
			var b [1]byte
			_, _ = c.Read(b[:])
			_ = c.Close()
		}

		mu.Lock()
		gotDials := append([]string(nil), dialTargets...)
		mu.Unlock()
		if len(gotDials) != 0 {
			t.Fatalf("expected zero host dials for guest virtual subnet targets, got %v", gotDials)
		}
	})

	// 2. EvaluateDomain and EvaluateDomainAndIP agree on UninspectedCIDRAllow when
	//    block_private=true and a private/loopback CIDR allow appears AFTER an
	//    earlier matching domain allow rule: both require L7 inspection (so an
	//    existing uninspected UDP/443 flow is revoked just like a new one is denied),
	//    whereas putting the CIDR allow BEFORE the domain allow permits uninspected CIDR.
	t.Run("EvaluateDomainAndIPAgreeOnUninspectedCIDRAllowOrder", func(t *testing.T) {
		blockTrue := true
		inspectTrue := true
		peDomFirst, err := NewPolicyEngine(PolicyConfig{
			DefaultEgress: "deny",
			BlockPrivate:  &blockTrue,
			InspectSNI:    &inspectTrue,
			Egress: []EgressRule{
				{Action: "allow", Domains: []string{"*.example.com"}, Ports: []int{443}, Protocol: "udp"},
				{Action: "allow", CIDRs: []string{"10.0.0.0/8"}, Ports: []int{443}, Protocol: "udp"},
			},
		})
		if err != nil {
			t.Fatalf("NewPolicyEngine domain-first: %v", err)
		}

		domDec := peDomFirst.EvaluateDomain("svc.example.com", "udp", 443)
		privDec := peDomFirst.EvaluateDomainAndIP("svc.example.com", netip.MustParseAddr("10.1.2.3"), "udp", 443)
		directDec := peDomFirst.EvaluateDirectIPWithHost(netip.MustParseAddr("10.1.2.3"), "", "udp", 443)

		if !domDec.Allowed || domDec.HasUninspectedCIDRAllow {
			t.Fatalf("expected EvaluateDomain to keep HasUninspectedCIDRAllow=false, got %+v", domDec)
		}
		if !privDec.Allowed || !privDec.ExplicitCIDRAllow || privDec.UninspectedCIDRAllow {
			t.Fatalf("expected EvaluateDomainAndIP to clear UninspectedCIDRAllow after earlier domain allow, got %+v", privDec)
		}
		if !directDec.Allowed || !directDec.UninspectedCIDRAllow {
			t.Fatalf("expected direct-IP flow (no domain) to keep UninspectedCIDRAllow=true, got %+v", directDec)
		}

		// Live revalidation must agree with fresh admission: existing uninspected
		// UDP/443 domain flow is revoked once inspect_sni=true, while a direct-IP
		// UDP/443 flow matching the CIDR allow survives.
		egDomFirst := NewEgressHandler(peDomFirst, nil, nil, nil, EgressOptions{})
		defer egDomFirst.CloseAll()
		if egDomFirst.isFlowAllowed(&activeFlow{proto: "udp", domain: "svc.example.com", dstIP: netip.MustParseAddr("10.1.2.3"), dstPort: 443}) {
			t.Fatal("expected uninspected domain UDP/443 flow to be revoked when domain allow precedes private CIDR allow")
		}
		if !egDomFirst.isFlowAllowed(&activeFlow{proto: "udp", dstIP: netip.MustParseAddr("10.1.2.3"), dstPort: 443}) {
			t.Fatal("expected direct-IP UDP/443 flow matching CIDR allow to survive")
		}

		// Reversing the order (CIDR allow BEFORE domain allow) grants UninspectedCIDRAllow
		// consistently in both fresh admission and live revalidation.
		peCIDRFirst, err := NewPolicyEngine(PolicyConfig{
			DefaultEgress: "deny",
			BlockPrivate:  &blockTrue,
			InspectSNI:    &inspectTrue,
			Egress: []EgressRule{
				{Action: "allow", CIDRs: []string{"10.0.0.0/8"}, Ports: []int{443}, Protocol: "udp"},
				{Action: "allow", Domains: []string{"*.example.com"}, Ports: []int{443}, Protocol: "udp"},
			},
		})
		if err != nil {
			t.Fatalf("NewPolicyEngine cidr-first: %v", err)
		}
		domFirstCIDR := peCIDRFirst.EvaluateDomain("svc.example.com", "udp", 443)
		privFirstCIDR := peCIDRFirst.EvaluateDomainAndIP("svc.example.com", netip.MustParseAddr("10.1.2.3"), "udp", 443)
		if !domFirstCIDR.HasUninspectedCIDRAllow || !privFirstCIDR.UninspectedCIDRAllow {
			t.Fatalf("expected CIDR-first order to grant UninspectedCIDRAllow in both paths: dom=%+v priv=%+v", domFirstCIDR, privFirstCIDR)
		}
		egCIDRFirst := NewEgressHandler(peCIDRFirst, nil, nil, nil, EgressOptions{})
		defer egCIDRFirst.CloseAll()
		if !egCIDRFirst.isFlowAllowed(&activeFlow{proto: "udp", domain: "svc.example.com", dstIP: netip.MustParseAddr("10.1.2.3"), dstPort: 443}) {
			t.Fatal("expected CIDR-first domain UDP/443 flow to survive revalidation")
		}
	})

	// 3. Control HTTP server disables HTTP keep-alives and closes connections after
	//    responding (including unauthenticated 401s) so idle clients cannot pin FDs.
	t.Run("ControlServerDisablesKeepAlive", func(t *testing.T) {
		eng, err := StartEngine(Config{
			ControlListen: "tcp:127.0.0.1:0",
			ControlToken:  "r13-control-secret",
			Policy:        PolicyConfig{DefaultEgress: "deny"},
		}, EngineOptions{SkipQemuLink: true})
		if err != nil {
			t.Fatalf("StartEngine control test: %v", err)
		}
		defer eng.Close()

		addr := strings.TrimPrefix(eng.Control.Addr(), "tcp:")
		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial control server %s: %v", addr, err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

		req := "GET /policy HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n"
		if _, err := io.WriteString(conn, req); err != nil {
			t.Fatalf("write raw request: %v", err)
		}
		respBytes, err := io.ReadAll(conn)
		if err != nil {
			t.Fatalf("expected control server to close connection cleanly after 401, got err=%v", err)
		}
		respStr := string(respBytes)
		if !strings.Contains(respStr, "401 Unauthorized") || !strings.Contains(respStr, "Connection: close") {
			t.Fatalf("expected 401 response with Connection: close, got %q", respStr)
		}
	})
}

type r14RawTXTResolver struct {
	stubResolver
	txtSegments map[string][][]string
}

func (r *r14RawTXTResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	segs := r.txtSegments[normalizeDomain(name)]
	out := make([]string, len(segs))
	for i, s := range segs {
		out[i] = strings.Join(s, "")
	}
	return out, nil
}
func (r *r14RawTXTResolver) LookupTXTSegments(_ context.Context, name string) ([][]string, error) {
	return r.txtSegments[normalizeDomain(name)], nil
}
func (r *r14RawTXTResolver) LookupMX(_ context.Context, _ string) ([]*net.MX, error) { return nil, nil }
func (r *r14RawTXTResolver) LookupSRV(_ context.Context, _, _, _ string) (string, []*net.SRV, error) {
	return "", nil, nil
}
func (r *r14RawTXTResolver) LookupNS(_ context.Context, _ string) ([]*net.NS, error) { return nil, nil }
func (r *r14RawTXTResolver) LookupCNAME(_ context.Context, host string) (string, error) {
	return host, nil
}
func (r *r14RawTXTResolver) LookupAddr(_ context.Context, _ string) ([]string, error) {
	return nil, nil
}

// r14WriteStallConn serves an initial HTTP request on Read while stalling Write
// until SetWriteDeadline expires, verifying bounded synthetic 100 Continue writes.
type r14WriteStallConn struct {
	reader        *bytes.Reader
	mu            sync.Mutex
	writeDeadline time.Time
	writeErrs     int
	closed        chan struct{}
	closeOnce     sync.Once
}

func newR14WriteStallConn(req string) *r14WriteStallConn {
	return &r14WriteStallConn{
		reader: bytes.NewReader([]byte(req)),
		closed: make(chan struct{}),
	}
}

func (c *r14WriteStallConn) Read(p []byte) (int, error) {
	if c.reader.Len() > 0 {
		return c.reader.Read(p)
	}
	<-c.closed
	return 0, io.EOF
}

func (c *r14WriteStallConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	dl := c.writeDeadline
	c.mu.Unlock()
	if dl.IsZero() {
		<-c.closed
		return 0, net.ErrClosed
	}
	wait := time.Until(dl)
	if wait > 0 {
		timer := time.NewTimer(wait)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-c.closed:
			return 0, net.ErrClosed
		}
	}
	c.mu.Lock()
	c.writeErrs++
	c.mu.Unlock()
	return 0, context.DeadlineExceeded
}

func (c *r14WriteStallConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}
func (c *r14WriteStallConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(10, 0, 2, 2), Port: 80}
}
func (c *r14WriteStallConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(10, 0, 2, 15), Port: 40000}
}
func (c *r14WriteStallConn) SetDeadline(t time.Time) error     { return c.SetWriteDeadline(t) }
func (c *r14WriteStallConn) SetReadDeadline(_ time.Time) error { return nil }
func (c *r14WriteStallConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.writeDeadline = t
	c.mu.Unlock()
	return nil
}

func TestRound14Hardening(t *testing.T) {
	// 1. Shared connection-establishment deadline across multiple DNS candidates.
	t.Run("SharedCandidateDialDeadline", func(t *testing.T) {
		pol, err := NewPolicyEngine(PolicyConfig{
			DefaultEgress: "deny",
			Egress: []EgressRule{
				{Action: "allow", Domains: []string{"multi.example"}, Ports: []int{443}, Protocol: "tcp"},
			},
		})
		if err != nil {
			t.Fatalf("NewPolicyEngine: %v", err)
		}
		manyIPs := make([]net.IP, 0, 8)
		for i := 1; i <= 8; i++ {
			manyIPs = append(manyIPs, net.IPv4(93, 184, 216, byte(i)))
		}
		res := &stubResolver{records: map[string][]net.IP{"multi.example": manyIPs}}
		var attempts atomic.Int32
		h := NewEgressHandler(pol, NewFakeIPPool(), res, nil, EgressOptions{
			UpstreamDialTimeout: 140 * time.Millisecond,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				attempts.Add(1)
				timer := time.NewTimer(60 * time.Millisecond)
				defer timer.Stop()
				select {
				case <-timer.C:
					return nil, errors.New("connect failed")
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			},
		})
		defer h.CloseAll()

		flow := &activeFlow{proto: "tcp", domain: "multi.example", dstPort: 443, inspected: true, l7Host: "multi.example"}
		start := time.Now()
		conn, _, reason, derr := h.dialDomainSafe(context.Background(), flow, "tcp", "multi.example", 443, true, "multi.example")
		elapsed := time.Since(start)
		if conn != nil || derr == nil {
			t.Fatalf("expected bounded dial failure, got conn=%v err=%v", conn, derr)
		}
		if elapsed > 380*time.Millisecond {
			t.Fatalf("dialDomainSafe exceeded shared deadline: elapsed=%v attempts=%d", elapsed, attempts.Load())
		}
		if attempts.Load() < 8 {
			t.Fatalf("expected non-starving candidate budget to give all 8 candidates a turn within shared deadline, got %d attempts", attempts.Load())
		}
		if strings.Contains(reason, "revoked") {
			t.Fatalf("expected dial failure reason, not policy revocation: %q", reason)
		}
	})

	// 2. Synthetic HTTP/1.1 100 Continue write to stalled guestConn honors write deadline.
	t.Run("Synthetic100ContinueWriteBounded", func(t *testing.T) {
		pol, err := NewPolicyEngine(PolicyConfig{
			DefaultEgress: "allow",
			BlockPrivate:  boolPtr(false),
			InspectSNI:    boolPtr(true),
		})
		if err != nil {
			t.Fatalf("NewPolicyEngine: %v", err)
		}
		// Origin accepts connection and stays silent so Expect: 100-continue timer fires.
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("net.Listen: %v", err)
		}
		defer ln.Close()
		accepted := make(chan net.Conn, 1)
		go func() {
			c, err := ln.Accept()
			if err == nil {
				accepted <- c
			}
		}()
		defer func() {
			select {
			case c := <-accepted:
				_ = c.Close()
			default:
			}
		}()

		res := &stubResolver{records: map[string][]net.IP{"upload.example": {net.IPv4(93, 184, 216, 34)}}}
		h := NewEgressHandler(pol, NewFakeIPPool(), res, nil, EgressOptions{
			ExpectContinueTimeout:   25 * time.Millisecond,
			ResponseBodyIdleTimeout: 60 * time.Millisecond,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "tcp", ln.Addr().String())
			},
		})
		defer h.CloseAll()

		guestReq := "POST /data HTTP/1.1\r\nHost: upload.example\r\nExpect: 100-continue\r\nContent-Length: 4\r\n\r\n"
		stalledGuest := newR14WriteStallConn(guestReq)

		done := make(chan struct{})
		go func() {
			defer close(done)
			h.proxyInspectedHTTP(stalledGuest, "upload.example", netip.Addr{}, 80, "allow")
		}()

		select {
		case <-done:
		case <-time.After(1 * time.Second):
			_ = stalledGuest.Close()
			t.Fatalf("proxyInspectedHTTP hung writing synthetic 100 Continue to stalled guest")
		}
		stalledGuest.mu.Lock()
		errs := stalledGuest.writeErrs
		stalledGuest.mu.Unlock()
		if errs == 0 {
			t.Fatalf("expected stalled guest write to time out via SetWriteDeadline")
		}
	})

	// 3. TXT <character-string> boundaries preserved in DNSServer and wire DNS (UDP + TCP retry).
	t.Run("TXTSegmentBoundariesAndWireTCPFallback", func(t *testing.T) {
		// 3a. DNSServer.HandleQuery with RawTXTResolver preserves distinct chunks.
		pol, err := NewPolicyEngine(PolicyConfig{
			DefaultEgress: "allow",
			BlockPrivate:  boolPtr(false),
			InspectSNI:    boolPtr(false),
		})
		if err != nil {
			t.Fatalf("NewPolicyEngine: %v", err)
		}
		rawRes := &r14RawTXTResolver{
			txtSegments: map[string][][]string{
				"svc.example": {
					{"path=/api", "version=2"},
					{"standalone"},
				},
			},
		}
		dnsSrv := &DNSServer{policy: pol, fakeIPs: NewFakeIPPool(), resolver: rawRes}
		query, err := buildWireQuery(0x1234, "svc.example.", dnsmessage.TypeTXT)
		if err != nil {
			t.Fatalf("buildWireQuery: %v", err)
		}
		resp, err := dnsSrv.HandleQuery(context.Background(), query)
		if err != nil {
			t.Fatalf("HandleQuery TXT: %v", err)
		}
		ans, trunc, err := parseWireAnswer(resp, 0x1234, "svc.example.", dnsmessage.TypeTXT)
		if err != nil || trunc {
			t.Fatalf("parseWireAnswer: err=%v trunc=%v", err, trunc)
		}
		if len(ans.TXT) != 2 || len(ans.TXT[0]) != 2 || ans.TXT[0][0] != "path=/api" || ans.TXT[0][1] != "version=2" || len(ans.TXT[1]) != 1 || ans.TXT[1][0] != "standalone" {
			t.Fatalf("TXT segments corrupted: got %#v", ans.TXT)
		}

		// 3b. Wire DNS UDP server returning TC=1 triggers TCP retry and preserves multi-chunk TXT.
		udpPC, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("ListenPacket udp: %v", err)
		}
		defer udpPC.Close()
		udpPort := udpPC.LocalAddr().(*net.UDPAddr).Port
		tcpLn, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", udpPort))
		if err != nil {
			t.Skipf("could not bind matching TCP port %d: %v", udpPort, err)
		}
		defer tcpLn.Close()

		buildTXTReply := func(reqRaw []byte, truncated bool) []byte {
			var p dnsmessage.Parser
			hdr, _ := p.Start(reqRaw)
			q, _ := p.Question()
			b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
				ID:               hdr.ID,
				Response:         true,
				RecursionDesired: hdr.RecursionDesired,
				Truncated:        truncated,
				RCode:            dnsmessage.RCodeSuccess,
			})
			_ = b.StartQuestions()
			_ = b.Question(q)
			if !truncated {
				_ = b.StartAnswers()
				_ = b.TXTResource(
					dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET, TTL: 60},
					dnsmessage.TXTResource{TXT: []string{"k1=v1", "k2=v2"}},
				)
			}
			out, _ := b.Finish()
			return out
		}

		go func() {
			buf := make([]byte, 1024)
			n, addr, err := udpPC.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = udpPC.WriteTo(buildTXTReply(buf[:n], true), addr)
		}()
		var tcpUsed atomic.Bool
		go func() {
			conn, err := tcpLn.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			tcpUsed.Store(true)
			var lbuf [2]byte
			if _, err := io.ReadFull(conn, lbuf[:]); err != nil {
				return
			}
			qbuf := make([]byte, binary.BigEndian.Uint16(lbuf[:]))
			if _, err := io.ReadFull(conn, qbuf); err != nil {
				return
			}
			rep := buildTXTReply(qbuf, false)
			binary.BigEndian.PutUint16(lbuf[:], uint16(len(rep)))
			_, _ = writeAll(conn, lbuf[:], rep)
		}()

		srvAddr := fmt.Sprintf("127.0.0.1:%d", udpPort)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		wireAns, err := queryWireDNS(ctx, func(string) ([]string, error) {
			return []string{srvAddr}, nil
		}, "chunked.example.", dnsmessage.TypeTXT)
		if err != nil {
			t.Fatalf("queryWireDNS TCP fallback: %v", err)
		}
		if !tcpUsed.Load() {
			t.Fatalf("expected truncated UDP response to retry over TCP")
		}
		if len(wireAns.TXT) != 1 || len(wireAns.TXT[0]) != 2 || wireAns.TXT[0][0] != "k1=v1" || wireAns.TXT[0][1] != "k2=v2" {
			t.Fatalf("expected preserved TXT chunks [k1=v1 k2=v2], got %#v", wireAns.TXT)
		}
	})

	// 4. macOS scutil --dns split-DNS parsing, routing, order precedence, and mDNS fail-closed.
	t.Run("ScutilSplitDNSSelectionAndFailClosed", func(t *testing.T) {
		sample := `DNS configuration

resolver #1
  nameserver[0] : 192.168.1.1
  order    : 200000

resolver #2
  nameserver[0] : 100.100.100.100
  order    : 101000

resolver #3
  domain   : corp.internal.
  nameserver[0] : 10.10.0.53
  port     : 5353
  order    : 101002

resolver #4
  domain   : sub.corp.internal
  nameserver[0] : 10.20.0.53
  order    : 101005

resolver #5
  domain   : local
  options  : mdns
  order    : 300000

DNS configuration (for scoped queries)

resolver #1
  domain   : ignored.example
  nameserver[0] : 198.51.100.99
`
		parsed := parseScutilDNS(sample)
		if len(parsed) != 5 {
			t.Fatalf("expected 5 stanzas before scoped-queries section, got %d: %#v", len(parsed), parsed)
		}

		// Default query respects ascending order (101000 before 200000).
		srvs, scoped, err := selectScutilResolvers(parsed, "public.example")
		if err != nil || scoped || len(srvs) != 2 || srvs[0] != "100.100.100.100:53" || srvs[1] != "192.168.1.1:53" {
			t.Fatalf("unexpected default resolver selection: srvs=%v scoped=%v err=%v", srvs, scoped, err)
		}

		// Scoped domain uses its dedicated nameserver + custom port and excludes defaults.
		srvs, scoped, err = selectScutilResolvers(parsed, "api.corp.internal")
		if err != nil || !scoped || len(srvs) != 1 || srvs[0] != "10.10.0.53:5353" {
			t.Fatalf("unexpected corp.internal selection: srvs=%v scoped=%v err=%v", srvs, scoped, err)
		}

		// Longer suffix subdomain beats shorter parent domain even with higher order.
		srvs, scoped, err = selectScutilResolvers(parsed, "db.sub.corp.internal")
		if err != nil || !scoped || len(srvs) != 1 || srvs[0] != "10.20.0.53:53" {
			t.Fatalf("unexpected sub.corp.internal selection: srvs=%v scoped=%v err=%v", srvs, scoped, err)
		}

		// mDNS scoped domain fails closed instead of leaking to unscoped defaults.
		srvs, scoped, err = selectScutilResolvers(parsed, "printer.local")
		if err == nil || !scoped || len(srvs) != 0 {
			t.Fatalf("expected .local to fail closed, got srvs=%v scoped=%v err=%v", srvs, scoped, err)
		}

		// Reverse DNS name builder handles IPv4 and IPv6.
		r4, err := reverseDNSName("192.0.2.5")
		if err != nil || r4 != "5.2.0.192.in-addr.arpa." {
			t.Fatalf("reverseDNSName v4: got %q err=%v", r4, err)
		}
		r6, err := reverseDNSName("2001:db8::1")
		if err != nil || !strings.HasSuffix(r6, ".8.b.d.0.1.0.0.2.ip6.arpa.") || !strings.HasPrefix(r6, "1.0.0.0.") {
			t.Fatalf("reverseDNSName v6: got %q err=%v", r6, err)
		}
	})
}

type r15IPAddrResolver struct {
	addrs map[string][]net.IPAddr
}

func (r *r15IPAddrResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	key := normalizeDomain(host)
	if ips, ok := r.addrs[key]; ok {
		return ips, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func TestRound15Hardening(t *testing.T) {
	t.Run("stalled_initial_candidates_reach_healthy_final_candidate", func(t *testing.T) {
		pol, err := NewPolicyEngine(PolicyConfig{
			DefaultEgress: "deny",
			Egress: []EgressRule{
				{Action: "allow", Domains: []string{"multi.example"}, Protocol: "tcp", Ports: []int{443}},
			},
		})
		if err != nil {
			t.Fatalf("NewPolicyEngine: %v", err)
		}
		res := &r15IPAddrResolver{
			addrs: map[string][]net.IPAddr{
				"multi.example": {
					{IP: net.ParseIP("93.184.216.1")},
					{IP: net.ParseIP("93.184.216.2")},
					{IP: net.ParseIP("93.184.216.3")},
				},
			},
		}
		h := NewEgressHandler(pol, NewFakeIPPool(), res, nil, EgressOptions{
			UpstreamDialTimeout: 300 * time.Millisecond,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				if addr == "93.184.216.3:443" {
					c1, c2 := net.Pipe()
					_ = c2.Close()
					return c1, nil
				}
				<-ctx.Done()
				return nil, ctx.Err()
			},
		})

		flow := &activeFlow{proto: "tcp", domain: "multi.example", dstPort: 443, inspected: true, l7Host: "multi.example"}
		start := time.Now()
		conn, ip, _, err := h.dialDomainSafe(context.Background(), flow, "tcp", "multi.example", 443, true, "multi.example")
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("expected healthy 3rd candidate to succeed, got err=%v after %v", err, elapsed)
		}
		defer conn.Close()
		if ip.String() != "93.184.216.3" {
			t.Fatalf("expected dialed IP 93.184.216.3, got %s", ip)
		}
		if elapsed >= 350*time.Millisecond {
			t.Fatalf("expected total dial time under shared budget, took %v", elapsed)
		}
	})

	t.Run("explicit_cidr_domain_stalled_candidates_reach_healthy_final_candidate", func(t *testing.T) {
		inspectTrue := true
		var dialed []string
		var mu sync.Mutex
		eng, err := StartEngine(Config{
			ControlListen: "tcp:127.0.0.1:0",
			ControlToken:  "r15-cidr",
			Policy: PolicyConfig{
				DefaultEgress: "deny",
				InspectSNI:    &inspectTrue,
				Egress: []EgressRule{
					{Action: "allow", CIDRs: []string{"93.184.216.0/24"}, Protocol: "tcp", Ports: []int{443}},
					{Action: "allow", Domains: []string{"cidr.example"}, Protocol: "tcp", Ports: []int{443}},
				},
			},
		}, EngineOptions{
			SkipQemuLink: true,
			Resolver: &r15IPAddrResolver{
				addrs: map[string][]net.IPAddr{
					"cidr.example": {
						{IP: net.ParseIP("93.184.216.10")},
						{IP: net.ParseIP("93.184.216.11")},
						{IP: net.ParseIP("93.184.216.12")},
					},
				},
			},
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				mu.Lock()
				dialed = append(dialed, addr)
				mu.Unlock()
				if addr == "93.184.216.12:443" {
					c1, c2 := net.Pipe()
					go func() {
						defer c2.Close()
						_, _ = io.WriteString(c2, "ok-cidr")
					}()
					return c1, nil
				}
				<-ctx.Done()
				return nil, ctx.Err()
			},
		})
		if err != nil {
			t.Fatalf("StartEngine: %v", err)
		}
		defer eng.Close()
		eng.Egress.upstreamDialTimeout = 300 * time.Millisecond

		gs, cleanup := buildMockGuestStack(t, eng.ChEP)
		defer cleanup()

		rc, ips := queryGuestDNS(t, gs, "cidr.example", dnsmessage.TypeA)
		if rc != dnsmessage.RCodeSuccess || len(ips) != 1 {
			t.Fatalf("DNS cidr.example: rc=%v ips=%v", rc, ips)
		}
		c, err := gonet.DialTCP(gs, tcpip.FullAddress{
			NIC:  1,
			Addr: tcpip.AddrFrom4(ips[0].As4()),
			Port: 443,
		}, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatalf("guest DialTCP cidr.example:443 failed: %v", err)
		}
		defer c.Close()
		got, err := io.ReadAll(c)
		if err != nil || string(got) != "ok-cidr" {
			t.Fatalf("expected ok-cidr from healthy 3rd CIDR candidate, got %q err=%v", string(got), err)
		}
		mu.Lock()
		gotDialed := append([]string(nil), dialed...)
		mu.Unlock()
		foundHealthy := false
		for _, addr := range gotDialed {
			if addr == "93.184.216.12:443" {
				foundHealthy = true
				break
			}
		}
		if len(gotDialed) < 2 || gotDialed[0] != "93.184.216.10:443" || !foundHealthy {
			t.Fatalf("expected stalled 93.184.216.10:443 first and healthy 93.184.216.12:443 reached, got %v", gotDialed)
		}
	})

	t.Run("preserves_ipv6_zone_for_dial_while_policy_uses_unzoned_ip", func(t *testing.T) {
		bpFalse := false
		pol, err := NewPolicyEngine(PolicyConfig{
			DefaultEgress: "deny",
			BlockPrivate:  &bpFalse,
			Egress: []EgressRule{
				{Action: "allow", Domains: []string{"printer.local"}, CIDRs: []string{"fe80::/10"}, Protocol: "tcp", Ports: []int{8080}},
			},
		})
		if err != nil {
			t.Fatalf("NewPolicyEngine: %v", err)
		}
		var dialedAddr string
		res := &r15IPAddrResolver{
			addrs: map[string][]net.IPAddr{
				"printer.local": {{IP: net.ParseIP("fe80::1"), Zone: "en0"}},
			},
		}
		h := NewEgressHandler(pol, NewFakeIPPool(), res, nil, EgressOptions{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				dialedAddr = addr
				c1, c2 := net.Pipe()
				_ = c2.Close()
				return c1, nil
			},
		})

		flow := &activeFlow{proto: "tcp", domain: "printer.local", dstPort: 8080}
		conn, ip, _, err := h.dialDomainSafe(context.Background(), flow, "tcp", "printer.local", 8080, false, "")
		if err != nil {
			t.Fatalf("dialDomainSafe failed: %v", err)
		}
		defer conn.Close()
		if dialedAddr != "[fe80::1%en0]:8080" {
			t.Fatalf("expected dial address with zone [fe80::1%%en0]:8080, got %q", dialedAddr)
		}
		if ip.Zone() != "" || ip.String() != "fe80::1" {
			t.Fatalf("expected unzoned policy IP fe80::1, got %q", ip.String())
		}
	})

	t.Run("bounded_blocking_call_holds_permit_until_return", func(t *testing.T) {
		sem := make(chan struct{}, 1)
		release := make(chan struct{})
		started := make(chan struct{})

		ctx1, cancel1 := context.WithTimeout(context.Background(), 30*time.Millisecond)
		defer cancel1()
		_, err := runBoundedBlockingCall(ctx1, sem, func() (string, error) {
			close(started)
			<-release
			return "late", nil
		})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected DeadlineExceeded on timed-out blocking call, got %v", err)
		}
		<-started

		// Permit must remain occupied while the blocking call is still running.
		ctx2, cancel2 := context.WithTimeout(context.Background(), 40*time.Millisecond)
		defer cancel2()
		ranSecond := false
		_, err = runBoundedBlockingCall(ctx2, sem, func() (string, error) {
			ranSecond = true
			return "second", nil
		})
		if !errors.Is(err, context.DeadlineExceeded) || ranSecond {
			t.Fatalf("expected second call to block on permit until first finishes: err=%v ran=%v", err, ranSecond)
		}

		// Once the first call returns, the permit is released and a new call succeeds.
		close(release)
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			ctx3, cancel3 := context.WithTimeout(context.Background(), 50*time.Millisecond)
			val, err3 := runBoundedBlockingCall(ctx3, sem, func() (string, error) {
				return "ok", nil
			})
			cancel3()
			if err3 == nil && val == "ok" {
				return
			}
		}
		t.Fatalf("permit was not released after blocking call returned")
	})

	t.Run("udp_direct_ip_dial_failure_records_audit_event", func(t *testing.T) {
		dialDone := make(chan struct{}, 1)
		eng, err := StartEngine(Config{
			ControlListen: "tcp:127.0.0.1:0",
			ControlToken:  "r15-udp",
			Policy: PolicyConfig{
				DefaultEgress: "deny",
				Egress: []EgressRule{
					{Action: "allow", CIDRs: []string{"198.51.100.0/24"}, Protocol: "udp", Ports: []int{5353}},
				},
			},
		}, EngineOptions{
			SkipQemuLink: true,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				defer func() {
					select {
					case dialDone <- struct{}{}:
					default:
					}
				}()
				return nil, errors.New("simulated udp dial failure")
			},
		})
		if err != nil {
			t.Fatalf("StartEngine: %v", err)
		}
		defer eng.Close()

		gs, cleanup := buildMockGuestStack(t, eng.ChEP)
		defer cleanup()

		uc, err := gonet.DialUDP(gs, nil, &tcpip.FullAddress{
			NIC:  1,
			Addr: tcpip.AddrFrom4([4]byte{198, 51, 100, 7}),
			Port: 5353,
		}, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatalf("guest DialUDP: %v", err)
		}
		defer uc.Close()
		if _, err := uc.Write([]byte("ping")); err != nil {
			t.Fatalf("guest UDP Write: %v", err)
		}

		select {
		case <-dialDone:
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for UDP direct-IP dial attempt")
		}

		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			for _, ev := range eng.Policy.Events() {
				if ev.Protocol == "udp" && ev.Target == "198.51.100.7" && ev.Port == 5353 && !ev.Allowed && strings.Contains(ev.Reason, "dial failed") {
					return
				}
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("expected denied UDP dial-failed audit event, got events: %+v", eng.Policy.Events())
	})
}

type r16WireResolver struct {
	stubResolver
	wireFn func(ctx context.Context, name string, qtype dnsmessage.Type) (*wireDNSAnswer, error)
}

func (r *r16WireResolver) LookupTXT(context.Context, string) ([]string, error) {
	return nil, errors.New("unexpected fallback LookupTXT")
}
func (r *r16WireResolver) LookupMX(context.Context, string) ([]*net.MX, error) {
	return nil, errors.New("unexpected fallback LookupMX")
}
func (r *r16WireResolver) LookupSRV(context.Context, string, string, string) (string, []*net.SRV, error) {
	return "", nil, errors.New("unexpected fallback LookupSRV")
}
func (r *r16WireResolver) LookupNS(context.Context, string) ([]*net.NS, error) {
	return nil, errors.New("unexpected fallback LookupNS")
}
func (r *r16WireResolver) LookupCNAME(context.Context, string) (string, error) {
	return "", errors.New("unexpected fallback LookupCNAME")
}
func (r *r16WireResolver) LookupAddr(context.Context, string) ([]string, error) {
	return nil, errors.New("unexpected fallback LookupAddr")
}
func (r *r16WireResolver) LookupWireNonAddress(ctx context.Context, name string, qtype dnsmessage.Type) (*wireDNSAnswer, error) {
	return r.wireFn(ctx, name, qtype)
}

type r16FlakyListener struct {
	mu          sync.Mutex
	failures    int
	accepted    bool
	connToServe net.Conn
	closed      bool
	closedCh    chan struct{}
}

func (l *r16FlakyListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil, net.ErrClosed
	}
	if l.failures > 0 {
		l.failures--
		l.mu.Unlock()
		return nil, errors.New("transient EMFILE accept error")
	}
	if !l.accepted && l.connToServe != nil {
		l.accepted = true
		c := l.connToServe
		l.mu.Unlock()
		return c, nil
	}
	ch := l.closedCh
	l.mu.Unlock()
	<-ch
	return nil, net.ErrClosed
}

func (l *r16FlakyListener) Close() error {
	l.mu.Lock()
	if !l.closed {
		l.closed = true
		close(l.closedCh)
	}
	l.mu.Unlock()
	return nil
}

func (l *r16FlakyListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1} }

func TestRound16Hardening(t *testing.T) {
	t.Run("fake_ip_ptr_allowed_under_restricted_policy_and_non_in_class_notimp", func(t *testing.T) {
		var hostCalls atomic.Int32
		res := &r11FuncResolver{
			lookup: func(_ context.Context, host string) ([]net.IPAddr, error) {
				hostCalls.Add(1)
				if normalizeDomain(host) == "allowed.example" {
					return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
				}
				return nil, &net.DNSError{Name: host, IsNotFound: true}
			},
		}
		pol, err := NewPolicyEngine(PolicyConfig{
			DefaultEgress: "deny",
			Egress: []EgressRule{
				{Action: "allow", Domains: []string{"allowed.example"}, Ports: []int{443}, Protocol: "tcp"},
			},
		})
		if err != nil {
			t.Fatalf("NewPolicyEngine: %v", err)
		}
		fakeIPs := NewFakeIPPool()
		srv := &DNSServer{policy: pol, fakeIPs: fakeIPs, resolver: res}
		fakeIP, err := fakeIPs.Allocate("allowed.example")
		if err != nil {
			t.Fatalf("Allocate: %v", err)
		}
		oct := fakeIP.As4()
		ptrQName := fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa.", oct[3], oct[2], oct[1], oct[0])

		// 1. Fake-IP PTR works even under restricted policy without calling host DNS.
		qName, _ := dnsmessage.NewName(ptrQName)
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x1601, RecursionDesired: true})
		_ = b.StartQuestions()
		_ = b.Question(dnsmessage.Question{Name: qName, Type: dnsmessage.TypePTR, Class: dnsmessage.ClassINET})
		rawReq, _ := b.Finish()

		rawResp, err := srv.handleQuery(context.Background(), rawReq, 512)
		if err != nil {
			t.Fatalf("handleQuery PTR: %v", err)
		}
		var p dnsmessage.Parser
		hdr, err := p.Start(rawResp)
		if err != nil || hdr.RCode != dnsmessage.RCodeSuccess {
			t.Fatalf("expected NOERROR for fake-IP PTR under restricted policy, got rcode=%v err=%v", hdr.RCode, err)
		}
		_ = p.SkipAllQuestions()
		ah, err := p.AnswerHeader()
		if err != nil || ah.Type != dnsmessage.TypePTR {
			t.Fatalf("expected PTR answer, got ah=%+v err=%v", ah, err)
		}
		ptrRes, err := p.PTRResource()
		if err != nil || normalizeDomain(ptrRes.PTR.String()) != "allowed.example" {
			t.Fatalf("expected allowed.example PTR, got %+v err=%v", ptrRes, err)
		}
		if hostCalls.Load() != 0 {
			t.Fatalf("expected 0 host DNS calls for fake-IP PTR, got %d", hostCalls.Load())
		}

		// 2. Non-IN class (CHAOS) returns NOTIMP without calling host DNS.
		chaosName, _ := dnsmessage.NewName("version.bind.")
		cb := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x1602, RecursionDesired: true})
		_ = cb.StartQuestions()
		_ = cb.Question(dnsmessage.Question{Name: chaosName, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassCHAOS})
		chaosReq, _ := cb.Finish()
		chaosResp, err := srv.handleQuery(context.Background(), chaosReq, 512)
		if err != nil {
			t.Fatalf("handleQuery CHAOS: %v", err)
		}
		var cp dnsmessage.Parser
		chdr, err := cp.Start(chaosResp)
		if err != nil || chdr.RCode != dnsmessage.RCodeNotImplemented {
			t.Fatalf("expected NOTIMP for CHAOS query, got rcode=%v err=%v", chdr.RCode, err)
		}
		if hostCalls.Load() != 0 {
			t.Fatalf("expected 0 host DNS calls for CHAOS query, got %d", hostCalls.Load())
		}
	})

	t.Run("nat64_singleflight_and_fail_closed_on_transient_error", func(t *testing.T) {
		pol, err := NewPolicyEngine(PolicyConfig{
			DefaultEgress: "allow",
			BlockPrivate:  boolPtr(true),
		})
		if err != nil {
			t.Fatalf("NewPolicyEngine: %v", err)
		}
		var probes atomic.Int32
		probeStarted := make(chan struct{}, 2)
		releaseProbe := make(chan struct{})
		res := &r11FuncResolver{
			lookup: func(ctx context.Context, host string) ([]net.IPAddr, error) {
				switch normalizeDomain(host) {
				case "ipv4only.arpa":
					probes.Add(1)
					select {
					case probeStarted <- struct{}{}:
					default:
					}
					select {
					case <-releaseProbe:
					case <-ctx.Done():
						return nil, ctx.Err()
					}
					return nil, &net.DNSError{Err: "temporary resolver outage", Name: host, IsTemporary: true}
				case "v6only.example":
					return []net.IPAddr{{IP: net.ParseIP("2001:db8:64::a00:1")}}, nil
				case "dual.example":
					return []net.IPAddr{
						{IP: net.ParseIP("2001:db8:64::a00:1")},
						{IP: net.ParseIP("93.184.216.34")},
					}, nil
				default:
					return nil, &net.DNSError{Name: host, IsNotFound: true}
				}
			},
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer ln.Close()
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				_ = c.Close()
			}
		}()

		h := NewEgressHandler(pol, NewFakeIPPool(), res, nil, EgressOptions{
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, ln.Addr().String())
			},
		})
		defer h.CloseAll()

		// Launch two concurrent IPv6 probes: singleflight must run only ONE lookup,
		// and a cancelled waiter must return immediately without blocking on the slow probe.
		cancelCtx, cancelWaiter := context.WithCancel(context.Background())
		waiterDone := make(chan bool, 1)
		go func() {
			known := h.probeNAT64Prefixes(cancelCtx, []netip.Addr{netip.MustParseAddr("2001:db8:64::1")})
			waiterDone <- known
		}()
		<-probeStarted
		// Second waiter joins the same inflight probe while first is cancelled.
		waiter2Done := make(chan bool, 1)
		go func() {
			known := h.probeNAT64Prefixes(context.Background(), []netip.Addr{netip.MustParseAddr("2001:db8:64::2")})
			waiter2Done <- known
		}()
		time.Sleep(15 * time.Millisecond)
		cancelWaiter()
		select {
		case known := <-waiterDone:
			if known {
				t.Fatalf("cancelled waiter should see known=false")
			}
		case <-time.After(500 * time.Millisecond):
			t.Fatalf("cancelled NAT64 waiter blocked on inflight probe")
		}
		close(releaseProbe)
		if known := <-waiter2Done; known {
			t.Fatalf("transient ipv4only.arpa failure should return known=false")
		}
		if probes.Load() != 1 {
			t.Fatalf("expected singleflight to coalesce probes to 1, got %d", probes.Load())
		}

		// With NAT64 discovery inconclusive, IPv6-only domain must fail closed...
		flow6 := &activeFlow{proto: "tcp", domain: "v6only.example", dstPort: 8080}
		if conn, _, reason, derr := h.dialDomainSafe(context.Background(), flow6, "tcp", "v6only.example", 8080, false, ""); conn != nil || derr == nil || !strings.Contains(reason, "NAT64") {
			if conn != nil {
				_ = conn.Close()
			}
			t.Fatalf("expected NAT64 fail-closed for IPv6-only domain, got conn=%v reason=%q err=%v", conn, reason, derr)
		}

		// ...while a dual-stack domain skips the unclassified IPv6 candidate and succeeds on IPv4!
		flowDual := &activeFlow{proto: "tcp", domain: "dual.example", dstPort: 8080}
		conn, ip, _, derr := h.dialDomainSafe(context.Background(), flowDual, "tcp", "dual.example", 8080, false, "")
		if derr != nil || conn == nil || ip != netip.MustParseAddr("93.184.216.34") {
			if conn != nil {
				_ = conn.Close()
			}
			t.Fatalf("expected dual-stack domain to succeed on IPv4 while skipping unclassified IPv6, got ip=%v err=%v", ip, derr)
		}
		_ = conn.Close()
	})

	t.Run("twenty_candidates_and_family_interleaving_no_starvation", func(t *testing.T) {
		pol, err := NewPolicyEngine(PolicyConfig{
			DefaultEgress: "deny",
			Egress: []EgressRule{
				{Action: "allow", Domains: []string{"many.example"}, Ports: []int{443}, Protocol: "tcp"},
			},
		})
		if err != nil {
			t.Fatalf("NewPolicyEngine: %v", err)
		}
		ips := make([]net.IP, 0, 20)
		for i := 1; i <= 20; i++ {
			ips = append(ips, net.IPv4(93, 184, 216, byte(i)))
		}
		res := &stubResolver{records: map[string][]net.IP{"many.example": ips}}

		// Exercise 20-candidate budget splitting and non-starvation deterministically
		// without sleeping on 19 real timers (which can starve a live loopback dial
		// under CI -race load).
		const overallBudget = 10 * time.Second
		var mu sync.Mutex
		var attempted []string
		var firstSubBudget time.Duration
		var lastSubBudget time.Duration
		var pipePeer net.Conn
		h := NewEgressHandler(pol, NewFakeIPPool(), res, nil, EgressOptions{
			UpstreamDialTimeout: overallBudget,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				dl, ok := ctx.Deadline()
				if !ok {
					t.Errorf("candidate %s dialed without deadline", addr)
					return nil, context.DeadlineExceeded
				}
				rem := time.Until(dl)
				mu.Lock()
				attempted = append(attempted, addr)
				attemptNum := len(attempted)
				if attemptNum == 1 {
					firstSubBudget = rem
				}
				if strings.HasPrefix(addr, "93.184.216.20:") {
					lastSubBudget = rem
					c1, c2 := net.Pipe()
					pipePeer = c2
					mu.Unlock()
					return c1, nil
				}
				mu.Unlock()
				// Each non-final candidate must receive a strictly bounded sub-deadline
				// so stalled initial records cannot consume the full dial timeout.
				if rem > overallBudget/2+500*time.Millisecond {
					t.Errorf("candidate %d (%s) received unbounded sub-deadline %v out of %v", attemptNum, addr, rem, overallBudget)
				}
				return nil, context.DeadlineExceeded
			},
		})
		defer h.CloseAll()

		flow := &activeFlow{proto: "tcp", domain: "many.example", dstPort: 443, inspected: true, l7Host: "many.example"}
		conn, ip, reason, derr := h.dialDomainSafe(context.Background(), flow, "tcp", "many.example", 443, true, "many.example")
		if derr != nil || conn == nil || ip != netip.MustParseAddr("93.184.216.20") {
			if conn != nil {
				_ = conn.Close()
			}
			if pipePeer != nil {
				_ = pipePeer.Close()
			}
			t.Fatalf("expected 20th candidate to succeed without starvation, got ip=%v reason=%q err=%v", ip, reason, derr)
		}
		_ = conn.Close()
		if pipePeer != nil {
			_ = pipePeer.Close()
		}
		if len(attempted) != 20 {
			t.Fatalf("expected 20 candidate dial attempts, got %d", len(attempted))
		}
		// Candidate 1 out of 20 should get ~1/20 of the 10s budget (~500ms), while
		// candidate 20 receives the remaining multi-second budget once fast failures return it.
		if firstSubBudget > 2*time.Second {
			t.Fatalf("expected candidate 1 sub-deadline to be capped (~500ms), got %v", firstSubBudget)
		}
		if lastSubBudget < overallBudget/2 {
			t.Fatalf("expected candidate 20 to retain ample remaining budget, got %v", lastSubBudget)
		}

		// Also verify a live loopback TCP dial through dialDomainSafe with a generous
		// budget isolated from multi-candidate timer races.
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer ln.Close()
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				_ = c.Close()
			}
		}()
		liveRes := &stubResolver{records: map[string][]net.IP{"many.example": {net.IPv4(93, 184, 216, 20)}}}
		liveH := NewEgressHandler(pol, NewFakeIPPool(), liveRes, nil, EgressOptions{
			UpstreamDialTimeout: 5 * time.Second,
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, ln.Addr().String())
			},
		})
		defer liveH.CloseAll()
		liveConn, liveIP, liveReason, liveErr := liveH.dialDomainSafe(context.Background(), flow, "tcp", "many.example", 443, true, "many.example")
		if liveErr != nil || liveConn == nil || liveIP != netip.MustParseAddr("93.184.216.20") {
			if liveConn != nil {
				_ = liveConn.Close()
			}
			t.Fatalf("live loopback dialDomainSafe failed: ip=%v reason=%q err=%v", liveIP, liveReason, liveErr)
		}
		_ = liveConn.Close()

		// Verify family interleaving puts IPv4 right after the first IPv6 candidate.
		mixed := []dialCandidate{
			{ip: netip.MustParseAddr("2001:db8::1")},
			{ip: netip.MustParseAddr("2001:db8::2")},
			{ip: netip.MustParseAddr("2001:db8::3")},
			{ip: netip.MustParseAddr("93.184.216.1")},
		}
		got := interleaveAddressFamilies(mixed)
		if got[0].ip != netip.MustParseAddr("2001:db8::1") || got[1].ip != netip.MustParseAddr("93.184.216.1") {
			t.Fatalf("expected interleaved [v6, v4, v6, v6], got %+v", got)
		}
	})

	t.Run("direct_ip_dials_honor_upstream_dial_timeout", func(t *testing.T) {
		var observedDeadline atomic.Bool
		eng, err := StartEngine(Config{
			ControlListen: "tcp:127.0.0.1:0",
			ControlToken:  "r16-direct-timeout",
			Policy: PolicyConfig{
				DefaultEgress: "deny",
				Egress: []EgressRule{
					{Action: "allow", CIDRs: []string{"198.51.100.0/24"}, Protocol: "tcp", Ports: []int{9000}},
				},
			},
		}, EngineOptions{
			SkipQemuLink: true,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				if _, ok := ctx.Deadline(); ok {
					observedDeadline.Store(true)
				}
				<-ctx.Done()
				return nil, ctx.Err()
			},
		})
		if err != nil {
			t.Fatalf("StartEngine: %v", err)
		}
		defer eng.Close()
		eng.Egress.upstreamDialTimeout = 80 * time.Millisecond

		gs, cleanup := buildMockGuestStack(t, eng.ChEP)
		defer cleanup()

		start := time.Now()
		c, err := gonet.DialTCP(gs, tcpip.FullAddress{
			NIC:  1,
			Addr: tcpip.AddrFrom4([4]byte{198, 51, 100, 9}),
			Port: 9000,
		}, ipv4.ProtocolNumber)
		elapsed := time.Since(start)
		if err == nil {
			_ = c.Close()
			t.Fatalf("expected direct-IP dial to time out")
		}
		if !observedDeadline.Load() {
			t.Fatalf("expected direct-IP dial context to carry an explicit deadline")
		}
		if elapsed > 2*time.Second {
			t.Fatalf("direct-IP dial took %v instead of ~80ms", elapsed)
		}
	})

	t.Run("tcp_idle_timeout_tears_down_silent_splice_and_preserves_one_way_stream", func(t *testing.T) {
		// Silent connection closes after idle timeout.
		a1, a2 := net.Pipe()
		b1, b2 := net.Pipe()
		defer a2.Close()
		defer b2.Close()

		done := make(chan struct{})
		go func() {
			spliceBidirectionalWithIdle(a1, b1, 80*time.Millisecond)
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(1 * time.Second):
			t.Fatalf("silent TCP splice did not close after idle timeout")
		}

		// Active one-way stream stays open across multiple idle intervals.
		c1, c2 := net.Pipe()
		d1, d2 := net.Pipe()
		defer c2.Close()
		defer d2.Close()

		done2 := make(chan struct{})
		go func() {
			spliceBidirectionalWithIdle(c1, d1, 80*time.Millisecond)
			close(done2)
		}()
		buf := make([]byte, 4)
		for i := 0; i < 4; i++ {
			time.Sleep(35 * time.Millisecond)
			if _, err := c2.Write([]byte("ping")); err != nil {
				t.Fatalf("one-way write %d failed prematurely: %v", i, err)
			}
			if _, err := io.ReadFull(d2, buf); err != nil {
				t.Fatalf("one-way read %d failed prematurely: %v", i, err)
			}
		}
		_ = c2.Close()
		_ = d2.Close()
		select {
		case <-done2:
		case <-time.After(1 * time.Second):
			t.Fatalf("one-way splice did not exit after peer close")
		}
	})

	t.Run("wire_non_address_preserves_ttl_and_nxdomain", func(t *testing.T) {
		pol, err := NewPolicyEngine(PolicyConfig{
			DefaultEgress: "allow",
			BlockPrivate:  boolPtr(false),
			InspectSNI:    boolPtr(false),
		})
		if err != nil {
			t.Fatalf("NewPolicyEngine: %v", err)
		}
		res := &r16WireResolver{
			wireFn: func(_ context.Context, name string, qtype dnsmessage.Type) (*wireDNSAnswer, error) {
				if normalizeDomain(name) == "missing.example" {
					return nil, &wireNXDOMAINError{name: name}
				}
				return &wireDNSAnswer{
					RCode:  dnsmessage.RCodeSuccess,
					TXT:    [][]string{{"v=spf1", " ~all"}},
					TXTTTL: []uint32{42},
				}, nil
			},
		}
		srv := &DNSServer{policy: pol, fakeIPs: NewFakeIPPool(), resolver: res}

		// 1. Upstream TTL=42 preserved verbatim.
		txtName, _ := dnsmessage.NewName("txt.example.")
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x1603, RecursionDesired: true})
		_ = b.StartQuestions()
		_ = b.Question(dnsmessage.Question{Name: txtName, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET})
		req, _ := b.Finish()
		resp, err := srv.handleQuery(context.Background(), req, 512)
		if err != nil {
			t.Fatalf("handleQuery TXT: %v", err)
		}
		var p dnsmessage.Parser
		hdr, err := p.Start(resp)
		if err != nil || hdr.RCode != dnsmessage.RCodeSuccess {
			t.Fatalf("expected NOERROR, got %v err=%v", hdr.RCode, err)
		}
		_ = p.SkipAllQuestions()
		ah, err := p.AnswerHeader()
		if err != nil || ah.TTL != 42 {
			t.Fatalf("expected upstream TTL=42, got TTL=%d err=%v", ah.TTL, err)
		}

		// 2. Explicit wire NXDOMAIN preserved as RCodeNameError.
		nxName, _ := dnsmessage.NewName("missing.example.")
		nb := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x1604, RecursionDesired: true})
		_ = nb.StartQuestions()
		_ = nb.Question(dnsmessage.Question{Name: nxName, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET})
		nxReq, _ := nb.Finish()
		nxResp, err := srv.handleQuery(context.Background(), nxReq, 512)
		if err != nil {
			t.Fatalf("handleQuery NXDOMAIN: %v", err)
		}
		var np dnsmessage.Parser
		nhdr, err := np.Start(nxResp)
		if err != nil || nhdr.RCode != dnsmessage.RCodeNameError {
			t.Fatalf("expected NXDOMAIN, got %v err=%v", nhdr.RCode, err)
		}
	})

	t.Run("qemu_link_retries_transient_accept_errors", func(t *testing.T) {
		serverEnd, clientEnd := net.Pipe()
		defer clientEnd.Close()
		flaky := &r16FlakyListener{
			failures:    2,
			connToServe: serverEnd,
			closedCh:    make(chan struct{}),
		}
		chEP := channel.New(16, DefaultMTU+header.EthernetMinimumSize, tcpip.LinkAddress([]byte{0x02, 0, 0, 0, 0, 1}))
		defer chEP.Close()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		link := &QemuStreamLink{
			listener:     flaky,
			chEP:         chEP,
			peerVerifier: func(net.Conn, int) error { return nil },
			peerReady:    make(chan struct{}),
		}
		link.wg.Add(1)
		done := make(chan struct{})
		go func() {
			link.acceptLoop(ctx)
			close(done)
		}()
		// Close clientEnd once accepted so Run() terminates cleanly.
		_ = clientEnd.SetWriteDeadline(time.Now().Add(time.Second))
		// Write a minimal 0-length frame or close after accept succeeds.
		time.Sleep(50 * time.Millisecond)
		_ = clientEnd.Close()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatalf("QemuLink did not recover from transient Accept errors")
		}
		flaky.mu.Lock()
		accepted := flaky.accepted
		flaky.mu.Unlock()
		if !accepted {
			t.Fatalf("expected QemuLink to accept connection after transient Accept errors")
		}
	})

	t.Run("duplicate_ingress_id_returns_409_conflict", func(t *testing.T) {
		eng, err := StartEngine(Config{
			ControlListen: "tcp:127.0.0.1:0",
			ControlToken:  "r16-dup-ing",
			Policy:        PolicyConfig{DefaultEgress: "deny"},
		}, EngineOptions{SkipQemuLink: true})
		if err != nil {
			t.Fatalf("StartEngine: %v", err)
		}
		defer eng.Close()

		body := `{"id":"dup-web","protocol":"tcp","host_address":"127.0.0.1","host_port":0,"guest_port":8000,"allow_from":["127.0.0.1/32"]}`
		doPost := func() int {
			req, _ := http.NewRequest(http.MethodPost, "http://"+eng.Control.Addr()+"/ingress", strings.NewReader(body))
			req.Header.Set("Authorization", "Bearer r16-dup-ing")
			req.Header.Set("Content-Type", "application/json")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("POST /ingress: %v", err)
			}
			_ = resp.Body.Close()
			return resp.StatusCode
		}
		if code := doPost(); code != http.StatusCreated {
			t.Fatalf("first POST expected 201, got %d", code)
		}
		if code := doPost(); code != http.StatusConflict {
			t.Fatalf("duplicate POST expected 409 Conflict, got %d", code)
		}
	})
}

func TestRound17Hardening(t *testing.T) {
	t.Run("NAT64AndTransitionEmbeddedIPv4MatchesCIDRDenyAndAllow", func(t *testing.T) {
		pol, err := NewPolicyEngine(PolicyConfig{
			DefaultEgress: "allow",
			BlockPrivate:  boolPtr(false),
			NAT64Prefixes: []string{"fd00:64:ff9b::/96"},
			Egress: []EgressRule{
				{Action: "deny", CIDRs: []string{"203.0.113.0/24"}, Protocol: "tcp", Ports: []int{443}},
			},
		})
		if err != nil {
			t.Fatalf("NewPolicyEngine: %v", err)
		}
		deniedTargets := []string{
			"203.0.113.5",                          // direct IPv4
			"64:ff9b::cb00:7105",                   // well-known NAT64
			"fd00:64:ff9b::cb00:7105",              // configured RFC 6052 NAT64
			"2002:cb00:7105::1",                    // 6to4
			"2001:0:cb00:7105:0:0:0:1",             // Teredo server = 203.0.113.5
			"2001:0:4136:e378:8000:63bf:34ff:8efa", // Teredo client = ^0x34ff8efa = 203.0.113.5
			"::cb00:7105",                          // IPv4-compatible IPv6
		}
		for _, raw := range deniedTargets {
			ip := netip.MustParseAddr(raw)
			if dec := pol.EvaluateIP(ip, "tcp", 443); dec.Allowed {
				t.Errorf("EvaluateIP(%s): expected deny, got allow (%s)", raw, dec.Reason)
			}
			if dec := pol.EvaluateDomainAndIP("example.com", ip, "tcp", 443); dec.Allowed {
				t.Errorf("EvaluateDomainAndIP(%s): expected deny, got allow (%s)", raw, dec.Reason)
			}
			if dec := pol.EvaluateResolvedIP(ip, "tcp", 443, -1); dec.Allowed {
				t.Errorf("EvaluateResolvedIP(%s): expected deny, got allow (%s)", raw, dec.Reason)
			}
		}

		// IPv6 ::1 must not be misclassified as IPv4-compatible 0.0.0.1 under 0.0.0.0/8.
		polAllowV4, err := NewPolicyEngine(PolicyConfig{
			DefaultEgress: "deny",
			BlockPrivate:  boolPtr(true),
			NAT64Prefixes: []string{"2606:4700:64::/96", "fd00:64:ff9b::/96"},
			Egress: []EgressRule{
				{Action: "allow", CIDRs: []string{"93.184.216.0/24"}, Protocol: "tcp", Ports: []int{443}},
				{Action: "allow", CIDRs: []string{"64:ff9b::/96", "10.0.0.0/8"}, Protocol: "tcp", Ports: []int{8443}},
				{Action: "allow", CIDRs: []string{"0.0.0.0/0"}, Protocol: "tcp", Ports: []int{80}},
			},
		})
		if err != nil {
			t.Fatalf("NewPolicyEngine allow: %v", err)
		}
		if !polAllowV4.EvaluateIP(netip.MustParseAddr("64:ff9b::93.184.216.34"), "tcp", 443).Allowed {
			t.Errorf("expected NAT64 well-known IPv4 allow to match 93.184.216.0/24")
		}
		if !polAllowV4.EvaluateIP(netip.MustParseAddr("2606:4700:64::93.184.216.34"), "tcp", 443).Allowed {
			t.Errorf("expected configured public NAT64 IPv4 allow to match 93.184.216.0/24")
		}
		if polAllowV4.EvaluateIP(netip.MustParseAddr("fd00:64:ff9b::93.184.216.34"), "tcp", 443).Allowed {
			t.Errorf("ULA NAT64 prefix must remain blocked under block_private=true for public IPv4 CIDR allow")
		}
		if polAllowV4.EvaluateIP(netip.MustParseAddr("2002:5db8:d822::1"), "tcp", 443).Allowed {
			t.Errorf("6to4 address must not be implicitly allowed by IPv4 CIDR allow rule")
		}
		if !polAllowV4.EvaluateIP(netip.MustParseAddr("64:ff9b::10.0.0.5"), "tcp", 8443).Allowed {
			t.Errorf("expected specific private IPv4 10.0.0.0/8 to outrank broad 64:ff9b::/96")
		}
		if polAllowV4.EvaluateIP(netip.MustParseAddr("64:ff9b::169.254.169.254"), "tcp", 80).Allowed {
			t.Errorf("broad 0.0.0.0/0 must not bypass block_private for NAT64 IMDS")
		}
		if polAllowV4.EvaluateIP(netip.MustParseAddr("64:ff9b::127.0.0.1"), "tcp", 80).Allowed {
			t.Errorf("broad 0.0.0.0/0 must not bypass loopback deny for NAT64 loopback")
		}
		if polAllowV4.EvaluateIP(netip.MustParseAddr("::1"), "tcp", 80).Allowed {
			t.Errorf("::1 must remain denied")
		}
	})

	t.Run("HalfClosedBackpressuredTCPWriteIdleTimeout", func(t *testing.T) {
		// Create two real loopback TCP pairs so CloseWrite() works and a stalled
		// peer causes Write() to block inside spliceBidirectionalWithIdle after
		// one copy half has already exited on EOF.
		mkPair := func() (*net.TCPConn, *net.TCPConn) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("Listen: %v", err)
			}
			defer ln.Close()
			acceptCh := make(chan *net.TCPConn, 1)
			go func() {
				c, err := ln.Accept()
				if err == nil {
					acceptCh <- c.(*net.TCPConn)
				}
			}()
			c1, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				t.Fatalf("Dial: %v", err)
			}
			c2 := <-acceptCh
			_ = c1.(*net.TCPConn).SetReadBuffer(4096)
			_ = c2.SetWriteBuffer(4096)
			return c1.(*net.TCPConn), c2
		}

		clientPeer, spliceA := mkPair()
		defer clientPeer.Close()
		defer spliceA.Close()
		serverPeer, spliceB := mkPair()
		defer serverPeer.Close()
		defer spliceB.Close()

		done := make(chan struct{})
		go func() {
			spliceBidirectionalWithIdle(spliceA, spliceB, 150*time.Millisecond)
			close(done)
		}()

		// Client half-closes its write side so the A->B pump exits on EOF.
		if err := clientPeer.CloseWrite(); err != nil {
			t.Fatalf("CloseWrite: %v", err)
		}
		// Drain the forwarded EOF on serverPeer so A->B definitely exited.
		var tmp [1]byte
		if _, err := serverPeer.Read(tmp[:]); err != io.EOF {
			t.Fatalf("expected EOF on serverPeer, got %v", err)
		}

		// Flood serverPeer->spliceB while clientPeer NEVER reads, forcing B->A's
		// Write(spliceA) to block on TCP backpressure.
		writerDone := make(chan struct{})
		go func() {
			defer close(writerDone)
			chunk := bytes.Repeat([]byte("X"), 64*1024)
			for i := 0; i < 256; i++ {
				if _, err := serverPeer.Write(chunk); err != nil {
					return
				}
			}
		}()

		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatalf("spliceBidirectionalWithIdle hung on half-closed backpressured TCP write")
		}
		_ = serverPeer.Close()
		<-writerDone
	})

	t.Run("WireDNSCNAMECyclesReturnSERVFAIL", func(t *testing.T) {
		buildCNAMEReply := func(reqRaw []byte, pairs [][2]string) []byte {
			var p dnsmessage.Parser
			hdr, _ := p.Start(reqRaw)
			q, _ := p.Question()
			b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
				ID:               hdr.ID,
				Response:         true,
				RecursionDesired: hdr.RecursionDesired,
				RCode:            dnsmessage.RCodeSuccess,
			})
			_ = b.StartQuestions()
			_ = b.Question(q)
			_ = b.StartAnswers()
			for _, pair := range pairs {
				owner, _ := dnsmessage.NewName(pair[0])
				target, _ := dnsmessage.NewName(pair[1])
				_ = b.CNAMEResource(
					dnsmessage.ResourceHeader{Name: owner, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET, TTL: 60},
					dnsmessage.CNAMEResource{CNAME: target},
				)
			}
			out, _ := b.Finish()
			return out
		}

		// 1. Single-answer CNAME loop (a -> b -> a).
		qSingle, err := buildWireQuery(0x4141, "a.loop.example.", dnsmessage.TypeTXT)
		if err != nil {
			t.Fatalf("buildWireQuery: %v", err)
		}
		replySingle := buildCNAMEReply(qSingle, [][2]string{
			{"a.loop.example.", "b.loop.example."},
			{"b.loop.example.", "a.loop.example."},
		})
		if _, _, err := parseWireAnswer(replySingle, 0x4141, "a.loop.example.", dnsmessage.TypeTXT); err == nil {
			t.Fatalf("expected error on single-answer CNAME cycle")
		}

		// 2. Cross-hop CNAME loop across two upstream responses (a -> b, then b -> a).
		udpPC, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("ListenPacket: %v", err)
		}
		defer udpPC.Close()
		go func() {
			buf := make([]byte, 1024)
			for {
				n, addr, err := udpPC.ReadFrom(buf)
				if err != nil {
					return
				}
				var p dnsmessage.Parser
				if _, err := p.Start(buf[:n]); err != nil {
					continue
				}
				q, err := p.Question()
				if err != nil {
					continue
				}
				if normalizeDomain(q.Name.String()) == "a.hop.example" {
					_, _ = udpPC.WriteTo(buildCNAMEReply(buf[:n], [][2]string{{"a.hop.example.", "b.hop.example."}}), addr)
				} else {
					_, _ = udpPC.WriteTo(buildCNAMEReply(buf[:n], [][2]string{{"b.hop.example.", "a.hop.example."}}), addr)
				}
			}
		}()

		srvAddr := udpPC.LocalAddr().String()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if _, err := queryWireDNS(ctx, func(string) ([]string, error) {
			return []string{srvAddr}, nil
		}, "a.hop.example.", dnsmessage.TypeTXT); err == nil {
			t.Fatalf("expected error on cross-hop CNAME cycle (must become SERVFAIL, not NOERROR)")
		}
	})

	t.Run("ResolvConfUseVCDialsTCPDirectly", func(t *testing.T) {
		cfg := parseResolvConfDetails(`
# comment with options use-vc
nameserver 127.0.0.1
options edns0 timeout:2 use-vc
`)
		if !cfg.useVC {
			t.Fatalf("expected useVC=true from resolv.conf options line")
		}
		if len(cfg.servers) != 1 || cfg.servers[0] != "127.0.0.1:53" {
			t.Fatalf("unexpected servers: %v", cfg.servers)
		}
		cfgNoVC := parseResolvConfDetails("nameserver 127.0.0.1\noptions edns0 # use-vc\n")
		if cfgNoVC.useVC {
			t.Fatalf("commented use-vc must not enable useVC")
		}

		// Start a TCP-only DNS server (no UDP socket on the same port).
		tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("Listen tcp: %v", err)
		}
		defer tcpLn.Close()

		go func() {
			conn, err := tcpLn.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			var lenBuf [2]byte
			if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
				return
			}
			qlen := binary.BigEndian.Uint16(lenBuf[:])
			qbuf := make([]byte, qlen)
			if _, err := io.ReadFull(conn, qbuf); err != nil {
				return
			}
			var p dnsmessage.Parser
			hdr, err := p.Start(qbuf)
			if err != nil {
				return
			}
			q, err := p.Question()
			if err != nil {
				return
			}
			b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
				ID:                 hdr.ID,
				Response:           true,
				RecursionAvailable: true,
				RCode:              dnsmessage.RCodeSuccess,
			})
			_ = b.StartQuestions()
			_ = b.Question(q)
			_ = b.StartAnswers()
			_ = b.TXTResource(dnsmessage.ResourceHeader{
				Name:  q.Name,
				Type:  dnsmessage.TypeTXT,
				Class: dnsmessage.ClassINET,
				TTL:   45,
			}, dnsmessage.TXTResource{TXT: []string{"tcp-only-ok"}})
			resp, err := b.Finish()
			if err != nil {
				return
			}
			var outLen [2]byte
			binary.BigEndian.PutUint16(outLen[:], uint16(len(resp)))
			_, _ = conn.Write(outLen[:])
			_, _ = conn.Write(resp)
		}()

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		ans, err := queryWireDNSWithTransport(ctx, func(string) ([]string, error) {
			return []string{tcpLn.Addr().String()}, nil
		}, "vc.example.com.", dnsmessage.TypeTXT, true)
		if err != nil {
			t.Fatalf("useVC TCP query failed: %v", err)
		}
		if len(ans.TXT) != 1 || len(ans.TXT[0]) != 1 || ans.TXT[0][0] != "tcp-only-ok" {
			t.Fatalf("unexpected TXT answer: %+v", ans)
		}
		if len(ans.TXTTTL) != 1 || ans.TXTTTL[0] != 45 {
			t.Fatalf("unexpected TXT TTL: %+v", ans.TXTTTL)
		}
	})

	t.Run("FlattenWindowsTXTRecordsClampsCNAMETTL", func(t *testing.T) {
		// 1. Direct TXT preserves its TTL.
		direct := flattenWindowsTXTRecords("direct.example.com.", []windowsDNSRecord{
			{name: "direct.example.com", rtype: winDNSTypeTEXT, ttl: 300, txtSegs: []string{"v=1"}},
		})
		if len(direct.TXTTTL) != 1 || direct.TXTTTL[0] != 300 {
			t.Fatalf("direct TXT TTL=%v, want [300]", direct.TXTTTL)
		}

		// 2. Multi-hop CNAME chain preserves chain hops and clamps terminal TXT TTL to shortest hop.
		chained := flattenWindowsTXTRecords("alias.example.com.", []windowsDNSRecord{
			{name: "alias.example.com", rtype: winDNSTypeCNAME, ttl: 60, cname: "mid.example.com"},
			{name: "mid.example.com", rtype: winDNSTypeCNAME, ttl: 15, cname: "target.example.com"},
			{name: "target.example.com", rtype: winDNSTypeTEXT, ttl: 3600, txtSegs: []string{"v=2"}},
		})
		if len(chained.TXTTTL) != 1 || chained.TXTTTL[0] != 15 {
			t.Fatalf("chained TXT TTL=%v, want [15]", chained.TXTTTL)
		}
		if len(chained.CNAMEChain) != 2 ||
			chained.CNAMEChain[0].Owner != "alias.example.com." || chained.CNAMEChain[0].Target != "mid.example.com." || chained.CNAMEChain[0].TTL != 60 ||
			chained.CNAMEChain[1].Owner != "mid.example.com." || chained.CNAMEChain[1].Target != "target.example.com." || chained.CNAMEChain[1].TTL != 15 {
			t.Fatalf("chained CNAMEChain=%+v, want 2 hops to target.example.com.", chained.CNAMEChain)
		}

		// 3. Flattened cached response without intermediate CNAME clamps unmatched owner TTL to 0.
		unlinked := flattenWindowsTXTRecords("alias.example.com.", []windowsDNSRecord{
			{name: "target.example.com", rtype: winDNSTypeTEXT, ttl: 3600, txtSegs: []string{"v=3"}},
		})
		if len(unlinked.TXTTTL) != 1 || unlinked.TXTTTL[0] != 0 || len(unlinked.CNAMEChain) != 0 {
			t.Fatalf("unlinked TXT TTL=%v CNAMEChain=%+v, want [0] and empty chain", unlinked.TXTTTL, unlinked.CNAMEChain)
		}

		// 4. CNAME loop clamps TTL to 0 and emits no synthetic CNAME chain.
		looped := flattenWindowsTXTRecords("a.example.com.", []windowsDNSRecord{
			{name: "a.example.com", rtype: winDNSTypeCNAME, ttl: 60, cname: "b.example.com"},
			{name: "b.example.com", rtype: winDNSTypeCNAME, ttl: 60, cname: "a.example.com"},
			{name: "b.example.com", rtype: winDNSTypeTEXT, ttl: 120, txtSegs: []string{"v=4"}},
		})
		if len(looped.TXTTTL) != 1 || looped.TXTTTL[0] != 0 || len(looped.CNAMEChain) != 0 {
			t.Fatalf("looped TXT TTL=%v CNAMEChain=%+v, want [0] and empty chain", looped.TXTTTL, looped.CNAMEChain)
		}
	})

	t.Run("DefaultIdleAndHTTPHeaderTimeoutsDisabledUnlessConfigured", func(t *testing.T) {
		pe, err := NewPolicyEngine(PolicyConfig{DefaultEgress: "allow"})
		if err != nil {
			t.Fatalf("NewPolicyEngine: %v", err)
		}
		eh := NewEgressHandler(pe, NewFakeIPPool(), &stubResolver{}, nil)
		defer eh.CloseAll()
		if eh.tcpIdleTimeout != 0 {
			t.Fatalf("default EgressHandler.tcpIdleTimeout = %v, want 0", eh.tcpIdleTimeout)
		}
		if eh.httpResponseHeaderTimeout != 0 {
			t.Fatalf("default EgressHandler.httpResponseHeaderTimeout = %v, want 0", eh.httpResponseHeaderTimeout)
		}

		ehCustom := NewEgressHandler(pe, NewFakeIPPool(), &stubResolver{}, nil, EgressOptions{
			TCPIdleTimeout:            2 * time.Second,
			HTTPResponseHeaderTimeout: 3 * time.Second,
		})
		defer ehCustom.CloseAll()
		if ehCustom.tcpIdleTimeout != 2*time.Second {
			t.Fatalf("custom tcpIdleTimeout = %v, want 2s", ehCustom.tcpIdleTimeout)
		}
		if ehCustom.httpResponseHeaderTimeout != 3*time.Second {
			t.Fatalf("custom httpResponseHeaderTimeout = %v, want 3s", ehCustom.httpResponseHeaderTimeout)
		}

		im := NewIngressManager(nil, 1, netip.MustParseAddr("10.0.2.15"), pe)
		if im.tcpIdleTimeout != 0 {
			t.Fatalf("default IngressManager.tcpIdleTimeout = %v, want 0", im.tcpIdleTimeout)
		}
	})

	t.Run("GuestResetDuringSilentFirstResponseHeaderReclaimsUpstream", func(t *testing.T) {
		// With default zero HTTPResponseHeaderTimeout, a guest TCP RST while waiting
		// for a silent origin's first response headers must immediately close the
		// upstream socket and return from proxyInspectedHTTP, whereas a clean guest
		// half-close (FIN) must still receive a delayed response.
		upLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen upstream: %v", err)
		}
		defer upLn.Close()

		reqReceived := make(chan struct{}, 2)
		upClosed := make(chan struct{}, 2)
		releaseDelayed := make(chan struct{})
		go func() {
			for {
				c, err := upLn.Accept()
				if err != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					br := bufio.NewReader(conn)
					req, err := http.ReadRequest(br)
					if err != nil {
						return
					}
					select {
					case reqReceived <- struct{}{}:
					default:
					}
					if req.URL.Path == "/delayed" {
						<-releaseDelayed
						_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
						return
					}
					// Silent origin: never writes headers until proxy closes upstream.
					var b [1]byte
					_, _ = conn.Read(b[:])
					select {
					case upClosed <- struct{}{}:
					default:
					}
				}(c)
			}
		}()

		inspectTrue := true
		pol, err := NewPolicyEngine(PolicyConfig{
			DefaultEgress: "deny",
			InspectSNI:    &inspectTrue,
			Egress:        []EgressRule{{Action: "allow", Domains: []string{"silent.example"}, Ports: []int{80}}},
		})
		if err != nil {
			t.Fatalf("NewPolicyEngine: %v", err)
		}
		res := &stubResolver{records: map[string][]net.IP{"silent.example": {net.IPv4(93, 184, 216, 34)}}}
		h := NewEgressHandler(pol, NewFakeIPPool(), res, nil, EgressOptions{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "tcp", upLn.Addr().String())
			},
		})
		defer h.CloseAll()

		// Helper to create a real loopback TCP pair so SetLinger(0) sends a genuine RST
		// and CloseWrite() sends a genuine FIN.
		tcpPair := func() (client *net.TCPConn, server net.Conn) {
			t.Helper()
			ln, lerr := net.Listen("tcp", "127.0.0.1:0")
			if lerr != nil {
				t.Fatalf("listen guest pair: %v", lerr)
			}
			defer ln.Close()
			srvCh := make(chan net.Conn, 1)
			go func() {
				c, _ := ln.Accept()
				srvCh <- c
			}()
			c, derr := net.Dial("tcp", ln.Addr().String())
			if derr != nil {
				t.Fatalf("dial guest pair: %v", derr)
			}
			return c.(*net.TCPConn), <-srvCh
		}

		// (a) Guest sends GET /silent then aborts with TCP RST while origin is silent.
		guestClient, guestServer := tcpPair()
		proxyDone := make(chan struct{})
		go func() {
			defer close(proxyDone)
			h.proxyInspectedHTTP(guestServer, "silent.example", netip.Addr{}, 80, "allow")
		}()
		_, _ = io.WriteString(guestClient, "GET /silent HTTP/1.1\r\nHost: silent.example\r\n\r\n")
		select {
		case <-reqReceived:
		case <-time.After(2 * time.Second):
			t.Fatal("upstream did not receive GET /silent")
		}
		_ = guestClient.SetLinger(0)
		_ = guestClient.Close()

		select {
		case <-upClosed:
		case <-time.After(2 * time.Second):
			t.Fatal("upstream socket was not closed after guest TCP RST during silent header wait")
		}
		select {
		case <-proxyDone:
		case <-time.After(2 * time.Second):
			t.Fatal("proxyInspectedHTTP did not exit after guest TCP RST during silent header wait")
		}

		// (b) Guest sends GET /delayed and cleanly half-closes (FIN); response must still arrive.
		guestClient2, guestServer2 := tcpPair()
		proxyDone2 := make(chan struct{})
		go func() {
			defer close(proxyDone2)
			h.proxyInspectedHTTP(guestServer2, "silent.example", netip.Addr{}, 80, "allow")
		}()
		_, _ = io.WriteString(guestClient2, "GET /delayed HTTP/1.1\r\nHost: silent.example\r\nConnection: close\r\n\r\n")
		_ = guestClient2.CloseWrite()
		select {
		case <-reqReceived:
		case <-time.After(2 * time.Second):
			t.Fatal("upstream did not receive GET /delayed")
		}
		// Give the reset watcher time to observe FIN/EOF before origin replies.
		time.Sleep(50 * time.Millisecond)
		close(releaseDelayed)

		_ = guestClient2.SetReadDeadline(time.Now().Add(2 * time.Second))
		respBytes, rerr := io.ReadAll(guestClient2)
		_ = guestClient2.Close()
		if rerr != nil {
			t.Fatalf("read half-closed response: %v", rerr)
		}
		if !strings.Contains(string(respBytes), "\r\n\r\nok") {
			t.Fatalf("expected 200 ok on half-closed guest connection, got %q", string(respBytes))
		}
		select {
		case <-proxyDone2:
		case <-time.After(2 * time.Second):
			t.Fatal("proxyInspectedHTTP did not exit after half-closed response")
		}
	})

	t.Run("DNSSDPTRForwardedViaWireResolverAndWindowsFlatten", func(t *testing.T) {
		var queriedName string
		wireRes := &r16WireResolver{
			wireFn: func(_ context.Context, name string, qtype dnsmessage.Type) (*wireDNSAnswer, error) {
				if qtype != dnsmessage.TypePTR {
					return nil, errWireUnsupportedType
				}
				queriedName = name
				return &wireDNSAnswer{
					RCode:  dnsmessage.RCodeSuccess,
					PTR:    []string{"printer._ipp._tcp.example.org."},
					PTRTTL: []uint32{120},
				}, nil
			},
		}
		bpFalse := false
		inspectFalse := false
		unrestrictedPolicy := PolicyConfig{
			DefaultEgress: "allow",
			BlockPrivate:  &bpFalse,
			InspectSNI:    &inspectFalse,
		}
		eng, err := StartEngine(Config{
			ControlListen: "tcp:127.0.0.1:0",
			ControlToken:  "r20-dnssd-token",
			Policy:        unrestrictedPolicy,
		}, EngineOptions{
			SkipQemuLink: true,
			Resolver:     wireRes,
		})
		if err != nil {
			t.Fatalf("StartEngine wire PTR: %v", err)
		}
		defer eng.Close()

		gs, cleanup := buildMockGuestStack(t, eng.ChEP)
		defer cleanup()

		resp := queryGuestDNSRaw(t, gs, "_ipp._tcp.example.org", dnsmessage.TypePTR, false)
		if resp.Header.RCode != dnsmessage.RCodeSuccess || len(resp.Answers) != 1 {
			t.Fatalf("DNS-SD PTR via wire resolver: rcode=%v answers=%d", resp.Header.RCode, len(resp.Answers))
		}
		ptrBody, ok := resp.Answers[0].Body.(*dnsmessage.PTRResource)
		if !ok || ptrBody.PTR.String() != "printer._ipp._tcp.example.org." {
			t.Fatalf("unexpected DNS-SD PTR answer: %#v", resp.Answers[0].Body)
		}
		if queriedName != "_ipp._tcp.example.org." {
			t.Fatalf("queried wire name = %q, want _ipp._tcp.example.org.", queriedName)
		}

		// Non-wire ExtendedHostResolver returns empty NOERROR (not NXDOMAIN) for non-reverse PTR names.
		engNoWire, err := StartEngine(Config{
			ControlListen: "tcp:127.0.0.1:0",
			ControlToken:  "r20-dnssd-nowire-token",
			Policy:        unrestrictedPolicy,
		}, EngineOptions{
			SkipQemuLink: true,
			Resolver:     &dynamicStubResolver{},
		})
		if err != nil {
			t.Fatalf("StartEngine non-wire PTR: %v", err)
		}
		defer engNoWire.Close()

		gs2, cleanup2 := buildMockGuestStack(t, engNoWire.ChEP)
		defer cleanup2()

		respNoWire := queryGuestDNSRaw(t, gs2, "_ipp._tcp.example.org", dnsmessage.TypePTR, false)
		if respNoWire.Header.RCode != dnsmessage.RCodeSuccess || len(respNoWire.Answers) != 0 {
			t.Fatalf("non-wire DNS-SD PTR: rcode=%v answers=%d, want NOERROR/0", respNoWire.Header.RCode, len(respNoWire.Answers))
		}

		// Windows DnsQuery PTR flattening clamps PTR TTLs through CNAME chains.
		direct := flattenWindowsPTRRecords("_ipp._tcp.example.org.", []windowsDNSRecord{
			{name: "_ipp._tcp.example.org", rtype: winDNSTypePTR, ttl: 240, ptr: "printer._ipp._tcp.example.org"},
		})
		if len(direct.PTR) != 1 || direct.PTR[0] != "printer._ipp._tcp.example.org" || direct.PTRTTL[0] != 240 {
			t.Fatalf("direct Windows PTR=%v TTL=%v", direct.PTR, direct.PTRTTL)
		}
		chained := flattenWindowsPTRRecords("_ipp._tcp.alias.org.", []windowsDNSRecord{
			{name: "_ipp._tcp.alias.org", rtype: winDNSTypeCNAME, ttl: 30, cname: "_ipp._tcp.example.org"},
			{name: "_ipp._tcp.example.org", rtype: winDNSTypePTR, ttl: 600, ptr: "printer._ipp._tcp.example.org"},
		})
		if len(chained.PTRTTL) != 1 || chained.PTRTTL[0] != 30 {
			t.Fatalf("chained Windows PTR TTL=%v, want [30]", chained.PTRTTL)
		}
		unlinked := flattenWindowsPTRRecords("_ipp._tcp.alias.org.", []windowsDNSRecord{
			{name: "_ipp._tcp.example.org", rtype: winDNSTypePTR, ttl: 600, ptr: "printer._ipp._tcp.example.org"},
		})
		if len(unlinked.PTRTTL) != 1 || unlinked.PTRTTL[0] != 0 {
			t.Fatalf("unlinked Windows PTR TTL=%v, want [0]", unlinked.PTRTTL)
		}
	})
}

type transientErrPacketConn struct {
	net.PacketConn
	injectRemaining atomic.Int32
}

func (c *transientErrPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	if c.injectRemaining.Add(-1) >= 0 {
		return 0, nil, errors.New("simulated transient WSAENETRESET")
	}
	return c.PacketConn.ReadFrom(p)
}

func TestRound21Hardening(t *testing.T) {
	// 1. serveUDP retries transient ReadFrom errors with backoff instead of exiting permanently.
	t.Run("UDPIngressRetriesTransientReadError", func(t *testing.T) {
		bpFalse := false
		eng, err := StartEngine(Config{
			ControlListen: "tcp:127.0.0.1:0",
			ControlToken:  "r21-udp-token",
			Policy: PolicyConfig{
				DefaultEgress: "allow",
				BlockPrivate:  &bpFalse,
			},
		}, EngineOptions{SkipQemuLink: true})
		if err != nil {
			t.Fatalf("StartEngine: %v", err)
		}
		defer eng.Close()

		gs, cleanup := buildMockGuestStack(t, eng.ChEP)
		defer cleanup()

		// Guest UDP echo server on 10.0.2.15:9099.
		guestAddr := tcpip.FullAddress{
			NIC:  1,
			Addr: tcpip.AddrFrom4(netip.MustParseAddr(DefaultGuestIP).As4()),
			Port: 9099,
		}
		guestEcho, err := gonet.DialUDP(gs, &guestAddr, nil, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatalf("guest DialUDP: %v", err)
		}
		defer guestEcho.Close()
		go func() {
			buf := make([]byte, 2048)
			for {
				n, addr, rerr := guestEcho.ReadFrom(buf)
				if rerr != nil {
					return
				}
				_, _ = guestEcho.WriteTo(buf[:n], addr)
			}
		}()

		rawPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("ListenPacket: %v", err)
		}
		wrappedPC := &transientErrPacketConn{PacketConn: rawPC}
		wrappedPC.injectRemaining.Store(2)

		ctx, cancel := context.WithCancel(context.Background())
		entry := &activeIngress{
			ctx:     ctx,
			cancel:  cancel,
			closeFn: rawPC.Close,
		}
		serveDone := make(chan struct{})
		go func() {
			defer close(serveDone)
			eng.Ingress.serveUDP(wrappedPC, entry, netip.MustParseAddr(DefaultGuestIP), 9099, nil)
		}()

		// Send a packet after the two injected transient errors; serveUDP must survive and echo it.
		client, err := net.DialUDP("udp4", nil, rawPC.LocalAddr().(*net.UDPAddr))
		if err != nil {
			_ = entry.closeAll()
			t.Fatalf("DialUDP client: %v", err)
		}
		defer client.Close()

		_ = client.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := client.Write([]byte("ping-after-transient-err")); err != nil {
			_ = entry.closeAll()
			t.Fatalf("client Write: %v", err)
		}
		resp := make([]byte, 128)
		n, err := client.Read(resp)
		if err != nil {
			_ = entry.closeAll()
			t.Fatalf("expected UDP ingress to recover after transient ReadFrom errors: %v", err)
		}
		if string(resp[:n]) != "ping-after-transient-err" {
			_ = entry.closeAll()
			t.Fatalf("unexpected UDP echo %q", string(resp[:n]))
		}

		// Closing the entry terminates serveUDP promptly.
		_ = entry.closeAll()
		select {
		case <-serveDone:
		case <-time.After(2 * time.Second):
			t.Fatal("serveUDP did not exit after entry.closeAll()")
		}
	})

	// 2. Truncated HTTP upload (guest FIN before Content-Length) half-closes upstream
	//    and bounds response wait even when HTTPResponseHeaderTimeout == 0, while still
	//    delivering early 413 responses and preserving healthy half-closed uploads.
	t.Run("HTTPTruncatedUploadHalfClosesAndReclaimsWithZeroHeaderTimeout", func(t *testing.T) {
		pol, err := NewPolicyEngine(PolicyConfig{
			DefaultEgress: "allow",
			BlockPrivate:  boolPtr(false),
			InspectSNI:    boolPtr(true),
		})
		if err != nil {
			t.Fatalf("NewPolicyEngine: %v", err)
		}

		// 2a. Silent origin that waits for Content-Length bytes: must observe upstream EOF
		//     and proxy must abort within truncated-upload grace window (not hang).
		originLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("origin listen: %v", err)
		}
		defer originLn.Close()

		originSawEOF := make(chan error, 1)
		go func() {
			c, aerr := originLn.Accept()
			if aerr != nil {
				return
			}
			defer c.Close()
			br := bufio.NewReader(c)
			req, rerr := http.ReadRequest(br)
			if rerr != nil {
				originSawEOF <- rerr
				return
			}
			_, berr := io.ReadAll(req.Body)
			// Stay silent (no response written) to verify bounded grace timeout.
			originSawEOF <- berr
			<-time.After(5 * time.Second)
		}()

		res := &stubResolver{records: map[string][]net.IP{"upload.example": {net.IPv4(93, 184, 216, 34)}}}
		h := NewEgressHandler(pol, NewFakeIPPool(), res, nil, EgressOptions{
			HTTPResponseHeaderTimeout: 0, // default zero
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "tcp", originLn.Addr().String())
			},
		})
		defer h.CloseAll()

		guestLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("guest listen: %v", err)
		}
		defer guestLn.Close()
		guestSideCh := make(chan net.Conn, 1)
		go func() {
			c, _ := guestLn.Accept()
			guestSideCh <- c
		}()
		guestClient, err := net.Dial("tcp", guestLn.Addr().String())
		if err != nil {
			t.Fatalf("dial guestLn: %v", err)
		}
		defer guestClient.Close()
		guestProxyConn := <-guestSideCh

		proxyDone := make(chan struct{})
		go func() {
			defer close(proxyDone)
			h.proxyInspectedHTTP(guestProxyConn, "upload.example", netip.Addr{}, 80, "allow")
		}()

		// Send Content-Length: 100 with only 10 bytes, then half-close (TCP FIN).
		_, _ = io.WriteString(guestClient, "POST /trunc HTTP/1.1\r\nHost: upload.example\r\nContent-Length: 100\r\n\r\n0123456789")
		if tc, ok := guestClient.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}

		select {
		case berr := <-originSawEOF:
			if !errors.Is(berr, io.ErrUnexpectedEOF) {
				t.Fatalf("expected origin to observe io.ErrUnexpectedEOF after upstream CloseWrite, got %v", berr)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("origin never observed EOF on truncated upload")
		}
		select {
		case <-proxyDone:
		case <-time.After(2 * time.Second):
			t.Fatal("proxyInspectedHTTP hung waiting on silent origin after truncated upload")
		}

		// 2b. Origin that immediately replies 413 on truncated body still delivers 413 to guest.
		origin413Ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("origin413 listen: %v", err)
		}
		defer origin413Ln.Close()
		go func() {
			c, aerr := origin413Ln.Accept()
			if aerr != nil {
				return
			}
			defer c.Close()
			br := bufio.NewReader(c)
			req, rerr := http.ReadRequest(br)
			if rerr != nil {
				return
			}
			_, _ = io.ReadAll(req.Body)
			_, _ = io.WriteString(c, "HTTP/1.1 413 Payload Too Large\r\nContent-Length: 9\r\nConnection: close\r\n\r\ntoo-large")
		}()
		h413 := NewEgressHandler(pol, NewFakeIPPool(), res, nil, EgressOptions{
			HTTPResponseHeaderTimeout: 0,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "tcp", origin413Ln.Addr().String())
			},
		})
		defer h413.CloseAll()

		guestSideCh2 := make(chan net.Conn, 1)
		go func() {
			c, _ := guestLn.Accept()
			guestSideCh2 <- c
		}()
		guestClient2, err := net.Dial("tcp", guestLn.Addr().String())
		if err != nil {
			t.Fatalf("dial guestLn 2: %v", err)
		}
		defer guestClient2.Close()
		guestProxyConn2 := <-guestSideCh2
		proxyDone2 := make(chan struct{})
		go func() {
			defer close(proxyDone2)
			h413.proxyInspectedHTTP(guestProxyConn2, "upload.example", netip.Addr{}, 80, "allow")
		}()
		_, _ = io.WriteString(guestClient2, "POST /trunc413 HTTP/1.1\r\nHost: upload.example\r\nContent-Length: 100\r\n\r\nshort")
		if tc, ok := guestClient2.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		_ = guestClient2.SetReadDeadline(time.Now().Add(2 * time.Second))
		resp413, rerr := io.ReadAll(guestClient2)
		if rerr != nil || !strings.Contains(string(resp413), "413 Payload Too Large") {
			t.Fatalf("expected early 413 response on truncated upload, got %q err=%v", string(resp413), rerr)
		}
		<-proxyDone2

		// 2c. Healthy half-closed upload waiting longer than the 500ms truncated grace
		//     window (700ms) must STILL succeed when HTTPResponseHeaderTimeout == 0.
		originSlowLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("originSlow listen: %v", err)
		}
		defer originSlowLn.Close()
		go func() {
			c, aerr := originSlowLn.Accept()
			if aerr != nil {
				return
			}
			defer c.Close()
			br := bufio.NewReader(c)
			req, rerr := http.ReadRequest(br)
			if rerr != nil {
				return
			}
			body, _ := io.ReadAll(req.Body)
			time.Sleep(700 * time.Millisecond)
			_, _ = io.WriteString(c, fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body))
		}()
		hSlow := NewEgressHandler(pol, NewFakeIPPool(), res, nil, EgressOptions{
			HTTPResponseHeaderTimeout: 0,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "tcp", originSlowLn.Addr().String())
			},
		})
		defer hSlow.CloseAll()

		guestSideCh3 := make(chan net.Conn, 1)
		go func() {
			c, _ := guestLn.Accept()
			guestSideCh3 <- c
		}()
		guestClient3, err := net.Dial("tcp", guestLn.Addr().String())
		if err != nil {
			t.Fatalf("dial guestLn 3: %v", err)
		}
		defer guestClient3.Close()
		guestProxyConn3 := <-guestSideCh3
		proxyDone3 := make(chan struct{})
		go func() {
			defer close(proxyDone3)
			hSlow.proxyInspectedHTTP(guestProxyConn3, "upload.example", netip.Addr{}, 80, "allow")
		}()
		_, _ = io.WriteString(guestClient3, "POST /ok HTTP/1.1\r\nHost: upload.example\r\nContent-Length: 5\r\n\r\nhello")
		if tc, ok := guestClient3.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		_ = guestClient3.SetReadDeadline(time.Now().Add(3 * time.Second))
		respSlow, rerr := io.ReadAll(guestClient3)
		if rerr != nil || !strings.Contains(string(respSlow), "\r\n\r\nhello") {
			t.Fatalf("expected healthy half-closed slow upload to succeed, got %q err=%v", string(respSlow), rerr)
		}
		<-proxyDone3
	})

	// 3. operation_id fencing rejects delayed unreserved POSTs with 409 Conflict
	//    and match_operation=1 scopes rollback DELETE strictly to the matching op.
	t.Run("IngressOperationIDFencingPreventsLateAddLeak", func(t *testing.T) {
		bpFalse := false
		eng, err := StartEngine(Config{
			ControlListen: "tcp:127.0.0.1:0",
			ControlToken:  "r21-opid-token",
			Policy: PolicyConfig{
				DefaultEgress: "allow",
				BlockPrivate:  &bpFalse,
			},
		}, EngineOptions{SkipQemuLink: true})
		if err != nil {
			t.Fatalf("StartEngine: %v", err)
		}
		defer eng.Close()

		baseURL := "http://" + eng.Control.Addr()
		doReq := func(method, path string, body any) (int, []byte) {
			t.Helper()
			var rdr io.Reader
			if body != nil {
				raw, err := json.Marshal(body)
				if err != nil {
					t.Fatalf("marshal: %v", err)
				}
				rdr = bytes.NewReader(raw)
			}
			req, err := http.NewRequest(method, baseURL+path, rdr)
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}
			req.Header.Set("Authorization", "Bearer r21-opid-token")
			if body != nil {
				req.Header.Set("Content-Type", "application/json")
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("Do %s %s: %v", method, path, err)
			}
			defer resp.Body.Close()
			b, _ := io.ReadAll(resp.Body)
			return resp.StatusCode, b
		}

		// 3a. Compensating DELETE arrives BEFORE the delayed POST reaches reservation.
		status, _ := doReq(http.MethodDelete, "/ingress/ing-late?operation_id=op-1&match_operation=1", nil)
		if status != http.StatusNotFound {
			t.Fatalf("pre-reservation compensating DELETE status=%d, want 404", status)
		}
		// Delayed POST carrying op-1 must be rejected with 409 Conflict and leak no listener.
		status, body := doReq(http.MethodPost, "/ingress", map[string]any{
			"id":           "ing-late",
			"host_address": "127.0.0.1",
			"host_port":    0,
			"guest_port":   8080,
			"protocol":     "tcp",
			"operation_id": "op-1",
		})
		if status != http.StatusConflict {
			t.Fatalf("delayed canceled POST status=%d body=%s, want 409", status, body)
		}
		if len(eng.Ingress.List()) != 0 {
			t.Fatalf("expected 0 active listeners after fenced POST, got %#v", eng.Ingress.List())
		}

		// 3b. A fresh POST for the same ID with a new operation_id succeeds and omits operation_id in output.
		status, body = doReq(http.MethodPost, "/ingress", map[string]any{
			"id":           "ing-late",
			"host_address": "127.0.0.1",
			"host_port":    0,
			"guest_port":   8080,
			"protocol":     "tcp",
			"operation_id": "op-2",
		})
		if status != http.StatusCreated {
			t.Fatalf("fresh POST status=%d body=%s, want 201", status, body)
		}
		if strings.Contains(string(body), "operation_id") {
			t.Fatalf("POST response must not expose internal operation_id: %s", body)
		}

		// 3c. Rollback DELETE with a different operation_id + match_operation=1 leaves op-2's listener intact
		//     while still fencing future op-3 POSTs.
		status, _ = doReq(http.MethodDelete, "/ingress/ing-late?operation_id=op-3&match_operation=1", nil)
		if status != http.StatusNotFound {
			t.Fatalf("mismatched match_operation DELETE status=%d, want 404", status)
		}
		if len(eng.Ingress.List()) != 1 {
			t.Fatalf("mismatched match_operation DELETE must not remove op-2 listener")
		}
		status, _ = doReq(http.MethodPost, "/ingress", map[string]any{
			"id":           "ing-other",
			"host_address": "127.0.0.1",
			"host_port":    0,
			"guest_port":   8081,
			"protocol":     "tcp",
			"operation_id": "op-3",
		})
		if status != http.StatusConflict {
			t.Fatalf("fenced op-3 POST status=%d, want 409", status)
		}

		// 3d. Matching match_operation=1 DELETE removes op-2's listener cleanly.
		status, _ = doReq(http.MethodDelete, "/ingress/ing-late?operation_id=op-2&match_operation=1", nil)
		if status != http.StatusOK {
			t.Fatalf("matching match_operation DELETE status=%d, want 200", status)
		}
		if len(eng.Ingress.List()) != 0 {
			t.Fatalf("expected 0 active listeners after matching DELETE, got %#v", eng.Ingress.List())
		}

		// 3e. match_operation=1 without operation_id is rejected with 400 Bad Request.
		status, _ = doReq(http.MethodDelete, "/ingress/ing-late?match_operation=1", nil)
		if status != http.StatusBadRequest {
			t.Fatalf("match_operation without operation_id status=%d, want 400", status)
		}
	})
}

func TestRound22Hardening(t *testing.T) {
	// 1. Pipelined HTTP requests with HTTPResponseHeaderTimeout == 0 still detect
	//    guest TCP RST promptly via Peek(Buffered()+1), preserve healthy pipelined
	//    requests intact, and fall back to a bounded timer if guestBR fills completely.
	t.Run("PipelinedHTTPGuestResetReclaimsUpstreamAndPreservesHealthyPipeline", func(t *testing.T) {
		upLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen upstream: %v", err)
		}
		defer upLn.Close()

		reqReceived := make(chan string, 8)
		upClosed := make(chan struct{}, 4)
		go func() {
			for {
				c, aerr := upLn.Accept()
				if aerr != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					br := bufio.NewReader(conn)
					for {
						req, rerr := http.ReadRequest(br)
						if rerr != nil {
							select {
							case upClosed <- struct{}{}:
							default:
							}
							return
						}
						reqReceived <- req.URL.Path
						switch req.URL.Path {
						case "/silent", "/full-silent":
							// Silent origin: wait until proxy closes upstream.
							var b [1]byte
							_, _ = conn.Read(b[:])
							select {
							case upClosed <- struct{}{}:
							default:
							}
							return
						case "/one":
							_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\none")
						case "/two":
							_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\ntwo")
							return
						}
					}
				}(c)
			}
		}()

		inspectTrue := true
		pol, err := NewPolicyEngine(PolicyConfig{
			DefaultEgress: "deny",
			InspectSNI:    &inspectTrue,
			Egress:        []EgressRule{{Action: "allow", Domains: []string{"pipe.example"}, Ports: []int{80}}},
		})
		if err != nil {
			t.Fatalf("NewPolicyEngine: %v", err)
		}
		res := &stubResolver{records: map[string][]net.IP{"pipe.example": {net.IPv4(93, 184, 216, 34)}}}
		h := NewEgressHandler(pol, NewFakeIPPool(), res, nil, EgressOptions{
			HTTPResponseHeaderTimeout: 0,
			ResponseBodyIdleTimeout:   200 * time.Millisecond,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "tcp", upLn.Addr().String())
			},
		})
		defer h.CloseAll()

		tcpPair := func() (client *net.TCPConn, server net.Conn) {
			t.Helper()
			ln, lerr := net.Listen("tcp", "127.0.0.1:0")
			if lerr != nil {
				t.Fatalf("listen pair: %v", lerr)
			}
			defer ln.Close()
			srvCh := make(chan net.Conn, 1)
			go func() {
				c, _ := ln.Accept()
				srvCh <- c
			}()
			c, derr := net.Dial("tcp", ln.Addr().String())
			if derr != nil {
				t.Fatalf("dial pair: %v", derr)
			}
			return c.(*net.TCPConn), <-srvCh
		}

		// (a) Pipelined GET /silent + GET /next in one write, then guest TCP RST.
		gc1, gs1 := tcpPair()
		done1 := make(chan struct{})
		go func() {
			defer close(done1)
			h.proxyInspectedHTTP(gs1, "pipe.example", netip.Addr{}, 80, "allow")
		}()
		_, _ = io.WriteString(gc1,
			"GET /silent HTTP/1.1\r\nHost: pipe.example\r\n\r\n"+
				"GET /next HTTP/1.1\r\nHost: pipe.example\r\n\r\n",
		)
		select {
		case p := <-reqReceived:
			if p != "/silent" {
				t.Fatalf("got path %q, want /silent", p)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("upstream did not receive pipelined GET /silent")
		}
		_ = gc1.SetLinger(0)
		_ = gc1.Close()

		select {
		case <-upClosed:
		case <-time.After(2 * time.Second):
			t.Fatal("upstream was not closed after guest TCP RST with pipelined buffered bytes")
		}
		select {
		case <-done1:
		case <-time.After(2 * time.Second):
			t.Fatal("proxyInspectedHTTP did not exit after guest TCP RST with pipelined bytes")
		}

		// (b) Healthy pipelined GET /one + GET /two in one write still delivers both responses.
		gc2, gs2 := tcpPair()
		done2 := make(chan struct{})
		go func() {
			defer close(done2)
			h.proxyInspectedHTTP(gs2, "pipe.example", netip.Addr{}, 80, "allow")
		}()
		_, _ = io.WriteString(gc2,
			"GET /one HTTP/1.1\r\nHost: pipe.example\r\n\r\n"+
				"GET /two HTTP/1.1\r\nHost: pipe.example\r\nConnection: close\r\n\r\n",
		)
		_ = gc2.SetReadDeadline(time.Now().Add(2 * time.Second))
		allResp, rerr := io.ReadAll(gc2)
		_ = gc2.Close()
		if rerr != nil {
			t.Fatalf("read pipelined responses: %v", rerr)
		}
		if !strings.Contains(string(allResp), "\r\n\r\none") || !strings.Contains(string(allResp), "\r\n\r\ntwo") {
			t.Fatalf("pipelined responses corrupted: %q", string(allResp))
		}
		select {
		case <-done2:
		case <-time.After(2 * time.Second):
			t.Fatal("proxyInspectedHTTP did not exit after healthy pipelined responses")
		}
		// Drain the two path notifications from (b).
		for i := 0; i < 2; i++ {
			<-reqReceived
		}

		// (c) >16 KiB pipelined data fills guestBR completely -> watcher degrades to
		//     bounded fallback timer (ResponseBodyIdleTimeout = 200ms) rather than hanging.
		gc3, gs3 := tcpPair()
		done3 := make(chan struct{})
		go func() {
			defer close(done3)
			h.proxyInspectedHTTP(gs3, "pipe.example", netip.Addr{}, 80, "allow")
		}()
		bigPipeline := "GET /full-silent HTTP/1.1\r\nHost: pipe.example\r\n\r\n" +
			"GET /" + strings.Repeat("a", maxInspectBytes+1024) + " HTTP/1.1\r\nHost: pipe.example\r\n\r\n"
		_, _ = io.WriteString(gc3, bigPipeline)
		select {
		case p := <-reqReceived:
			if p != "/full-silent" {
				t.Fatalf("got path %q, want /full-silent", p)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("upstream did not receive /full-silent")
		}
		_ = gc3.SetLinger(0)
		_ = gc3.Close()

		select {
		case <-done3:
		case <-time.After(2 * time.Second):
			t.Fatal("proxyInspectedHTTP hung when guestBR filled with >16KiB pipelined bytes")
		}
	})

	// 2. Server-assigned instance_id fences DELETE /ingress/{id} so a delayed
	//    DELETE from before retry+re-add cannot close a replacement listener with
	//    the same ID at the same policy generation.
	t.Run("IngressDeleteInstanceIDFencesReplacementListener", func(t *testing.T) {
		eng, err := StartEngine(Config{
			ControlListen: "tcp:127.0.0.1:0",
			ControlToken:  "r22-inst-token",
			Policy:        PolicyConfig{Generation: 1, DefaultEgress: "deny"},
		}, EngineOptions{SkipQemuLink: true})
		if err != nil {
			t.Fatalf("StartEngine: %v", err)
		}
		defer eng.Close()

		client := &http.Client{Timeout: 3 * time.Second}
		doReq := func(method, path string, payload any) (int, []byte) {
			t.Helper()
			var body io.Reader
			if payload != nil {
				b, merr := json.Marshal(payload)
				if merr != nil {
					t.Fatalf("marshal: %v", merr)
				}
				body = bytes.NewReader(b)
			}
			req, rerr := http.NewRequest(method, "http://"+eng.Control.Addr()+path, body)
			if rerr != nil {
				t.Fatalf("NewRequest: %v", rerr)
			}
			req.Header.Set("Authorization", "Bearer r22-inst-token")
			if payload != nil {
				req.Header.Set("Content-Type", "application/json")
			}
			resp, derr := client.Do(req)
			if derr != nil {
				t.Fatalf("%s %s: %v", method, path, derr)
			}
			defer resp.Body.Close()
			rb, _ := io.ReadAll(resp.Body)
			return resp.StatusCode, rb
		}

		// Client-forged instance_id on POST must be rejected.
		status, _ := doReq(http.MethodPost, "/ingress", map[string]any{
			"id":           "web",
			"instance_id":  "forged-1",
			"host_address": "127.0.0.1",
			"host_port":    0,
			"guest_port":   8000,
			"protocol":     "tcp",
		})
		if status != http.StatusBadRequest {
			t.Fatalf("forged instance_id POST status=%d, want 400", status)
		}

		// Create first "web" listener and verify non-empty server-assigned instance_id.
		status, body := doReq(http.MethodPost, "/ingress", map[string]any{
			"id":           "web",
			"host_address": "127.0.0.1",
			"host_port":    0,
			"guest_port":   8000,
			"protocol":     "tcp",
		})
		if status != http.StatusCreated {
			t.Fatalf("first POST status=%d body=%s, want 201", status, body)
		}
		var first IngressSpec
		if err := json.Unmarshal(body, &first); err != nil {
			t.Fatalf("unmarshal first: %v", err)
		}
		if first.InstanceID == "" {
			t.Fatalf("expected non-empty instance_id on first listener: %+v", first)
		}

		// Retry DELETE with first.InstanceID succeeds.
		status, _ = doReq(http.MethodDelete, "/ingress/web?policy_generation=1&instance_id="+first.InstanceID, nil)
		if status != http.StatusOK {
			t.Fatalf("first DELETE status=%d, want 200", status)
		}

		// Re-add "web" at the SAME policy generation -> must receive a distinct instance_id.
		status, body = doReq(http.MethodPost, "/ingress", map[string]any{
			"id":           "web",
			"host_address": "127.0.0.1",
			"host_port":    0,
			"guest_port":   8001,
			"protocol":     "tcp",
		})
		if status != http.StatusCreated {
			t.Fatalf("second POST status=%d body=%s, want 201", status, body)
		}
		var second IngressSpec
		if err := json.Unmarshal(body, &second); err != nil {
			t.Fatalf("unmarshal second: %v", err)
		}
		if second.InstanceID == "" || second.InstanceID == first.InstanceID {
			t.Fatalf("expected distinct instance_id on replacement: first=%q second=%q", first.InstanceID, second.InstanceID)
		}

		// Delayed original DELETE carrying first.InstanceID must NOT close replacement listener.
		status, _ = doReq(http.MethodDelete, "/ingress/web?policy_generation=1&instance_id="+first.InstanceID, nil)
		if status != http.StatusNotFound {
			t.Fatalf("stale instance_id DELETE status=%d, want 404", status)
		}
		live := eng.Ingress.List()
		if len(live) != 1 || live[0].InstanceID != second.InstanceID || live[0].GuestPort != 8001 {
			t.Fatalf("replacement listener was unexpectedly affected: %+v", live)
		}

		// Invalid instance_id query param is rejected with 400.
		status, _ = doReq(http.MethodDelete, "/ingress/web?instance_id=bad%20token", nil)
		if status != http.StatusBadRequest {
			t.Fatalf("invalid instance_id DELETE status=%d, want 400", status)
		}

		// Matching second.InstanceID removes the replacement cleanly.
		status, _ = doReq(http.MethodDelete, "/ingress/web?policy_generation=1&instance_id="+second.InstanceID, nil)
		if status != http.StatusOK {
			t.Fatalf("matching second DELETE status=%d, want 200", status)
		}
		if len(eng.Ingress.List()) != 0 {
			t.Fatalf("expected 0 active listeners after matching DELETE, got %+v", eng.Ingress.List())
		}
	})
}

func TestRound24Hardening(t *testing.T) {
	// 1. Clean client FIN (EOF) after an HTTP request arms a bounded grace timer
	//    (ResponseBodyIdleTimeout) so legitimate half-closed clients still receive
	//    delayed responses while silent origins cannot pin TCP flow slots forever.
	t.Run("HalfClosedHTTPClientGraceAndSilentOriginReclamation", func(t *testing.T) {
		upLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen upstream: %v", err)
		}
		defer upLn.Close()

		reqReceived := make(chan string, 4)
		upClosed := make(chan struct{}, 4)
		go func() {
			for {
				c, aerr := upLn.Accept()
				if aerr != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					br := bufio.NewReader(conn)
					req, rerr := http.ReadRequest(br)
					if rerr != nil {
						return
					}
					reqReceived <- req.URL.Path
					switch req.URL.Path {
					case "/delayed":
						time.Sleep(60 * time.Millisecond)
						_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\ndelayed")
					case "/silent":
						var b [1]byte
						_, _ = conn.Read(b[:])
						select {
						case upClosed <- struct{}{}:
						default:
						}
					case "/ok":
						_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
					}
				}(c)
			}
		}()

		inspectTrue := true
		pol, err := NewPolicyEngine(PolicyConfig{
			DefaultEgress: "deny",
			InspectSNI:    &inspectTrue,
			Egress:        []EgressRule{{Action: "allow", Domains: []string{"fin.example"}, Ports: []int{80}}},
		})
		if err != nil {
			t.Fatalf("NewPolicyEngine: %v", err)
		}
		res := &stubResolver{records: map[string][]net.IP{"fin.example": {net.IPv4(93, 184, 216, 34)}}}
		h := NewEgressHandler(pol, NewFakeIPPool(), res, nil, EgressOptions{
			HTTPResponseHeaderTimeout: 0,
			ResponseBodyIdleTimeout:   250 * time.Millisecond,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "tcp", upLn.Addr().String())
			},
		})
		defer h.CloseAll()

		tcpPair := func() (*net.TCPConn, net.Conn) {
			t.Helper()
			ln, lerr := net.Listen("tcp", "127.0.0.1:0")
			if lerr != nil {
				t.Fatalf("listen pair: %v", lerr)
			}
			defer ln.Close()
			srvCh := make(chan net.Conn, 1)
			go func() {
				c, _ := ln.Accept()
				srvCh <- c
			}()
			c, derr := net.Dial("tcp", ln.Addr().String())
			if derr != nil {
				t.Fatalf("dial pair: %v", derr)
			}
			return c.(*net.TCPConn), <-srvCh
		}

		// (a) Legitimate half-closed client (FIN) receives delayed response within grace.
		gc1, gs1 := tcpPair()
		done1 := make(chan struct{})
		go func() {
			defer close(done1)
			h.proxyInspectedHTTP(gs1, "fin.example", netip.Addr{}, 80, "allow")
		}()
		_, _ = io.WriteString(gc1, "GET /delayed HTTP/1.1\r\nHost: fin.example\r\n\r\n")
		_ = gc1.CloseWrite()
		_ = gc1.SetReadDeadline(time.Now().Add(2 * time.Second))
		respBytes, rerr := io.ReadAll(gc1)
		_ = gc1.Close()
		if rerr != nil {
			t.Fatalf("read delayed response after CloseWrite: %v", rerr)
		}
		if !strings.Contains(string(respBytes), "\r\n\r\ndelayed") {
			t.Fatalf("expected delayed body, got %q", string(respBytes))
		}
		<-reqReceived
		select {
		case <-done1:
		case <-time.After(2 * time.Second):
			t.Fatal("proxyInspectedHTTP did not exit after delayed half-closed response")
		}

		// (b) Cleanly closed client (FIN) against a silent origin aborts within
		//     ResponseBodyIdleTimeout (250ms) and closes upstream.
		gc2, gs2 := tcpPair()
		done2 := make(chan struct{})
		go func() {
			defer close(done2)
			h.proxyInspectedHTTP(gs2, "fin.example", netip.Addr{}, 80, "allow")
		}()
		_, _ = io.WriteString(gc2, "GET /silent HTTP/1.1\r\nHost: fin.example\r\n\r\n")
		select {
		case p := <-reqReceived:
			if p != "/silent" {
				t.Fatalf("got path %q, want /silent", p)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("upstream did not receive /silent")
		}
		_ = gc2.Close() // clean FIN (no SO_LINGER RST)

		select {
		case <-upClosed:
		case <-time.After(2 * time.Second):
			t.Fatal("upstream remained pinned indefinitely after clean client FIN on silent origin")
		}
		select {
		case <-done2:
		case <-time.After(2 * time.Second):
			t.Fatal("proxyInspectedHTTP did not exit after clean client FIN on silent origin")
		}
	})

	// 2. TLS 1.3 HelloRetryRequest (HRR) re-inspects ClientHello2 (with optional
	//    middlebox ChangeCipherSpec) and rejects SNI substitution, pipelined CH2
	//    substitution, and unexpected second HRR while allowing valid matching HRR.
	t.Run("TLS13HelloRetryRequestSNIReinspection", func(t *testing.T) {
		buildServerHelloRecord := func(isHRR bool) []byte {
			var body bytes.Buffer
			body.Write([]byte{0x03, 0x03}) // legacy_version TLS 1.2
			if isHRR {
				body.Write(tlsHelloRetryRequestRandom[:])
			} else {
				body.Write(bytes.Repeat([]byte{0x42}, 32))
			}
			body.WriteByte(0)              // session_id len
			body.Write([]byte{0x13, 0x01}) // TLS_AES_128_GCM_SHA256
			body.WriteByte(0)              // compression_method
			body.Write([]byte{0x00, 0x00}) // extensions len 0

			hs := make([]byte, 4+body.Len())
			hs[0] = 0x02 // ServerHello
			hs[1] = byte(body.Len() >> 16)
			hs[2] = byte(body.Len() >> 8)
			hs[3] = byte(body.Len())
			copy(hs[4:], body.Bytes())

			rec := make([]byte, 5+len(hs))
			rec[0] = 0x16
			rec[1] = 0x03
			rec[2] = 0x03
			rec[3] = byte(len(hs) >> 8)
			rec[4] = byte(len(hs))
			copy(rec[5:], hs)
			return rec
		}

		ccsRec := []byte{0x14, 0x03, 0x03, 0x00, 0x01, 0x01}
		hrrRec := buildServerHelloRecord(true)
		normalSHRec := buildServerHelloRecord(false)
		chAllowed := buildRawClientHelloRecord(buildSNIExt("allowed.example"), -1, nil)
		chAttacker := buildRawClientHelloRecord(buildSNIExt("attacker.example"), -1, nil)

		pol, err := NewPolicyEngine(PolicyConfig{DefaultEgress: "deny"})
		if err != nil {
			t.Fatalf("NewPolicyEngine: %v", err)
		}
		h := NewEgressHandler(pol, NewFakeIPPool(), &stubResolver{}, nil, EgressOptions{
			UpstreamDialTimeout: 2 * time.Second,
		})

		// (a) HRR followed by CCS + CH2 with different SNI -> fail closed, CH2 never sent upstream.
		gClient, gProxy := net.Pipe()
		uProxy, uServer := net.Pipe()
		upstreamGotCH2 := make(chan bool, 1)
		go func() {
			defer uServer.Close()
			buf := make([]byte, len(chAllowed))
			if _, rerr := io.ReadFull(uServer, buf); rerr != nil {
				upstreamGotCH2 <- false
				return
			}
			_, _ = uServer.Write(append(append([]byte(nil), hrrRec...), ccsRec...))
			extra := make([]byte, 1)
			n, _ := uServer.Read(extra)
			upstreamGotCH2 <- (n > 0)
		}()
		go func() {
			defer gClient.Close()
			_, _ = gClient.Write(chAllowed)
			// Read HRR + server CCS, then send client CCS + malicious CH2.
			hrrBuf := make([]byte, len(hrrRec)+len(ccsRec))
			_, _ = io.ReadFull(gClient, hrrBuf)
			_, _ = gClient.Write(append(append([]byte(nil), ccsRec...), chAttacker...))
		}()

		ch1Rec, ch1Tail, sni1, ch1ED, err := readTLSClientHelloSplit(gProxy, maxInspectBytes, inspectReadTimeout, false, false)
		if err != nil || sni1 != "allowed.example" {
			t.Fatalf("CH1 split = (%q, %v), want allowed.example", sni1, err)
		}
		_, _, denyReason, _, allowed := h.inspectTLSHandshake(gProxy, uProxy, ch1Rec, ch1Tail, sni1, ch1ED)
		_ = gProxy.Close()
		_ = uProxy.Close()
		if allowed || !strings.Contains(denyReason, "TLS HRR SNI mismatch") {
			t.Fatalf("HRR SNI substitution: allowed=%v reason=%q, want denied mismatch", allowed, denyReason)
		}
		if <-upstreamGotCH2 {
			t.Fatal("malicious ClientHello2 bytes were forwarded to upstream!")
		}

		// (b) Pipelined CH1(allowed) + CH2(attacker) in one write -> CH2 held back & rejected on HRR.
		gClient2, gProxy2 := net.Pipe()
		uProxy2, uServer2 := net.Pipe()
		upstreamGotPipelinedCH2 := make(chan bool, 1)
		go func() {
			defer uServer2.Close()
			buf := make([]byte, len(chAllowed))
			if _, rerr := io.ReadFull(uServer2, buf); rerr != nil {
				upstreamGotPipelinedCH2 <- false
				return
			}
			_, _ = uServer2.Write(hrrRec)
			extra := make([]byte, 1)
			n, _ := uServer2.Read(extra)
			upstreamGotPipelinedCH2 <- (n > 0)
		}()
		go func() {
			defer gClient2.Close()
			pipelined := append(append([]byte(nil), chAllowed...), chAttacker...)
			_, _ = gClient2.Write(pipelined)
			_, _ = io.Copy(io.Discard, gClient2)
		}()

		ch1Rec2, ch1Tail2, sni1_2, ch1ED2, err := readTLSClientHelloSplit(gProxy2, maxInspectBytes, inspectReadTimeout, false, false)
		if err != nil || sni1_2 != "allowed.example" {
			t.Fatalf("pipelined CH1 split = (%q, %v), want allowed.example", sni1_2, err)
		}
		_, _, denyReason2, _, allowed2 := h.inspectTLSHandshake(gProxy2, uProxy2, ch1Rec2, ch1Tail2, sni1_2, ch1ED2)
		_ = gProxy2.Close()
		_ = uProxy2.Close()
		if allowed2 || !strings.Contains(denyReason2, "TLS HRR SNI mismatch") {
			t.Fatalf("pipelined HRR SNI substitution: allowed=%v reason=%q", allowed2, denyReason2)
		}
		if <-upstreamGotPipelinedCH2 {
			t.Fatal("pipelined malicious ClientHello2 bytes reached upstream!")
		}

		// (c) Legitimate HRR with matching CH2 SNI succeeds and splices cleanly.
		gClient3, gProxy3 := net.Pipe()
		uProxy3, uServer3 := net.Pipe()
		go func() {
			defer uServer3.Close()
			b1 := make([]byte, len(chAllowed))
			if _, rerr := io.ReadFull(uServer3, b1); rerr != nil {
				return
			}
			_, _ = uServer3.Write(hrrRec)
			b2 := make([]byte, len(ccsRec)+len(chAllowed))
			if _, rerr := io.ReadFull(uServer3, b2); rerr != nil {
				return
			}
			// Send delayed server CCS + real ServerHello + app data.
			_, _ = uServer3.Write(append(append(append([]byte(nil), ccsRec...), normalSHRec...), []byte("DONE")...))
		}()
		clientDone := make(chan string, 1)
		go func() {
			defer gClient3.Close()
			_, _ = gClient3.Write(chAllowed)
			hrrBuf := make([]byte, len(hrrRec))
			if _, rerr := io.ReadFull(gClient3, hrrBuf); rerr != nil {
				clientDone <- "err:" + rerr.Error()
				return
			}
			_, _ = gClient3.Write(append(append([]byte(nil), ccsRec...), chAllowed...))
			rest, _ := io.ReadAll(gClient3)
			clientDone <- string(rest)
		}()

		ch1Rec3, ch1Tail3, sni1_3, ch1ED3, err := readTLSClientHelloSplit(gProxy3, maxInspectBytes, inspectReadTimeout, false, false)
		if err != nil || sni1_3 != "allowed.example" {
			t.Fatalf("valid HRR CH1 split = (%q, %v)", sni1_3, err)
		}
		gNext, uNext, denyReason3, splice3, allowed3 := h.inspectTLSHandshake(gProxy3, uProxy3, ch1Rec3, ch1Tail3, sni1_3, ch1ED3)
		if !allowed3 || !splice3 || denyReason3 != "" {
			_ = gProxy3.Close()
			_ = uProxy3.Close()
			t.Fatalf("valid HRR failed: allowed=%v splice=%v reason=%q", allowed3, splice3, denyReason3)
		}
		spliceBidirectionalWithIdle(gNext, uNext, 2*time.Second)
		_ = gProxy3.Close()
		_ = uProxy3.Close()
		gotRest := <-clientDone
		if !strings.HasSuffix(gotRest, "DONE") {
			t.Fatalf("valid HRR client did not receive final payload: %q", gotRest)
		}

		// (d) Unexpected second HRR after valid CH2 fails closed.
		gClient4, gProxy4 := net.Pipe()
		uProxy4, uServer4 := net.Pipe()
		go func() {
			defer uServer4.Close()
			b1 := make([]byte, len(chAllowed))
			if _, rerr := io.ReadFull(uServer4, b1); rerr != nil {
				return
			}
			_, _ = uServer4.Write(hrrRec)
			b2 := make([]byte, len(chAllowed))
			if _, rerr := io.ReadFull(uServer4, b2); rerr != nil {
				return
			}
			_, _ = uServer4.Write(hrrRec) // illegal 2nd HRR
		}()
		go func() {
			defer gClient4.Close()
			_, _ = gClient4.Write(chAllowed)
			hrrBuf := make([]byte, len(hrrRec))
			if _, rerr := io.ReadFull(gClient4, hrrBuf); rerr != nil {
				return
			}
			_, _ = gClient4.Write(chAllowed)
			_, _ = io.Copy(io.Discard, gClient4)
		}()
		ch1Rec4, ch1Tail4, sni1_4, ch1ED4, err := readTLSClientHelloSplit(gProxy4, maxInspectBytes, inspectReadTimeout, false, false)
		if err != nil {
			t.Fatalf("2nd HRR CH1 split: %v", err)
		}
		_, _, denyReason4, _, allowed4 := h.inspectTLSHandshake(gProxy4, uProxy4, ch1Rec4, ch1Tail4, sni1_4, ch1ED4)
		_ = gProxy4.Close()
		_ = uProxy4.Close()
		if allowed4 || !strings.Contains(denyReason4, "second TLS HelloRetryRequest") {
			t.Fatalf("2nd HRR: allowed=%v reason=%q, want rejected", allowed4, denyReason4)
		}
	})

	// 3. Ingress guest TCP dial is bounded by IngressManager.dialTimeout so
	//    silently dropped SYNs do not hold tcpSem slots for ~2 minutes.
	t.Run("IngressGuestDialBoundedByDialTimeout", func(t *testing.T) {
		eng, err := StartEngine(Config{
			ControlListen: "tcp:127.0.0.1:0",
			ControlToken:  "r24-dial-token",
			Policy:        PolicyConfig{DefaultEgress: "deny"},
		}, EngineOptions{SkipQemuLink: true})
		if err != nil {
			t.Fatalf("StartEngine: %v", err)
		}
		defer eng.Close()

		eng.Ingress.dialTimeout = 150 * time.Millisecond
		eng.Ingress.maxTCPConns = 1

		spec, err := eng.Ingress.Add(IngressSpec{
			ID:        "drop-syn",
			HostAddr:  "127.0.0.1",
			HostPort:  0,
			GuestPort: 9999,
			Protocol:  "tcp",
		})
		if err != nil {
			t.Fatalf("Ingress.Add: %v", err)
		}

		// With SkipQemuLink=true, guest SYNs are silently blackholed; dial must
		// time out near 150ms and release the single tcpSem slot.
		start := time.Now()
		c1, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", spec.HostPort), time.Second)
		if err != nil {
			t.Fatalf("dial ingress 1: %v", err)
		}
		_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
		var buf [1]byte
		_, _ = c1.Read(buf[:])
		_ = c1.Close()
		elapsed := time.Since(start)
		if elapsed > 1500*time.Millisecond {
			t.Fatalf("ingress blackholed dial took %v, want bounded near 150ms", elapsed)
		}

		// Second connect must be accepted (slot released) rather than hitting
		// the 1-slot tcpSem cap.
		c2, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", spec.HostPort), time.Second)
		if err != nil {
			t.Fatalf("dial ingress 2: %v", err)
		}
		_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, _ = c2.Read(buf[:])
		_ = c2.Close()

		for _, ev := range eng.Policy.Events() {
			if ev.Direction == "ingress" && !ev.Allowed && strings.Contains(ev.Reason, "connection limit reached") {
				t.Fatalf("tcpSem slot was not released after dial timeout: %+v", ev)
			}
		}
	})
}

func TestRound25Hardening(t *testing.T) {
	buildServerHelloRecord := func(isHRR bool) []byte {
		var body bytes.Buffer
		body.Write([]byte{0x03, 0x03})
		if isHRR {
			body.Write(tlsHelloRetryRequestRandom[:])
		} else {
			body.Write(bytes.Repeat([]byte{0x55}, 32))
		}
		body.WriteByte(0)
		body.Write([]byte{0x13, 0x01})
		body.WriteByte(0)
		body.Write([]byte{0x00, 0x00})

		hs := make([]byte, 4+body.Len())
		hs[0] = 0x02
		hs[1] = byte(body.Len() >> 16)
		hs[2] = byte(body.Len() >> 8)
		hs[3] = byte(body.Len())
		copy(hs[4:], body.Bytes())

		rec := make([]byte, 5+len(hs))
		rec[0] = 0x16
		rec[1] = 0x03
		rec[2] = 0x03
		rec[3] = byte(len(hs) >> 8)
		rec[4] = byte(len(hs))
		copy(rec[5:], hs)
		return rec
	}

	buildAppDataRecord := func(payload []byte) []byte {
		rec := make([]byte, 5+len(payload))
		rec[0] = 0x17
		rec[1] = 0x03
		rec[2] = 0x03
		rec[3] = byte(len(payload) >> 8)
		rec[4] = byte(len(payload))
		copy(rec[5:], payload)
		return rec
	}

	earlyDataExt := []byte{0x00, 0x2a, 0x00, 0x00} // RFC 8446 §4.2.10 early_data (ext 42)
	ccsRec := []byte{0x14, 0x03, 0x03, 0x00, 0x01, 0x01}
	hrrRec := buildServerHelloRecord(true)
	normalSHRec := buildServerHelloRecord(false)
	ch1Early := buildRawClientHelloRecord(append(buildSNIExt("allowed.example"), earlyDataExt...), -1, nil)
	chPlain := buildRawClientHelloRecord(buildSNIExt("allowed.example"), -1, nil)
	chAttacker := buildRawClientHelloRecord(buildSNIExt("attacker.example"), -1, nil)
	earlyRec1 := buildAppDataRecord(bytes.Repeat([]byte("E"), 64))
	earlyRec2 := buildAppDataRecord(bytes.Repeat([]byte("D"), 32))

	pol, err := NewPolicyEngine(PolicyConfig{DefaultEgress: "deny"})
	if err != nil {
		t.Fatalf("NewPolicyEngine: %v", err)
	}

	// 1. TLS 1.3 0-RTT early_data + HRR: valid matching CH2 succeeds and 0x17
	//    records are dropped before upstream; mismatched CH2 is still denied;
	//    non-early_data CH1 still rejects 0x17 records before CH2.
	t.Run("TLS13ZeroRTTEarlyDataWithHRR", func(t *testing.T) {
		h := NewEgressHandler(pol, NewFakeIPPool(), &stubResolver{}, nil, EgressOptions{
			TCPIdleTimeout: 2 * time.Second,
		})

		// (a) CH1(early_data) + CCS + 0x17 + 0x17 -> HRR -> CH2(allowed.example) succeeds.
		gClient, gProxy := net.Pipe()
		uProxy, uServer := net.Pipe()
		upstreamGotCH2 := make(chan []byte, 1)
		go func() {
			defer uServer.Close()
			b1 := make([]byte, len(ch1Early))
			if _, rerr := io.ReadFull(uServer, b1); rerr != nil {
				return
			}
			_, _ = uServer.Write(hrrRec)
			// Expect CCS + CH2 ONLY (no 0x17 early_data records).
			b2 := make([]byte, len(ccsRec)+len(chPlain))
			if _, rerr := io.ReadFull(uServer, b2); rerr != nil {
				return
			}
			upstreamGotCH2 <- b2
			_, _ = uServer.Write(append(append([]byte(nil), normalSHRec...), []byte("0RTT-OK")...))
		}()
		clientDone := make(chan string, 1)
		go func() {
			defer gClient.Close()
			// Client sends CH1(early_data) + CCS + two 0x17 early-data records before seeing HRR.
			flight1 := append(append(append(append([]byte(nil), ch1Early...), ccsRec...), earlyRec1...), earlyRec2...)
			_, _ = gClient.Write(flight1)
			hrrBuf := make([]byte, len(hrrRec))
			if _, rerr := io.ReadFull(gClient, hrrBuf); rerr != nil {
				clientDone <- "err:" + rerr.Error()
				return
			}
			// After HRR, client sends CH2 (no second CCS).
			_, _ = gClient.Write(chPlain)
			rest, _ := io.ReadAll(gClient)
			clientDone <- string(rest)
		}()

		ch1Rec, ch1Tail, sni1, ch1ED, err := readTLSClientHelloSplit(gProxy, maxInspectBytes, inspectReadTimeout, false, false)
		if err != nil || sni1 != "allowed.example" || !ch1ED {
			t.Fatalf("0-RTT CH1 split = (sni=%q earlyData=%v err=%v)", sni1, ch1ED, err)
		}
		gNext, uNext, reason, splice, allowed := h.inspectTLSHandshake(gProxy, uProxy, ch1Rec, ch1Tail, sni1, ch1ED)
		if !allowed || !splice || reason != "" {
			_ = gProxy.Close()
			_ = uProxy.Close()
			t.Fatalf("0-RTT+HRR valid flow failed: allowed=%v splice=%v reason=%q", allowed, splice, reason)
		}
		spliceBidirectionalWithIdle(gNext, uNext, 2*time.Second)
		_ = gProxy.Close()
		_ = uProxy.Close()

		gotUpstream := <-upstreamGotCH2
		wantUpstream := append(append([]byte(nil), ccsRec...), chPlain...)
		if !bytes.Equal(gotUpstream, wantUpstream) {
			t.Fatalf("upstream received unexpected post-HRR bytes (0x17 should be dropped): got len %d, want len %d", len(gotUpstream), len(wantUpstream))
		}
		if gotRest := <-clientDone; !strings.HasSuffix(gotRest, "0RTT-OK") {
			t.Fatalf("client did not receive post-HRR payload: %q", gotRest)
		}

		// (b) CH1(early_data) + CCS + 0x17 -> HRR -> CH2(attacker.example) fails closed.
		gClient2, gProxy2 := net.Pipe()
		uProxy2, uServer2 := net.Pipe()
		go func() {
			defer uServer2.Close()
			b1 := make([]byte, len(ch1Early))
			if _, rerr := io.ReadFull(uServer2, b1); rerr != nil {
				return
			}
			_, _ = uServer2.Write(hrrRec)
			_, _ = io.Copy(io.Discard, uServer2)
		}()
		go func() {
			defer gClient2.Close()
			flight1 := append(append(append([]byte(nil), ch1Early...), ccsRec...), earlyRec1...)
			_, _ = gClient2.Write(flight1)
			hrrBuf := make([]byte, len(hrrRec))
			_, _ = io.ReadFull(gClient2, hrrBuf)
			_, _ = gClient2.Write(chAttacker)
			_, _ = io.Copy(io.Discard, gClient2)
		}()
		ch1Rec2, ch1Tail2, sni1_2, ch1ED2, err := readTLSClientHelloSplit(gProxy2, maxInspectBytes, inspectReadTimeout, false, false)
		if err != nil || !ch1ED2 {
			t.Fatalf("0-RTT attacker CH1 split: ed=%v err=%v", ch1ED2, err)
		}
		_, _, reason2, _, allowed2 := h.inspectTLSHandshake(gProxy2, uProxy2, ch1Rec2, ch1Tail2, sni1_2, ch1ED2)
		_ = gProxy2.Close()
		_ = uProxy2.Close()
		if allowed2 || !strings.Contains(reason2, "TLS HRR SNI mismatch") {
			t.Fatalf("0-RTT+HRR mismatch: allowed=%v reason=%q", allowed2, reason2)
		}

		// (c) Non-early_data CH1 + 0x17 before CH2 MUST still be rejected.
		gClient3, gProxy3 := net.Pipe()
		uProxy3, uServer3 := net.Pipe()
		go func() {
			defer uServer3.Close()
			b1 := make([]byte, len(chPlain))
			if _, rerr := io.ReadFull(uServer3, b1); rerr != nil {
				return
			}
			_, _ = uServer3.Write(hrrRec)
			_, _ = io.Copy(io.Discard, uServer3)
		}()
		go func() {
			defer gClient3.Close()
			_, _ = gClient3.Write(append(append([]byte(nil), chPlain...), earlyRec1...))
			_, _ = io.Copy(io.Discard, gClient3)
		}()
		ch1Rec3, ch1Tail3, sni1_3, ch1ED3, err := readTLSClientHelloSplit(gProxy3, maxInspectBytes, inspectReadTimeout, false, false)
		if err != nil || ch1ED3 {
			t.Fatalf("non-early_data CH1 split: ed=%v err=%v", ch1ED3, err)
		}
		_, _, reason3, _, allowed3 := h.inspectTLSHandshake(gProxy3, uProxy3, ch1Rec3, ch1Tail3, sni1_3, ch1ED3)
		_ = gProxy3.Close()
		_ = uProxy3.Close()
		if allowed3 || !strings.Contains(reason3, "expected TLS handshake record") {
			t.Fatalf("non-early_data 0x17 before CH2: allowed=%v reason=%q, want rejected", allowed3, reason3)
		}
	})

	// 2. ServerHello inspection uses tcpIdleTimeout (not upstreamDialTimeout)
	//    and returns a non-empty diagnostic reason when upstream closes or times out.
	t.Run("ServerHelloWaitUsesIdleTimeoutAndReportsReason", func(t *testing.T) {
		h := NewEgressHandler(pol, NewFakeIPPool(), &stubResolver{}, nil, EgressOptions{
			UpstreamDialTimeout: 50 * time.Millisecond,
			TCPIdleTimeout:      250 * time.Millisecond,
		})

		// (a) Slow ServerHello arriving at 120ms (> 50ms dial timeout, < 250ms idle timeout) succeeds.
		gClient, gProxy := net.Pipe()
		uProxy, uServer := net.Pipe()
		go func() {
			defer uServer.Close()
			b1 := make([]byte, len(chPlain))
			if _, rerr := io.ReadFull(uServer, b1); rerr != nil {
				return
			}
			time.Sleep(120 * time.Millisecond)
			_, _ = uServer.Write(normalSHRec)
		}()
		go func() {
			defer gClient.Close()
			_, _ = gClient.Write(chPlain)
			_, _ = io.Copy(io.Discard, gClient)
		}()
		ch1Rec, ch1Tail, sni1, ch1ED, err := readTLSClientHelloSplit(gProxy, maxInspectBytes, inspectReadTimeout, false, false)
		if err != nil {
			t.Fatalf("slow SH CH1 split: %v", err)
		}
		_, _, reason, splice, allowed := h.inspectTLSHandshake(gProxy, uProxy, ch1Rec, ch1Tail, sni1, ch1ED)
		_ = gProxy.Close()
		_ = uProxy.Close()
		if !allowed || !splice || reason != "" {
			t.Fatalf("slow ServerHello (>dialTimeout, <idleTimeout) failed: allowed=%v splice=%v reason=%q", allowed, splice, reason)
		}

		// (b) Upstream silent past tcpIdleTimeout returns non-empty diagnostic reason.
		gClient2, gProxy2 := net.Pipe()
		uProxy2, uServer2 := net.Pipe()
		go func() {
			defer uServer2.Close()
			b1 := make([]byte, len(chPlain))
			_, _ = io.ReadFull(uServer2, b1)
			time.Sleep(500 * time.Millisecond)
		}()
		go func() {
			defer gClient2.Close()
			_, _ = gClient2.Write(chPlain)
			_, _ = io.Copy(io.Discard, gClient2)
		}()
		ch1Rec2, ch1Tail2, sni1_2, ch1ED2, err := readTLSClientHelloSplit(gProxy2, maxInspectBytes, inspectReadTimeout, false, false)
		if err != nil {
			t.Fatalf("timeout SH CH1 split: %v", err)
		}
		_, _, reason2, splice2, allowed2 := h.inspectTLSHandshake(gProxy2, uProxy2, ch1Rec2, ch1Tail2, sni1_2, ch1ED2)
		_ = gProxy2.Close()
		_ = uProxy2.Close()
		if !allowed2 || splice2 || !strings.Contains(reason2, "TLS ServerHello inspection ended before splice") {
			t.Fatalf("silent ServerHello: allowed=%v splice=%v reason=%q, want diagnostic reason", allowed2, splice2, reason2)
		}
	})
}

type r26DeadlineConn struct {
	net.Conn
	mu          sync.Mutex
	readDead    time.Time
	hasReadDead bool
}

func (c *r26DeadlineConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	if !t.IsZero() && !c.hasReadDead {
		c.readDead = t
		c.hasReadDead = true
	}
	c.mu.Unlock()
	return c.Conn.SetReadDeadline(t)
}

func TestRound26Hardening(t *testing.T) {
	buildServerHelloRecord := func(isHRR bool) []byte {
		var rnd [32]byte
		if isHRR {
			rnd = tlsHelloRetryRequestRandom
		} else {
			for i := range rnd {
				rnd[i] = byte(0x20 + i)
			}
		}
		var body []byte
		body = append(body, 0x03, 0x03)
		body = append(body, rnd[:]...)
		body = append(body, 0x00)
		body = append(body, 0x13, 0x01)
		body = append(body, 0x00)
		body = append(body, 0x00, 0x00)
		hs := make([]byte, 4+len(body))
		hs[0] = 0x02
		hs[1] = byte(len(body) >> 16)
		hs[2] = byte(len(body) >> 8)
		hs[3] = byte(len(body))
		copy(hs[4:], body)
		rec := make([]byte, 5+len(hs))
		rec[0] = 0x16
		rec[1] = 0x03
		rec[2] = 0x03
		rec[3] = byte(len(hs) >> 8)
		rec[4] = byte(len(hs))
		copy(rec[5:], hs)
		return rec
	}

	tcpPair := func(t *testing.T) (*net.TCPConn, net.Conn) {
		t.Helper()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen pair: %v", err)
		}
		defer ln.Close()
		srvCh := make(chan net.Conn, 1)
		go func() {
			c, _ := ln.Accept()
			srvCh <- c
		}()
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatalf("dial pair: %v", err)
		}
		srv := <-srvCh
		if srv == nil {
			_ = c.Close()
			t.Fatalf("accept pair failed")
		}
		return c.(*net.TCPConn), srv
	}

	hrrRec := buildServerHelloRecord(true)
	normalSHRec := buildServerHelloRecord(false)
	chPlain := buildRawClientHelloRecord(buildSNIExt("allowed.example"), -1, nil)

	// 1. Default options (TCPIdleTimeout == 0):
	//    - Wait 1 and Wait 2 (post-HRR) both abort promptly on guest TCP RST
	//      while upstream is silent, closing upstream and releasing the flow.
	//    - Default ServerHello read arms a finite handshake deadline (~30s), not 0.
	//    - Guest FIN (half-close) is NOT treated as a reset and still receives ServerHello.
	//    - Pipelined bytes sent during ServerHello wait are preserved in order.
	t.Run("TLSServerHelloDefaultOptionsResetAndHalfClose", func(t *testing.T) {
		pol, err := NewPolicyEngine(PolicyConfig{DefaultEgress: "deny"})
		if err != nil {
			t.Fatalf("NewPolicyEngine: %v", err)
		}
		// Default EgressOptions (TCPIdleTimeout == 0).
		h := NewEgressHandler(pol, NewFakeIPPool(), &stubResolver{}, nil)
		defer h.CloseAll()

		// (a) Wait 1: silent upstream + guest TCP RST releases immediately and sets finite deadline.
		gClient, gProxy := tcpPair(t)
		defer gProxy.Close()
		uClient, uServer := tcpPair(t)
		defer uServer.Close()
		uObserved := &r26DeadlineConn{Conn: uClient}
		defer uObserved.Close()

		upGotCH1 := make(chan struct{}, 1)
		upClosed := make(chan struct{}, 1)
		go func() {
			buf := make([]byte, len(chPlain))
			if _, rerr := io.ReadFull(uServer, buf); rerr == nil {
				upGotCH1 <- struct{}{}
			}
			var b [1]byte
			_, _ = uServer.Read(b[:])
			upClosed <- struct{}{}
		}()

		if _, err := gClient.Write(chPlain); err != nil {
			t.Fatalf("write CH1: %v", err)
		}
		ch1Rec, ch1Tail, sni1, ch1ED, err := readTLSClientHelloSplit(gProxy, maxInspectBytes, inspectReadTimeout, false, false)
		if err != nil {
			t.Fatalf("CH1 split: %v", err)
		}

		done := make(chan struct {
			reason  string
			splice  bool
			allowed bool
		}, 1)
		start := time.Now()
		go func() {
			_, _, reason, splice, allowed := h.inspectTLSHandshake(gProxy, uObserved, ch1Rec, ch1Tail, sni1, ch1ED)
			done <- struct {
				reason  string
				splice  bool
				allowed bool
			}{reason, splice, allowed}
		}()

		select {
		case <-upGotCH1:
		case <-time.After(2 * time.Second):
			t.Fatalf("upstream did not receive CH1")
		}
		// Trigger a genuine TCP RST from the guest while upstream remains silent.
		_ = gClient.SetLinger(0)
		_ = gClient.Close()

		select {
		case res := <-done:
			if time.Since(start) > 2*time.Second {
				t.Fatalf("guest RST took too long (%v) to abort silent ServerHello wait", time.Since(start))
			}
			if !res.allowed || res.splice || !strings.Contains(res.reason, "guest connection reset") {
				t.Fatalf("Wait 1 RST = (allowed=%v splice=%v reason=%q), want guest connection reset", res.allowed, res.splice, res.reason)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("Wait 1 did not abort after guest TCP RST under default options")
		}
		select {
		case <-upClosed:
		case <-time.After(2 * time.Second):
			t.Fatalf("upstream socket was not closed after Wait 1 guest RST")
		}
		uObserved.mu.Lock()
		hasDead := uObserved.hasReadDead
		deadDelta := time.Until(uObserved.readDead)
		uObserved.mu.Unlock()
		if !hasDead || deadDelta <= 0 || deadDelta > defaultTLSHandshakeTimeout+time.Second {
			t.Fatalf("expected finite defaultTLSHandshakeTimeout (~%v) on upstream read, got hasDead=%v delta=%v", defaultTLSHandshakeTimeout, hasDead, deadDelta)
		}

		// (b) Wait 2 (post-HRR): silent upstream after CH2 + guest TCP RST aborts promptly.
		gClient2, gProxy2 := tcpPair(t)
		defer gProxy2.Close()
		uProxy2, uServer2 := tcpPair(t)
		defer uProxy2.Close()
		defer uServer2.Close()

		upGotCH2 := make(chan struct{}, 1)
		upClosed2 := make(chan struct{}, 1)
		go func() {
			b1 := make([]byte, len(chPlain))
			if _, rerr := io.ReadFull(uServer2, b1); rerr != nil {
				return
			}
			_, _ = uServer2.Write(hrrRec)
			b2 := make([]byte, len(chPlain))
			if _, rerr := io.ReadFull(uServer2, b2); rerr != nil {
				return
			}
			upGotCH2 <- struct{}{}
			var b [1]byte
			_, _ = uServer2.Read(b[:])
			upClosed2 <- struct{}{}
		}()

		if _, err := gClient2.Write(chPlain); err != nil {
			t.Fatalf("write CH1 (HRR): %v", err)
		}
		ch1Rec2, ch1Tail2, sni1_2, ch1ED2, err := readTLSClientHelloSplit(gProxy2, maxInspectBytes, inspectReadTimeout, false, false)
		if err != nil {
			t.Fatalf("CH1 (HRR) split: %v", err)
		}
		done2 := make(chan struct {
			reason  string
			splice  bool
			allowed bool
		}, 1)
		go func() {
			_, _, reason, splice, allowed := h.inspectTLSHandshake(gProxy2, uProxy2, ch1Rec2, ch1Tail2, sni1_2, ch1ED2)
			done2 <- struct {
				reason  string
				splice  bool
				allowed bool
			}{reason, splice, allowed}
		}()

		hrrBuf := make([]byte, len(hrrRec))
		if _, err := io.ReadFull(gClient2, hrrBuf); err != nil {
			t.Fatalf("read HRR: %v", err)
		}
		if _, err := gClient2.Write(chPlain); err != nil {
			t.Fatalf("write CH2: %v", err)
		}
		select {
		case <-upGotCH2:
		case <-time.After(2 * time.Second):
			t.Fatalf("upstream did not receive CH2")
		}
		_ = gClient2.SetLinger(0)
		_ = gClient2.Close()

		select {
		case res := <-done2:
			if !res.allowed || res.splice || !strings.Contains(res.reason, "guest connection reset") {
				t.Fatalf("Wait 2 RST = (allowed=%v splice=%v reason=%q), want guest connection reset", res.allowed, res.splice, res.reason)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("Wait 2 (post-HRR) did not abort after guest TCP RST under default options")
		}
		select {
		case <-upClosed2:
		case <-time.After(2 * time.Second):
			t.Fatalf("upstream socket was not closed after Wait 2 guest RST")
		}

		// (c) Guest half-close (FIN) during Wait 1 is NOT treated as a reset;
		//     delayed ServerHello still succeeds and splices cleanly.
		gClient3, gProxy3 := tcpPair(t)
		defer gClient3.Close()
		defer gProxy3.Close()
		uProxy3, uServer3 := tcpPair(t)
		defer uProxy3.Close()
		defer uServer3.Close()

		go func() {
			b1 := make([]byte, len(chPlain))
			if _, rerr := io.ReadFull(uServer3, b1); rerr != nil {
				return
			}
			time.Sleep(100 * time.Millisecond)
			_, _ = uServer3.Write(append(append([]byte(nil), normalSHRec...), []byte("HALF-CLOSE-OK")...))
			_ = uServer3.Close()
		}()
		if _, err := gClient3.Write(chPlain); err != nil {
			t.Fatalf("write CH1 (FIN): %v", err)
		}
		ch1Rec3, ch1Tail3, sni1_3, ch1ED3, err := readTLSClientHelloSplit(gProxy3, maxInspectBytes, inspectReadTimeout, false, false)
		if err != nil {
			t.Fatalf("CH1 (FIN) split: %v", err)
		}
		if err := gClient3.CloseWrite(); err != nil {
			t.Fatalf("CloseWrite: %v", err)
		}
		gNext3, uNext3, reason3, splice3, allowed3 := h.inspectTLSHandshake(gProxy3, uProxy3, ch1Rec3, ch1Tail3, sni1_3, ch1ED3)
		if !allowed3 || !splice3 || reason3 != "" {
			t.Fatalf("FIN half-close during ServerHello failed: allowed=%v splice=%v reason=%q", allowed3, splice3, reason3)
		}
		spliceBidirectionalWithIdle(gNext3, uNext3, 0)
		got3, _ := io.ReadAll(gClient3)
		if !bytes.Contains(got3, []byte("HALF-CLOSE-OK")) {
			t.Fatalf("guest did not receive delayed ServerHello after FIN half-close: %q", string(got3))
		}

		// (d) Pipelined guest bytes sent while waiting for normal ServerHello are preserved in order.
		gClient4, gProxy4 := tcpPair(t)
		defer gClient4.Close()
		defer gProxy4.Close()
		uProxy4, uServer4 := tcpPair(t)
		defer uProxy4.Close()
		defer uServer4.Close()

		pipelined := []byte("PIPELINED-CLIENT-PAYLOAD-ORDER")
		upGotPipelined := make(chan string, 1)
		go func() {
			b1 := make([]byte, len(chPlain))
			if _, rerr := io.ReadFull(uServer4, b1); rerr != nil {
				return
			}
			time.Sleep(80 * time.Millisecond)
			_, _ = uServer4.Write(normalSHRec)
			pbuf := make([]byte, len(pipelined))
			_, _ = io.ReadFull(uServer4, pbuf)
			upGotPipelined <- string(pbuf)
			_ = uServer4.Close()
		}()
		if _, err := gClient4.Write(chPlain); err != nil {
			t.Fatalf("write CH1 (pipelined): %v", err)
		}
		ch1Rec4, ch1Tail4, sni1_4, ch1ED4, err := readTLSClientHelloSplit(gProxy4, maxInspectBytes, inspectReadTimeout, false, false)
		if err != nil {
			t.Fatalf("CH1 (pipelined) split: %v", err)
		}
		go func() {
			time.Sleep(20 * time.Millisecond)
			_, _ = gClient4.Write(pipelined)
		}()
		gNext4, uNext4, reason4, splice4, allowed4 := h.inspectTLSHandshake(gProxy4, uProxy4, ch1Rec4, ch1Tail4, sni1_4, ch1ED4)
		if !allowed4 || !splice4 || reason4 != "" {
			t.Fatalf("pipelined bytes during ServerHello failed: allowed=%v splice=%v reason=%q", allowed4, splice4, reason4)
		}
		spliceDone4 := make(chan struct{})
		go func() {
			defer close(spliceDone4)
			spliceBidirectionalWithIdle(gNext4, uNext4, 0)
		}()
		select {
		case got := <-upGotPipelined:
			if got != string(pipelined) {
				t.Fatalf("pipelined payload mismatch: got %q want %q", got, string(pipelined))
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("upstream did not receive pipelined guest payload")
		}
		_ = gClient4.Close()
		<-spliceDone4
	})

	// 2. DNS-over-TCP > 65,535-byte rebuilt answer returns bounded SERVFAIL
	//    instead of wrapping uint16 length and desynchronizing the TCP stream.
	t.Run("DNSOverTCPOversizedResponseReturnsServFailWithoutDesync", func(t *testing.T) {
		pol, err := NewPolicyEngine(PolicyConfig{
			DefaultEgress: "allow",
			BlockPrivate:  boolPtr(false),
			InspectSNI:    boolPtr(false),
		})
		if err != nil {
			t.Fatalf("NewPolicyEngine: %v", err)
		}
		// Build a TXT answer exceeding 65,535 bytes once re-emitted under the question name.
		bigSeg := strings.Repeat("A", 250)
		bigRecords := make([][]string, 270)
		for i := range bigRecords {
			bigRecords[i] = []string{bigSeg}
		}
		longAlias := strings.Repeat("a", 50) + "." + strings.Repeat("b", 50) + ".example"
		res := &r14RawTXTResolver{
			stubResolver: stubResolver{records: map[string][]net.IP{
				"after.example": {net.IPv4(93, 184, 216, 34)},
			}},
			txtSegments: map[string][][]string{
				longAlias: bigRecords,
			},
		}
		// Sanity-check that resolveNonAddressDNS genuinely builds >65,535 bytes for this input.
		q1Name, _ := dnsmessage.NewName(longAlias + ".")
		rawOversized, err := resolveNonAddressDNS(
			context.Background(),
			res,
			dnsmessage.Header{ID: 0x2601, RecursionDesired: true},
			dnsmessage.Question{Name: q1Name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET},
			longAlias,
			longAlias+".",
		)
		if err != nil {
			t.Fatalf("resolveNonAddressDNS sanity check: %v", err)
		}
		if len(rawOversized) <= dnsTCPMaxPayload {
			t.Fatalf("expected raw rebuilt TXT response > %d bytes, got %d", dnsTCPMaxPayload, len(rawOversized))
		}

		srv := &DNSServer{
			policy:   pol,
			fakeIPs:  NewFakeIPPool(),
			resolver: res,
			tcpConns: make(map[net.Conn]struct{}),
		}

		clientConn, serverConn := net.Pipe()
		defer clientConn.Close()
		done := make(chan struct{})
		go func() {
			defer close(done)
			srv.handleTCPConn(context.Background(), serverConn)
		}()

		writeTCPQuery := func(q []byte) []byte {
			t.Helper()
			var lb [2]byte
			binary.BigEndian.PutUint16(lb[:], uint16(len(q)))
			if _, werr := writeAll(clientConn, lb[:], q); werr != nil {
				t.Fatalf("write TCP DNS query: %v", werr)
			}
			if _, rerr := io.ReadFull(clientConn, lb[:]); rerr != nil {
				t.Fatalf("read TCP DNS response length: %v", rerr)
			}
			n := int(binary.BigEndian.Uint16(lb[:]))
			resp := make([]byte, n)
			if _, rerr := io.ReadFull(clientConn, resp); rerr != nil {
				t.Fatalf("read TCP DNS response body: %v", rerr)
			}
			return resp
		}

		// Query 1: oversized TXT response must become bounded SERVFAIL (<= 65535 bytes).
		b1 := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x2601, RecursionDesired: true})
		_ = b1.StartQuestions()
		_ = b1.Question(dnsmessage.Question{Name: q1Name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET})
		q1, _ := b1.Finish()

		r1 := writeTCPQuery(q1)
		var p1 dnsmessage.Parser
		h1, err := p1.Start(r1)
		if err != nil {
			t.Fatalf("parse SERVFAIL response: %v", err)
		}
		if h1.ID != 0x2601 || h1.RCode != dnsmessage.RCodeServerFailure {
			t.Fatalf("oversized TCP DNS response: id=0x%x rcode=%v, want 0x2601 SERVFAIL", h1.ID, h1.RCode)
		}

		// Query 2 on the SAME TCP connection must stay synchronized and succeed.
		q2Name, _ := dnsmessage.NewName("after.example.")
		b2 := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x2602, RecursionDesired: true})
		_ = b2.StartQuestions()
		_ = b2.Question(dnsmessage.Question{Name: q2Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
		q2, _ := b2.Finish()

		r2 := writeTCPQuery(q2)
		var p2 dnsmessage.Parser
		h2, err := p2.Start(r2)
		if err != nil {
			t.Fatalf("parse follow-up TCP DNS response: %v", err)
		}
		if h2.ID != 0x2602 || h2.RCode != dnsmessage.RCodeSuccess {
			t.Fatalf("follow-up TCP DNS query desynchronized: id=0x%x rcode=%v, want 0x2602 NOERROR", h2.ID, h2.RCode)
		}
		_ = clientConn.Close()
		<-done
	})

	// 3. DNS opcode validation (NOTIMP preserving opcode) and QUERY QDCOUNT != 1 (FORMERR).
	t.Run("DNSUnsupportedOpcodeAndMultipleQuestions", func(t *testing.T) {
		pol, err := NewPolicyEngine(PolicyConfig{
			DefaultEgress: "allow",
			BlockPrivate:  boolPtr(false),
			InspectSNI:    boolPtr(false),
		})
		if err != nil {
			t.Fatalf("NewPolicyEngine: %v", err)
		}
		var hostCalls atomic.Int32
		res := &r11FuncResolver{
			lookup: func(_ context.Context, _ string) ([]net.IPAddr, error) {
				hostCalls.Add(1)
				return []net.IPAddr{{IP: net.IPv4(93, 184, 216, 34)}}, nil
			},
		}
		srv := &DNSServer{
			policy:   pol,
			fakeIPs:  NewFakeIPPool(),
			resolver: res,
			tcpConns: make(map[net.Conn]struct{}),
		}

		// (a) DNS UPDATE (opcode 5) with SOA zone question -> NOTIMP with OpCode=5.
		zoneName, _ := dnsmessage.NewName("example.com.")
		ub := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x2610, OpCode: 5})
		_ = ub.StartQuestions()
		_ = ub.Question(dnsmessage.Question{Name: zoneName, Type: dnsmessage.TypeSOA, Class: dnsmessage.ClassINET})
		updateReq, _ := ub.Finish()

		updateResp, err := srv.HandleQuery(context.Background(), updateReq)
		if err != nil {
			t.Fatalf("HandleQuery UPDATE: %v", err)
		}
		var up dnsmessage.Parser
		uh, err := up.Start(updateResp)
		if err != nil {
			t.Fatalf("parse UPDATE response: %v", err)
		}
		if uh.ID != 0x2610 || uh.OpCode != 5 || uh.RCode != dnsmessage.RCodeNotImplemented {
			t.Fatalf("UPDATE response = (id=0x%x opcode=%d rcode=%v), want 0x2610 opcode=5 NOTIMP", uh.ID, uh.OpCode, uh.RCode)
		}

		// (b) DNS NOTIFY (opcode 4) with 0 questions -> NOTIMP with OpCode=4.
		nb := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x2611, OpCode: 4})
		notifyReq, _ := nb.Finish()
		notifyResp, err := srv.HandleQuery(context.Background(), notifyReq)
		if err != nil {
			t.Fatalf("HandleQuery NOTIFY: %v", err)
		}
		var np dnsmessage.Parser
		nh, err := np.Start(notifyResp)
		if err != nil || nh.ID != 0x2611 || nh.OpCode != 4 || nh.RCode != dnsmessage.RCodeNotImplemented {
			t.Fatalf("NOTIFY response = (id=0x%x opcode=%d rcode=%v err=%v), want 0x2611 opcode=4 NOTIMP", nh.ID, nh.OpCode, nh.RCode, err)
		}

		// (c) QUERY with 2 questions -> FORMERR with QDCOUNT=0 (RFC 9619).
		qA, _ := dnsmessage.NewName("a.example.")
		qB, _ := dnsmessage.NewName("b.example.")
		mb := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x2612, RecursionDesired: true})
		_ = mb.StartQuestions()
		_ = mb.Question(dnsmessage.Question{Name: qA, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
		_ = mb.Question(dnsmessage.Question{Name: qB, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
		multiReq, _ := mb.Finish()

		multiResp, err := srv.HandleQuery(context.Background(), multiReq)
		if err != nil {
			t.Fatalf("HandleQuery multi-question: %v", err)
		}
		var mp dnsmessage.Parser
		mh, err := mp.Start(multiResp)
		if err != nil || mh.ID != 0x2612 || mh.OpCode != 0 || mh.RCode != dnsmessage.RCodeFormatError {
			t.Fatalf("multi-question response = (id=0x%x opcode=%d rcode=%v err=%v), want FORMERR", mh.ID, mh.OpCode, mh.RCode, err)
		}
		if _, qerr := mp.Question(); !errors.Is(qerr, dnsmessage.ErrSectionDone) {
			t.Fatalf("expected QDCOUNT=0 on FORMERR, got err=%v", qerr)
		}

		// (d) QUERY with 0 questions -> FORMERR.
		zb := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x2613, RecursionDesired: true})
		zeroReq, _ := zb.Finish()
		zeroResp, err := srv.HandleQuery(context.Background(), zeroReq)
		if err != nil {
			t.Fatalf("HandleQuery 0-question: %v", err)
		}
		var zp dnsmessage.Parser
		zh, err := zp.Start(zeroResp)
		if err != nil || zh.ID != 0x2613 || zh.RCode != dnsmessage.RCodeFormatError {
			t.Fatalf("0-question response = (id=0x%x rcode=%v err=%v), want FORMERR", zh.ID, zh.RCode, err)
		}

		if hostCalls.Load() != 0 {
			t.Fatalf("expected 0 host DNS lookups for rejected opcodes/multi-question queries, got %d", hostCalls.Load())
		}
	})

	// 4. Go parseCIDROrIP also rejects IPv6 zone IDs (matching Python validation).
	t.Run("GoCIDRParserRejectsIPv6Zones", func(t *testing.T) {
		for _, bad := range []string{"fe80::a%en0/64", "fe80::1%en0"} {
			if _, err := parseCIDROrIP(bad); err == nil {
				t.Fatalf("parseCIDROrIP(%q) unexpectedly succeeded", bad)
			}
		}
	})
}

func TestRound27Hardening(t *testing.T) {
	// 1. NAT64 singleflight probe completing AFTER all waiters cancel must still
	//    revoke existing active flows that become private/disallowed under the
	//    newly discovered prefix.
	t.Run("NAT64ProbeRevokesActiveFlowAfterAllWaitersCancel", func(t *testing.T) {
		pol, err := NewPolicyEngine(PolicyConfig{
			DefaultEgress: "allow",
			BlockPrivate:  boolPtr(true),
			InspectSNI:    boolPtr(false),
		})
		if err != nil {
			t.Fatalf("NewPolicyEngine: %v", err)
		}

		probeStarted := make(chan struct{})
		releaseProbe := make(chan struct{})
		var lookupCalls atomic.Int32
		res := &r11FuncResolver{
			lookup: func(_ context.Context, host string) ([]net.IPAddr, error) {
				if host == "ipv4only.arpa." {
					if lookupCalls.Add(1) == 1 {
						close(probeStarted)
					}
					<-releaseProbe
					return []net.IPAddr{
						{IP: net.ParseIP("2001:db8:64::c000:aa")}, // 192.0.0.170
						{IP: net.ParseIP("2001:db8:64::c000:ab")}, // 192.0.0.171
					}, nil
				}
				return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
			},
		}

		h := NewEgressHandler(pol, NewFakeIPPool(), res, nil)
		defer h.CloseAll()

		// Simulate an active TCP flow to 2001:db8:64::a00:1 (embeds 10.0.0.1 once
		// 2001:db8:64::/96 is discovered), initially allowed before discovery.
		clientPipe, serverPipe := net.Pipe()
		defer serverPipe.Close()
		f := &activeFlow{
			proto:     "tcp",
			dstPort:   443,
			dstIP:     netip.MustParseAddr("2001:db8:64::a00:1"),
			guestConn: clientPipe,
		}
		unregister := h.registerFlow(f)
		defer unregister()

		// Start the sole waiter, wait for the probe to launch, then cancel the waiter.
		waitCtx, cancelWait := context.WithCancel(context.Background())
		waiterDone := make(chan bool, 1)
		go func() {
			waiterDone <- h.ensureNAT64Discovery(waitCtx, []netip.Addr{netip.MustParseAddr("2001:db8:64::1")})
		}()
		<-probeStarted
		cancelWait()
		if known := <-waiterDone; known {
			t.Fatalf("expected cancelled waiter to observe known=false")
		}

		// Now let the background probe complete with zero active waiters.
		close(releaseProbe)

		// Active flow must be closed promptly by the publishing goroutine.
		closedCh := make(chan error, 1)
		go func() {
			var b [1]byte
			_, rerr := serverPipe.Read(b[:])
			closedCh <- rerr
		}()
		select {
		case rerr := <-closedCh:
			if rerr == nil {
				t.Fatalf("expected active NAT64-private flow to be closed after probe completion")
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("active NAT64-private flow was NOT revoked after background probe completed with zero waiters")
		}

		// Subsequent cache hit must observe known=true without firing another lookup.
		if !h.ensureNAT64Discovery(context.Background(), []netip.Addr{netip.MustParseAddr("2001:db8:64::2")}) {
			t.Fatalf("expected cached NAT64 discovery to return known=true")
		}
		if got := lookupCalls.Load(); got != 1 {
			t.Fatalf("expected exactly 1 ipv4only.arpa. lookup, got %d", got)
		}
	})

	// 2. parseWireAnswer must validate Question.Class == ClassINET (and single
	//    question) before TC/RCODE handling, and skip non-ClassINET answer RRs.
	t.Run("ParseWireAnswerValidatesQuestionClassAndSkipsNonINAnswers", func(t *testing.T) {
		qName, _ := dnsmessage.NewName("txt.example.")

		// (a) Non-IN question class rejected even when TC=1 or RCode=NXDOMAIN.
		for _, tc := range []struct {
			name      string
			truncated bool
			rcode     dnsmessage.RCode
		}{
			{"class_chaos_noerror", false, dnsmessage.RCodeSuccess},
			{"class_chaos_truncated", true, dnsmessage.RCodeSuccess},
			{"class_chaos_nxdomain", false, dnsmessage.RCodeNameError},
		} {
			b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
				ID:        0x2701,
				Response:  true,
				Truncated: tc.truncated,
				RCode:     tc.rcode,
			})
			_ = b.StartQuestions()
			_ = b.Question(dnsmessage.Question{Name: qName, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassCHAOS})
			raw, _ := b.Finish()
			if _, _, err := parseWireAnswer(raw, 0x2701, "txt.example.", dnsmessage.TypeTXT); err == nil {
				t.Fatalf("%s: expected error for non-IN question class", tc.name)
			}
		}

		// (b) Multi-question upstream reply rejected.
		bMulti := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x2702, Response: true})
		_ = bMulti.StartQuestions()
		_ = bMulti.Question(dnsmessage.Question{Name: qName, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET})
		_ = bMulti.Question(dnsmessage.Question{Name: qName, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET})
		rawMulti, _ := bMulti.Finish()
		if _, _, err := parseWireAnswer(rawMulti, 0x2702, "txt.example.", dnsmessage.TypeTXT); err == nil {
			t.Fatalf("expected error for multi-question upstream DNS response")
		}

		// (c) Non-IN answer record skipped while IN answer record is kept.
		bAns := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x2703, Response: true})
		_ = bAns.StartQuestions()
		_ = bAns.Question(dnsmessage.Question{Name: qName, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET})
		_ = bAns.StartAnswers()
		_ = bAns.TXTResource(
			dnsmessage.ResourceHeader{Name: qName, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassCHAOS, TTL: 60},
			dnsmessage.TXTResource{TXT: []string{"wrong-chaos"}},
		)
		_ = bAns.TXTResource(
			dnsmessage.ResourceHeader{Name: qName, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET, TTL: 60},
			dnsmessage.TXTResource{TXT: []string{"right-inet"}},
		)
		rawAns, _ := bAns.Finish()
		ans, truncated, err := parseWireAnswer(rawAns, 0x2703, "txt.example.", dnsmessage.TypeTXT)
		if err != nil || truncated {
			t.Fatalf("parseWireAnswer mixed-class answers: truncated=%v err=%v", truncated, err)
		}
		if len(ans.TXT) != 1 || len(ans.TXT[0]) != 1 || ans.TXT[0][0] != "right-inet" {
			t.Fatalf("expected only IN TXT record [right-inet], got %+v", ans.TXT)
		}
	})

	// 3. Monotonic idle timers keep active flows alive and expire silent flows.
	t.Run("MonotonicIdleTimersExpireSilentConnections", func(t *testing.T) {
		a1, a2 := net.Pipe()
		b1, b2 := net.Pipe()
		defer a1.Close()
		defer b2.Close()

		done := make(chan struct{})
		go func() {
			defer close(done)
			spliceBidirectionalWithIdle(a2, b1, 120*time.Millisecond)
		}()

		// Keep the flow alive past the idle timeout with periodic traffic.
		for i := 0; i < 3; i++ {
			time.Sleep(60 * time.Millisecond)
			if _, err := a1.Write([]byte("ping")); err != nil {
				t.Fatalf("write %d failed prematurely: %v", i, err)
			}
			buf := make([]byte, 4)
			if _, err := io.ReadFull(b2, buf); err != nil {
				t.Fatalf("read %d failed prematurely: %v", i, err)
			}
		}

		// Now stay silent and verify the idle watcher closes the splice.
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatalf("spliceBidirectionalWithIdle did not expire after silence")
		}
	})
}

func TestRound28Hardening(t *testing.T) {
	// 1. DNS packets with QR=1 (Response=true) delivered to the guest-facing
	//    listener must be dropped silently in both the normal and saturated-UDP
	//    paths without invoking the host resolver.
	t.Run("DropDNSResponsesOnGuestListener", func(t *testing.T) {
		pol, err := NewPolicyEngine(PolicyConfig{
			DefaultEgress: "allow",
			BlockPrivate:  boolPtr(false),
			InspectSNI:    boolPtr(false),
		})
		if err != nil {
			t.Fatalf("NewPolicyEngine: %v", err)
		}
		var hostCalls atomic.Int32
		res := &r11FuncResolver{
			lookup: func(_ context.Context, _ string) ([]net.IPAddr, error) {
				hostCalls.Add(1)
				return []net.IPAddr{{IP: net.IPv4(93, 184, 216, 34)}}, nil
			},
		}
		srv := &DNSServer{
			policy:   pol,
			fakeIPs:  NewFakeIPPool(),
			resolver: res,
			tcpConns: make(map[net.Conn]struct{}),
		}

		qName, _ := dnsmessage.NewName("example.com.")
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
			ID:                 0x2801,
			Response:           true,
			RecursionDesired:   true,
			RecursionAvailable: true,
		})
		_ = b.StartQuestions()
		_ = b.Question(dnsmessage.Question{Name: qName, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
		_ = b.StartAnswers()
		_ = b.AResource(
			dnsmessage.ResourceHeader{Name: qName, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
			dnsmessage.AResource{A: [4]byte{93, 184, 216, 34}},
		)
		rawReply, _ := b.Finish()

		resp, err := srv.HandleQuery(context.Background(), rawReply)
		if err != nil || len(resp) != 0 {
			t.Fatalf("HandleQuery(QR=1) = (%d bytes, %v), want (0, nil)", len(resp), err)
		}
		sfResp, sfErr := buildDNSServFail(rawReply)
		if sfErr != nil || len(sfResp) != 0 {
			t.Fatalf("buildDNSServFail(QR=1) = (%d bytes, %v), want (0, nil)", len(sfResp), sfErr)
		}
		if got := hostCalls.Load(); got != 0 {
			t.Fatalf("expected 0 host DNS lookups for QR=1 packet, got %d", got)
		}
	})

	// 2. Preserve CNAME chains on negative replies (single-reply dangling CNAME
	//    NXDOMAIN, multi-hop follow-up NXDOMAIN, and multi-hop CNAME NODATA).
	t.Run("PreserveCNAMEChainOnNXDOMAINAndNegativeReplies", func(t *testing.T) {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen mock upstream DNS: %v", err)
		}
		defer pc.Close()

		go func() {
			buf := make([]byte, 4096)
			for {
				n, peer, rerr := pc.ReadFrom(buf)
				if rerr != nil {
					return
				}
				var p dnsmessage.Parser
				hdr, perr := p.Start(buf[:n])
				if perr != nil {
					continue
				}
				q, qerr := p.Question()
				if qerr != nil {
					continue
				}
				name := normalizeDomain(q.Name.String())
				var rb dnsmessage.Builder
				switch name {
				case "alias.example":
					rb = dnsmessage.NewBuilder(nil, dnsmessage.Header{
						ID:                 hdr.ID,
						Response:           true,
						RecursionDesired:   hdr.RecursionDesired,
						RecursionAvailable: true,
						RCode:              dnsmessage.RCodeNameError,
					})
					_ = rb.StartQuestions()
					_ = rb.Question(q)
					_ = rb.StartAnswers()
					tgt, _ := dnsmessage.NewName("missing.example.")
					_ = rb.CNAMEResource(
						dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET, TTL: 60},
						dnsmessage.CNAMEResource{CNAME: tgt},
					)
				case "alias2.example":
					rb = dnsmessage.NewBuilder(nil, dnsmessage.Header{
						ID:                 hdr.ID,
						Response:           true,
						RecursionDesired:   hdr.RecursionDesired,
						RecursionAvailable: true,
						RCode:              dnsmessage.RCodeSuccess,
					})
					_ = rb.StartQuestions()
					_ = rb.Question(q)
					_ = rb.StartAnswers()
					tgt, _ := dnsmessage.NewName("mid.example.")
					_ = rb.CNAMEResource(
						dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET, TTL: 45},
						dnsmessage.CNAMEResource{CNAME: tgt},
					)
				case "mid.example":
					rb = dnsmessage.NewBuilder(nil, dnsmessage.Header{
						ID:                 hdr.ID,
						Response:           true,
						RecursionDesired:   hdr.RecursionDesired,
						RecursionAvailable: true,
						RCode:              dnsmessage.RCodeNameError,
					})
					_ = rb.StartQuestions()
					_ = rb.Question(q)
					_ = rb.StartAnswers()
					tgt, _ := dnsmessage.NewName("missing2.example.")
					_ = rb.CNAMEResource(
						dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET, TTL: 30},
						dnsmessage.CNAMEResource{CNAME: tgt},
					)
				case "alias3.example":
					rb = dnsmessage.NewBuilder(nil, dnsmessage.Header{
						ID:                 hdr.ID,
						Response:           true,
						RecursionDesired:   hdr.RecursionDesired,
						RecursionAvailable: true,
						RCode:              dnsmessage.RCodeSuccess,
					})
					_ = rb.StartQuestions()
					_ = rb.Question(q)
					_ = rb.StartAnswers()
					tgt, _ := dnsmessage.NewName("existing.example.")
					_ = rb.CNAMEResource(
						dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET, TTL: 50},
						dnsmessage.CNAMEResource{CNAME: tgt},
					)
				default:
					rb = dnsmessage.NewBuilder(nil, dnsmessage.Header{
						ID:                 hdr.ID,
						Response:           true,
						RecursionDesired:   hdr.RecursionDesired,
						RecursionAvailable: true,
						RCode:              dnsmessage.RCodeSuccess,
					})
					_ = rb.StartQuestions()
					_ = rb.Question(q)
				}
				if out, ferr := rb.Finish(); ferr == nil {
					_, _ = pc.WriteTo(out, peer)
				}
			}
		}()

		pol, err := NewPolicyEngine(PolicyConfig{
			DefaultEgress: "allow",
			BlockPrivate:  boolPtr(false),
			InspectSNI:    boolPtr(false),
		})
		if err != nil {
			t.Fatalf("NewPolicyEngine: %v", err)
		}
		upstreamAddr := pc.LocalAddr().String()
		res := &r16WireResolver{
			wireFn: func(ctx context.Context, name string, qtype dnsmessage.Type) (*wireDNSAnswer, error) {
				return queryWireDNS(ctx, func(string) ([]string, error) {
					return []string{upstreamAddr}, nil
				}, name, qtype)
			},
		}
		srv := &DNSServer{
			policy:   pol,
			fakeIPs:  NewFakeIPPool(),
			resolver: res,
			tcpConns: make(map[net.Conn]struct{}),
		}

		queryTXT := func(rawQName string, id uint16) (dnsmessage.RCode, []wireCNAMEHop) {
			t.Helper()
			qn, _ := dnsmessage.NewName(rawQName)
			qb := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true})
			_ = qb.StartQuestions()
			_ = qb.Question(dnsmessage.Question{Name: qn, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET})
			req, _ := qb.Finish()

			resp, qerr := srv.HandleQuery(context.Background(), req)
			if qerr != nil {
				t.Fatalf("HandleQuery(%s): %v", rawQName, qerr)
			}
			var p dnsmessage.Parser
			rh, perr := p.Start(resp)
			if perr != nil {
				t.Fatalf("parse response for %s: %v", rawQName, perr)
			}
			if err := p.SkipAllQuestions(); err != nil {
				t.Fatalf("SkipAllQuestions(%s): %v", rawQName, err)
			}
			var cnames []wireCNAMEHop
			for {
				ah, aerr := p.AnswerHeader()
				if errors.Is(aerr, dnsmessage.ErrSectionDone) {
					break
				}
				if aerr != nil {
					t.Fatalf("AnswerHeader(%s): %v", rawQName, aerr)
				}
				if ah.Type != dnsmessage.TypeCNAME {
					t.Fatalf("expected only CNAME records in negative reply for %s, got %v", rawQName, ah.Type)
				}
				cr, cerr := p.CNAMEResource()
				if cerr != nil {
					t.Fatalf("CNAMEResource(%s): %v", rawQName, cerr)
				}
				cnames = append(cnames, wireCNAMEHop{
					Owner:  ah.Name.String(),
					Target: cr.CNAME.String(),
					TTL:    ah.TTL,
				})
			}
			return rh.RCode, cnames
		}

		// (a) Single-reply dangling CNAME -> NXDOMAIN with CNAME preserved (including case on Q1).
		rc1, c1 := queryTXT("Alias.Example.", 0x2810)
		if rc1 != dnsmessage.RCodeNameError {
			t.Fatalf("single-hop dangling CNAME: got rcode=%v, want NXDOMAIN", rc1)
		}
		if len(c1) != 1 || c1[0].Owner != "Alias.Example." || c1[0].Target != "missing.example." || c1[0].TTL != 60 {
			t.Fatalf("single-hop dangling CNAME answers = %+v, want [Alias.Example. -> missing.example. TTL 60]", c1)
		}

		// (b) Multi-hop follow-up reaching NXDOMAIN preserves the full CNAME chain.
		rc2, c2 := queryTXT("alias2.example.", 0x2811)
		if rc2 != dnsmessage.RCodeNameError {
			t.Fatalf("multi-hop dangling CNAME: got rcode=%v, want NXDOMAIN", rc2)
		}
		if len(c2) != 2 ||
			c2[0].Owner != "alias2.example." || c2[0].Target != "mid.example." || c2[0].TTL != 45 ||
			c2[1].Owner != "mid.example." || c2[1].Target != "missing2.example." || c2[1].TTL != 30 {
			t.Fatalf("multi-hop dangling CNAME answers = %+v", c2)
		}

		// (c) Multi-hop follow-up reaching NODATA preserves the CNAME chain with NOERROR.
		rc3, c3 := queryTXT("alias3.example.", 0x2812)
		if rc3 != dnsmessage.RCodeSuccess {
			t.Fatalf("multi-hop NODATA CNAME: got rcode=%v, want NOERROR", rc3)
		}
		if len(c3) != 1 || c3[0].Owner != "alias3.example." || c3[0].Target != "existing.example." || c3[0].TTL != 50 {
			t.Fatalf("multi-hop NODATA CNAME answers = %+v", c3)
		}
	})

	t.Run("PreserveCNAMEChainOnPositiveWireReplies", func(t *testing.T) {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen mock upstream DNS: %v", err)
		}
		defer pc.Close()

		go func() {
			buf := make([]byte, 4096)
			for {
				n, peer, rerr := pc.ReadFrom(buf)
				if rerr != nil {
					return
				}
				var p dnsmessage.Parser
				hdr, perr := p.Start(buf[:n])
				if perr != nil {
					continue
				}
				q, qerr := p.Question()
				if qerr != nil {
					continue
				}
				name := normalizeDomain(q.Name.String())
				rb := dnsmessage.NewBuilder(nil, dnsmessage.Header{
					ID:                 hdr.ID,
					Response:           true,
					RecursionDesired:   hdr.RecursionDesired,
					RecursionAvailable: true,
					RCode:              dnsmessage.RCodeSuccess,
				})
				_ = rb.StartQuestions()
				_ = rb.Question(q)
				_ = rb.StartAnswers()
				switch name {
				case "txt-alias.example":
					tgt, _ := dnsmessage.NewName("txt-target.example.")
					_ = rb.CNAMEResource(
						dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET, TTL: 60},
						dnsmessage.CNAMEResource{CNAME: tgt},
					)
					_ = rb.TXTResource(
						dnsmessage.ResourceHeader{Name: tgt, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET, TTL: 300},
						dnsmessage.TXTResource{TXT: []string{"v=spf1"}},
					)
				case "hop1.example":
					tgt, _ := dnsmessage.NewName("hop2.example.")
					_ = rb.CNAMEResource(
						dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET, TTL: 45},
						dnsmessage.CNAMEResource{CNAME: tgt},
					)
				case "hop2.example":
					leaf, _ := dnsmessage.NewName("leaf.example.")
					_ = rb.CNAMEResource(
						dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET, TTL: 20},
						dnsmessage.CNAMEResource{CNAME: leaf},
					)
					_ = rb.TXTResource(
						dnsmessage.ResourceHeader{Name: leaf, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET, TTL: 120},
						dnsmessage.TXTResource{TXT: []string{"leaf-val"}},
					)
				case "mail-alias.example":
					tgt, _ := dnsmessage.NewName("mail-target.example.")
					mxHost, _ := dnsmessage.NewName("mx1.example.")
					_ = rb.CNAMEResource(
						dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET, TTL: 55},
						dnsmessage.CNAMEResource{CNAME: tgt},
					)
					_ = rb.MXResource(
						dnsmessage.ResourceHeader{Name: tgt, Type: dnsmessage.TypeMX, Class: dnsmessage.ClassINET, TTL: 300},
						dnsmessage.MXResource{Pref: 10, MX: mxHost},
					)
				}
				if out, ferr := rb.Finish(); ferr == nil {
					_, _ = pc.WriteTo(out, peer)
				}
			}
		}()

		pol, err := NewPolicyEngine(PolicyConfig{
			DefaultEgress: "allow",
			BlockPrivate:  boolPtr(false),
			InspectSNI:    boolPtr(false),
		})
		if err != nil {
			t.Fatalf("NewPolicyEngine: %v", err)
		}
		upstreamAddr := pc.LocalAddr().String()
		res := &r16WireResolver{
			wireFn: func(ctx context.Context, name string, qtype dnsmessage.Type) (*wireDNSAnswer, error) {
				return queryWireDNS(ctx, func(string) ([]string, error) {
					return []string{upstreamAddr}, nil
				}, name, qtype)
			},
		}
		srv := &DNSServer{
			policy:   pol,
			fakeIPs:  NewFakeIPPool(),
			resolver: res,
			tcpConns: make(map[net.Conn]struct{}),
		}

		queryWire := func(rawQName string, qtype dnsmessage.Type, id uint16) []dnsmessage.Resource {
			t.Helper()
			qn, _ := dnsmessage.NewName(rawQName)
			qb := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true})
			_ = qb.StartQuestions()
			_ = qb.Question(dnsmessage.Question{Name: qn, Type: qtype, Class: dnsmessage.ClassINET})
			req, _ := qb.Finish()

			resp, qerr := srv.HandleQuery(context.Background(), req)
			if qerr != nil {
				t.Fatalf("HandleQuery(%s, %v): %v", rawQName, qtype, qerr)
			}
			var msg dnsmessage.Message
			if uerr := msg.Unpack(resp); uerr != nil {
				t.Fatalf("Unpack(%s): %v", rawQName, uerr)
			}
			if msg.Header.RCode != dnsmessage.RCodeSuccess {
				t.Fatalf("HandleQuery(%s): got rcode=%v, want NOERROR", rawQName, msg.Header.RCode)
			}
			return msg.Answers
		}

		// (a) Single-reply CNAME -> TXT preserves CNAME hop (with QNAME casing) and terminal owner.
		a1 := queryWire("Txt-Alias.Example.", dnsmessage.TypeTXT, 0x3101)
		if len(a1) != 2 {
			t.Fatalf("single-reply CNAME->TXT answers = %d, want 2: %+v", len(a1), a1)
		}
		if a1[0].Header.Type != dnsmessage.TypeCNAME || a1[0].Header.Name.String() != "Txt-Alias.Example." ||
			a1[0].Header.TTL != 60 || a1[0].Body.(*dnsmessage.CNAMEResource).CNAME.String() != "txt-target.example." {
			t.Fatalf("unexpected CNAME hop: %+v", a1[0])
		}
		if a1[1].Header.Type != dnsmessage.TypeTXT || a1[1].Header.Name.String() != "txt-target.example." ||
			a1[1].Header.TTL != 60 || len(a1[1].Body.(*dnsmessage.TXTResource).TXT) != 1 ||
			a1[1].Body.(*dnsmessage.TXTResource).TXT[0] != "v=spf1" {
			t.Fatalf("unexpected terminal TXT: %+v", a1[1])
		}

		// (b) Multi-hop follow-up CNAME -> CNAME -> TXT emits full chain + terminal leaf owner.
		a2 := queryWire("hop1.example.", dnsmessage.TypeTXT, 0x3102)
		if len(a2) != 3 {
			t.Fatalf("multi-hop CNAME->TXT answers = %d, want 3: %+v", len(a2), a2)
		}
		if a2[0].Header.Type != dnsmessage.TypeCNAME || a2[0].Header.Name.String() != "hop1.example." ||
			a2[0].Body.(*dnsmessage.CNAMEResource).CNAME.String() != "hop2.example." || a2[0].Header.TTL != 45 {
			t.Fatalf("unexpected hop 0: %+v", a2[0])
		}
		if a2[1].Header.Type != dnsmessage.TypeCNAME || a2[1].Header.Name.String() != "hop2.example." ||
			a2[1].Body.(*dnsmessage.CNAMEResource).CNAME.String() != "leaf.example." || a2[1].Header.TTL != 20 {
			t.Fatalf("unexpected hop 1: %+v", a2[1])
		}
		if a2[2].Header.Type != dnsmessage.TypeTXT || a2[2].Header.Name.String() != "leaf.example." ||
			a2[2].Header.TTL != 20 || a2[2].Body.(*dnsmessage.TXTResource).TXT[0] != "leaf-val" {
			t.Fatalf("unexpected multi-hop terminal TXT: %+v", a2[2])
		}

		// (c) Single-reply CNAME -> MX preserves CNAME hop and sets MX owner to canonical target.
		a3 := queryWire("mail-alias.example.", dnsmessage.TypeMX, 0x3103)
		if len(a3) != 2 {
			t.Fatalf("CNAME->MX answers = %d, want 2: %+v", len(a3), a3)
		}
		if a3[0].Header.Type != dnsmessage.TypeCNAME || a3[0].Header.Name.String() != "mail-alias.example." ||
			a3[0].Body.(*dnsmessage.CNAMEResource).CNAME.String() != "mail-target.example." {
			t.Fatalf("unexpected MX CNAME hop: %+v", a3[0])
		}
		if a3[1].Header.Type != dnsmessage.TypeMX || a3[1].Header.Name.String() != "mail-target.example." ||
			a3[1].Body.(*dnsmessage.MXResource).MX.String() != "mx1.example." {
			t.Fatalf("unexpected terminal MX: %+v", a3[1])
		}
	})

	t.Run("WindowsCNAMEFirstHopAndSectionFilter", func(t *testing.T) {
		// Multi-hop CNAME query returns only the immediate hop and its TTL.
		cnameAns := flattenWindowsCNAMERecords("a.example.com.", []windowsDNSRecord{
			{name: "b.example.com", rtype: winDNSTypeCNAME, ttl: 30, cname: "c.example.com"},
			{name: "a.example.com", rtype: winDNSTypeCNAME, ttl: 45, cname: "b.example.com"},
		})
		if cnameAns.CNAME != "b.example.com." || cnameAns.CNAMETTL != 45 {
			t.Fatalf("flattenWindowsCNAMERecords = (%q, %d), want (%q, 45)", cnameAns.CNAME, cnameAns.CNAMETTL, "b.example.com.")
		}

		// Non-matching owners return an empty answer (NODATA).
		noMatch := flattenWindowsCNAMERecords("other.example.com.", []windowsDNSRecord{
			{name: "a.example.com", rtype: winDNSTypeCNAME, ttl: 45, cname: "b.example.com"},
		})
		if noMatch.CNAME != "" {
			t.Fatalf("unexpected CNAME for non-matching owner: %q", noMatch.CNAME)
		}

		// Accept Answer (1) and Question (0) sections, reject Authority (2) and Additional (3).
		for _, tc := range []struct {
			dw   uint32
			want bool
		}{
			{0x0000, true},  // DnsSectionQuestion (locally synthesized WinDNS record)
			{0x0001, true},  // DnsSectionAnswer
			{0x0002, false}, // DnsSectionAuthority
			{0x0003, false}, // DnsSectionAdditional
			{0x2008, true},  // upper flags + DnsSectionQuestion
			{0x2009, true},  // upper flags + DnsSectionAnswer
			{0x200A, false}, // upper flags + DnsSectionAuthority
			{0x200B, false}, // upper flags + DnsSectionAdditional
		} {
			if got := isWindowsAnswerSection(tc.dw); got != tc.want {
				t.Fatalf("isWindowsAnswerSection(0x%x) = %v, want %v", tc.dw, got, tc.want)
			}
		}
	})
}

func TestRound29Hardening(t *testing.T) {
	// 1. Wildcard IPv4 UDP ingress preserves the contacted local destination IP as
	//    the reply source address (so connected UDP clients targeting a non-default
	//    host address do not discard replies) and keys sessions by (peer, localAddr, ifIndex).
	t.Run("WildcardUDPIngressPreservesLocalDestinationAndSessionKey", func(t *testing.T) {
		ifaces, err := net.Interfaces()
		if err != nil {
			t.Fatalf("net.Interfaces: %v", err)
		}
		canSelfReach := func(candidate netip.Addr) bool {
			srv, serr := net.ListenPacket("udp4", net.JoinHostPort(candidate.String(), "0"))
			if serr != nil {
				return false
			}
			defer srv.Close()
			cli, derr := net.DialUDP(
				"udp4",
				&net.UDPAddr{IP: candidate.AsSlice()},
				srv.LocalAddr().(*net.UDPAddr),
			)
			if derr != nil {
				return false
			}
			defer cli.Close()
			_ = srv.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			if _, werr := cli.Write([]byte("p")); werr != nil {
				return false
			}
			var b [8]byte
			_, _, rerr := srv.ReadFrom(b[:])
			return rerr == nil
		}
		canLoopbackReach := func(candidate netip.Addr) bool {
			srv, serr := net.ListenPacket("udp4", net.JoinHostPort(candidate.String(), "0"))
			if serr != nil {
				return false
			}
			defer srv.Close()
			cli, derr := net.DialUDP(
				"udp4",
				&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)},
				srv.LocalAddr().(*net.UDPAddr),
			)
			if derr != nil {
				return false
			}
			defer cli.Close()
			_ = srv.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			if _, werr := cli.Write([]byte("p")); werr != nil {
				return false
			}
			var b [8]byte
			_, _, rerr := srv.ReadFrom(b[:])
			return rerr == nil
		}
		pickLAN := func(allowP2P bool, requireLoopback bool) netip.Addr {
			for _, ifi := range ifaces {
				if ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagLoopback != 0 {
					continue
				}
				if !allowP2P && ifi.Flags&net.FlagPointToPoint != 0 {
					continue
				}
				addrs, aerr := ifi.Addrs()
				if aerr != nil {
					continue
				}
				for _, a := range addrs {
					ipnet, ok := a.(*net.IPNet)
					if !ok {
						continue
					}
					ip4 := ipnet.IP.To4()
					if ip4 == nil {
						continue
					}
					addr, ok := netip.AddrFromSlice(ip4)
					if !ok || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsUnspecified() {
						continue
					}
					if requireLoopback {
						if canLoopbackReach(addr) {
							return addr
						}
					} else if canSelfReach(addr) {
						return addr
					}
				}
			}
			return netip.Addr{}
		}
		lanIP := pickLAN(false, false)
		if !lanIP.IsValid() {
			lanIP = pickLAN(true, false)
		}
		crossTargetIP := pickLAN(false, true)
		if !crossTargetIP.IsValid() {
			crossTargetIP = pickLAN(true, true)
		}
		if !crossTargetIP.IsValid() && runtime.GOOS == "linux" {
			// Linux routes and allows IP_PKTINFO replies from all of 127.0.0.0/8 on lo
			// even in loopback-only containers without a LAN interface. (Windows binds
			// 127.0.0.2 on receive without configuring it as a sendable interface IP.)
			altLo := netip.MustParseAddr("127.0.0.2")
			if canLoopbackReach(altLo) {
				crossTargetIP = altLo
			}
		}
		if !lanIP.IsValid() && !crossTargetIP.IsValid() {
			t.Skip("no secondary locally-reachable IPv4 address available on host")
		}

		bpFalse := false
		eng, err := StartEngine(Config{
			ControlListen: "tcp:127.0.0.1:0",
			ControlToken:  "r29-udp-token",
			Policy: PolicyConfig{
				DefaultEgress: "allow",
				BlockPrivate:  &bpFalse,
			},
		}, EngineOptions{SkipQemuLink: true})
		if err != nil {
			t.Fatalf("StartEngine: %v", err)
		}
		defer eng.Close()

		// Guest UDP echo server that echoes "<guestPeerAddr>|<payload>" so callers
		// can verify distinct ingress sessions per destination address.
		gs, cleanup := buildMockGuestStack(t, eng.ChEP)
		defer cleanup()
		guestAddr := tcpip.FullAddress{
			NIC:  1,
			Addr: tcpip.AddrFrom4(netip.MustParseAddr(DefaultGuestIP).As4()),
			Port: 9290,
		}
		guestEcho, err := gonet.DialUDP(gs, &guestAddr, nil, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatalf("guest DialUDP: %v", err)
		}
		defer guestEcho.Close()
		go func() {
			buf := make([]byte, 2048)
			for {
				n, peer, rerr := guestEcho.ReadFrom(buf)
				if rerr != nil {
					return
				}
				reply := fmt.Sprintf("%s|%s", peer.String(), string(buf[:n]))
				_, _ = guestEcho.WriteTo([]byte(reply), peer)
			}
		}()

		spec, err := eng.Ingress.Add(IngressSpec{
			ID:        "udp-wildcard",
			HostAddr:  "0.0.0.0",
			HostPort:  0,
			GuestPort: 9290,
			Protocol:  "udp",
			AllowFrom: []string{"0.0.0.0/0"},
		})
		if err != nil {
			t.Fatalf("Ingress.Add wildcard UDP: %v", err)
		}
		defer func() { _ = eng.Ingress.Remove(spec.ID) }()

		loIP := netip.MustParseAddr("127.0.0.1")

		// 1a/1b. Cross-interface loopback -> non-default destination IP (macOS and Linux):
		//        verifies both connected-client source-IP preservation and distinct guest
		//        sessions when the same client IP:port contacts two local destinations.
		if crossTargetIP.IsValid() {
			connClient, err := net.DialUDP(
				"udp4",
				&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)},
				&net.UDPAddr{IP: crossTargetIP.AsSlice(), Port: int(spec.HostPort)},
			)
			if err != nil {
				t.Fatalf("DialUDP lo->%s: %v", crossTargetIP, err)
			}
			defer connClient.Close()
			_ = connClient.SetDeadline(time.Now().Add(2 * time.Second))
			if _, err := connClient.Write([]byte("connected-lan")); err != nil {
				t.Fatalf("connClient Write: %v", err)
			}
			resp := make([]byte, 256)
			n, err := connClient.Read(resp)
			if err != nil {
				t.Fatalf("connected UDP client (127.0.0.1 -> %s:%d) failed to receive reply (wrong reply source IP?): %v", crossTargetIP, spec.HostPort, err)
			}
			if !strings.HasSuffix(string(resp[:n]), "|connected-lan") {
				t.Fatalf("unexpected connected reply %q", string(resp[:n]))
			}

			unconn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatalf("ListenUDP: %v", err)
			}
			defer unconn.Close()
			_ = unconn.SetDeadline(time.Now().Add(2 * time.Second))

			sendAndRecv := func(dstIP netip.Addr, msg string) (srcIP netip.Addr, guestPeer string) {
				t.Helper()
				dst := &net.UDPAddr{IP: dstIP.AsSlice(), Port: int(spec.HostPort)}
				if _, werr := unconn.WriteToUDP([]byte(msg), dst); werr != nil {
					t.Fatalf("WriteToUDP(%s): %v", dstIP, werr)
				}
				rbuf := make([]byte, 256)
				rn, from, rerr := unconn.ReadFromUDPAddrPort(rbuf)
				if rerr != nil {
					t.Fatalf("ReadFromUDPAddrPort(%s): %v", dstIP, rerr)
				}
				parts := strings.SplitN(string(rbuf[:rn]), "|", 2)
				if len(parts) != 2 || parts[1] != msg {
					t.Fatalf("unexpected echo from %v: %q", from, string(rbuf[:rn]))
				}
				return from.Addr().Unmap(), parts[0]
			}

			gotSrcLo, guestPeerLo := sendAndRecv(loIP, "via-lo")
			if gotSrcLo != loIP {
				t.Fatalf("reply source for loopback request = %v, want %v", gotSrcLo, loIP)
			}
			gotSrcLAN, guestPeerLAN := sendAndRecv(crossTargetIP, "via-lan")
			if gotSrcLAN != crossTargetIP {
				t.Fatalf("reply source for %v request = %v, want %v", crossTargetIP, gotSrcLAN, crossTargetIP)
			}
			if guestPeerLo == guestPeerLAN {
				t.Fatalf("same peer contacting %v and %v reused guest session %q; session key must include destination address", loIP, crossTargetIP, guestPeerLo)
			}
			gotSrcLAN2, guestPeerLAN2 := sendAndRecv(crossTargetIP, "via-lan-2")
			if gotSrcLAN2 != crossTargetIP {
				t.Fatalf("second reply source for %v request = %v, want %v", crossTargetIP, gotSrcLAN2, crossTargetIP)
			}
			if guestPeerLAN2 != guestPeerLAN {
				t.Fatalf("repeated request to %v did not reuse session (%q vs %q)", crossTargetIP, guestPeerLAN2, guestPeerLAN)
			}
		}

		// 1c. Multi-address wildcard round-trip on both 127.0.0.1 and host LAN IP
		//     (exercises live packet-info recv/send on all OSes, including Windows).
		if lanIP.IsValid() {
			for _, dstIP := range []netip.Addr{loIP, lanIP} {
				cli, derr := net.DialUDP(
					"udp4",
					&net.UDPAddr{IP: dstIP.AsSlice()},
					&net.UDPAddr{IP: dstIP.AsSlice(), Port: int(spec.HostPort)},
				)
				if derr != nil {
					t.Fatalf("DialUDP(%s): %v", dstIP, derr)
				}
				_ = cli.SetDeadline(time.Now().Add(2 * time.Second))
				msg := "direct-" + dstIP.String()
				if _, werr := cli.Write([]byte(msg)); werr != nil {
					_ = cli.Close()
					t.Fatalf("Write(%s): %v", dstIP, werr)
				}
				rbuf := make([]byte, 256)
				rn, rerr := cli.Read(rbuf)
				_ = cli.Close()
				if rerr != nil {
					t.Fatalf("connected client to %s:%d failed: %v", dstIP, spec.HostPort, rerr)
				}
				if !strings.HasSuffix(string(rbuf[:rn]), "|"+msg) {
					t.Fatalf("unexpected reply from %s: %q", dstIP, string(rbuf[:rn]))
				}
			}
		}
	})

	// 2. Wildcard IPv6 UDP ingress works end-to-end, zoned link-local peers match
	//    CIDR allow_from rules, and pktinfo marshal/parse guards unusable sources.
	t.Run("WildcardUDPIPv6AndPacketInfoGuards", func(t *testing.T) {
		if isUsableUDPReplySource(netip.Addr{}) ||
			isUsableUDPReplySource(netip.MustParseAddr("0.0.0.0")) ||
			isUsableUDPReplySource(netip.MustParseAddr("255.255.255.255")) ||
			isUsableUDPReplySource(netip.MustParseAddr("224.0.0.1")) ||
			isUsableUDPReplySource(netip.MustParseAddr("::")) ||
			isUsableUDPReplySource(netip.MustParseAddr("ff02::1")) {
			t.Fatal("isUsableUDPReplySource accepted an invalid/unspecified/broadcast/multicast address")
		}
		if !isUsableUDPReplySource(netip.MustParseAddr("192.0.2.1")) ||
			!isUsableUDPReplySource(netip.MustParseAddr("2001:db8::1")) {
			t.Fatal("isUsableUDPReplySource rejected a valid unicast address")
		}

		// Round-trip marshal -> parse for unicast IPv4 and IPv6 on supported OSes.
		// Non-link-local sends leave Ifindex unset (0) so cross-interface replies
		// follow kernel routing; link-local sends preserve Ifindex.
		v4Info := udpPacketInfo{localAddr: netip.MustParseAddr("192.0.2.10"), ifIndex: 3}
		if oob := marshalUDPPacketInfo(v4Info, netip.MustParseAddrPort("192.0.2.20:1234")); len(oob) > 0 {
			parsed := parseUDPPacketInfo(oob)
			if parsed.localAddr != v4Info.localAddr || parsed.ifIndex != 0 {
				t.Fatalf("non-link-local IPv4 pktinfo round-trip = %+v, want localAddr=%v ifIndex=0", parsed, v4Info.localAddr)
			}
		}
		v6Global := udpPacketInfo{localAddr: netip.MustParseAddr("2001:db8::1"), ifIndex: 5}
		if oob := marshalUDPPacketInfo(v6Global, netip.MustParseAddrPort("[2001:db8::2]:1234")); len(oob) > 0 {
			parsed := parseUDPPacketInfo(oob)
			if parsed.localAddr != v6Global.localAddr || parsed.ifIndex != 0 {
				t.Fatalf("global IPv6 pktinfo round-trip = %+v, want localAddr=%v ifIndex=0", parsed, v6Global.localAddr)
			}
		}
		v6LinkLocal := udpPacketInfo{localAddr: netip.MustParseAddr("fe80::1"), ifIndex: 5}
		if oob := marshalUDPPacketInfo(v6LinkLocal, netip.MustParseAddrPort("[fe80::2]:1234")); len(oob) > 0 {
			parsed := parseUDPPacketInfo(oob)
			if parsed.localAddr != v6LinkLocal.localAddr || parsed.ifIndex != v6LinkLocal.ifIndex {
				t.Fatalf("link-local IPv6 pktinfo round-trip = %+v, want %+v", parsed, v6LinkLocal)
			}
		}

		// Zoned IPv6 link-local peer must still match CIDR allow_from prefixes.
		pol, err := NewPolicyEngine(PolicyConfig{DefaultEgress: "allow"})
		if err != nil {
			t.Fatalf("NewPolicyEngine: %v", err)
		}
		im := &IngressManager{policy: pol}
		llPeer := netip.MustParseAddr("fe80::1%lo0")
		srcIP, ok := im.isSourceIPAllowed(llPeer, []netip.Prefix{netip.MustParsePrefix("fe80::/10")})
		if !ok || srcIP != netip.MustParseAddr("fe80::1") {
			t.Fatalf("isSourceIPAllowed(%v, fe80::/10) = (%v, %v), want (fe80::1, true)", llPeer, srcIP, ok)
		}

		// End-to-end wildcard IPv6 UDP ingress over ::1 (if host supports IPv6).
		probe6, perr := net.ListenPacket("udp6", "[::]:0")
		if perr != nil {
			t.Skipf("IPv6 wildcard listen unavailable: %v", perr)
		}
		_ = probe6.Close()

		bpFalse := false
		eng, err := StartEngine(Config{
			ControlListen: "tcp:127.0.0.1:0",
			ControlToken:  "r29-udp6-token",
			Policy: PolicyConfig{
				DefaultEgress: "allow",
				BlockPrivate:  &bpFalse,
			},
		}, EngineOptions{SkipQemuLink: true})
		if err != nil {
			t.Fatalf("StartEngine: %v", err)
		}
		defer eng.Close()

		gs, cleanup := buildMockGuestStack(t, eng.ChEP)
		defer cleanup()
		guestAddr := tcpip.FullAddress{
			NIC:  1,
			Addr: tcpip.AddrFrom4(netip.MustParseAddr(DefaultGuestIP).As4()),
			Port: 9291,
		}
		guestEcho, err := gonet.DialUDP(gs, &guestAddr, nil, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatalf("guest DialUDP: %v", err)
		}
		defer guestEcho.Close()
		go func() {
			buf := make([]byte, 2048)
			for {
				n, peer, rerr := guestEcho.ReadFrom(buf)
				if rerr != nil {
					return
				}
				_, _ = guestEcho.WriteTo(buf[:n], peer)
			}
		}()

		spec, err := eng.Ingress.Add(IngressSpec{
			ID:        "udp6-wildcard",
			HostAddr:  "::",
			HostPort:  0,
			GuestPort: 9291,
			Protocol:  "udp",
			AllowFrom: []string{"::/0"},
		})
		if err != nil {
			t.Fatalf("Ingress.Add wildcard IPv6 UDP: %v", err)
		}
		defer func() { _ = eng.Ingress.Remove(spec.ID) }()

		c6, err := net.DialUDP("udp6", nil, &net.UDPAddr{IP: net.IPv6loopback, Port: int(spec.HostPort)})
		if err != nil {
			t.Fatalf("DialUDP ::1: %v", err)
		}
		defer c6.Close()
		_ = c6.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := c6.Write([]byte("hello-v6-wildcard")); err != nil {
			t.Fatalf("c6 Write: %v", err)
		}
		rbuf := make([]byte, 64)
		rn, err := c6.Read(rbuf)
		if err != nil {
			t.Fatalf("c6 Read: %v", err)
		}
		if string(rbuf[:rn]) != "hello-v6-wildcard" {
			t.Fatalf("unexpected v6 echo %q", string(rbuf[:rn]))
		}
	})
}

func TestRound37QemuUnixSocketIdentityAndIngressGuestAddress(t *testing.T) {
	t.Run("QemuUnixSocketClosePreservesReplacedPathAndRemovesOwned", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("AF_UNIX unlink semantics differ on Windows")
		}
		// Use a short directory under os.TempDir() so Unix socket paths stay <104 bytes on macOS.
		dir, err := os.MkdirTemp("", "qs-r37-*")
		if err != nil {
			t.Fatalf("MkdirTemp: %v", err)
		}
		defer os.RemoveAll(dir)

		// (a) Unmodified owned Unix socket IS removed on Close.
		ownedPath := filepath.Join(dir, "owned.sock")
		ch1 := channel.New(4, DefaultMTU+header.EthernetMinimumSize, tcpip.LinkAddress([]byte{0x02, 0, 0, 0, 0, 1}))
		link1, err := ListenQemuStream("unix:"+ownedPath, ch1, 0)
		if err != nil {
			t.Fatalf("ListenQemuStream owned: %v", err)
		}
		if _, err := os.Lstat(ownedPath); err != nil {
			t.Fatalf("expected owned socket to exist before Close: %v", err)
		}
		if err := link1.Close(); err != nil {
			t.Fatalf("Close owned: %v", err)
		}
		if _, err := os.Lstat(ownedPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected owned socket to be unlinked on Close, got err=%v", err)
		}

		// (b) If the socket path is replaced by another socket after bind,
		//     SetUnlinkOnClose(false) + os.SameFile check must NOT delete the replacement.
		replacedPath := filepath.Join(dir, "replaced.sock")
		ch2 := channel.New(4, DefaultMTU+header.EthernetMinimumSize, tcpip.LinkAddress([]byte{0x02, 0, 0, 0, 0, 2}))
		link2, err := ListenQemuStream("unix:"+replacedPath, ch2, 0)
		if err != nil {
			t.Fatalf("ListenQemuStream replaced: %v", err)
		}
		if err := os.Remove(replacedPath); err != nil {
			t.Fatalf("remove original socket: %v", err)
		}
		replacementLn, err := net.Listen("unix", replacedPath)
		if err != nil {
			t.Fatalf("bind replacement unix socket: %v", err)
		}
		defer replacementLn.Close()
		replBefore, err := os.Lstat(replacedPath)
		if err != nil {
			t.Fatalf("lstat replacement before Close: %v", err)
		}

		if err := link2.Close(); err != nil {
			t.Fatalf("Close replaced: %v", err)
		}
		replAfter, err := os.Lstat(replacedPath)
		if err != nil {
			t.Fatalf("replacement socket was unexpectedly deleted on link2.Close(): %v", err)
		}
		if !os.SameFile(replBefore, replAfter) {
			t.Fatal("replacement socket inode changed unexpectedly")
		}
	})

	t.Run("IngressRejectsInvalidGuestAddresses", func(t *testing.T) {
		pe, err := NewPolicyEngine(PolicyConfig{DefaultEgress: "deny"})
		if err != nil {
			t.Fatalf("NewPolicyEngine: %v", err)
		}
		im := NewIngressManager(nil, 1, netip.MustParseAddr(DefaultGuestIP), pe)
		defer im.CloseAll()

		badAddrs := []string{
			"0.0.0.0",
			"255.255.255.255",
			"127.0.0.1",
			"192.168.1.10",
			"10.0.2.0",
			"10.0.2.255",
			"10.0.2.2",
			"10.0.2.3",
			"10.0.2.100",
			"::1",
			"::ffff:10.0.2.15",
		}
		for _, bad := range badAddrs {
			if _, err := im.Add(IngressSpec{
				HostAddr:  "127.0.0.1",
				HostPort:  0,
				GuestAddr: bad,
				GuestPort: 8000,
				Protocol:  "tcp",
			}); err == nil {
				t.Fatalf("expected IngressManager.Add to reject guest_address %q", bad)
			}
		}

		okSpec, err := im.Add(IngressSpec{
			HostAddr:  "127.0.0.1",
			HostPort:  0,
			GuestAddr: " 10.0.2.20 ",
			GuestPort: 8000,
			Protocol:  "tcp",
		})
		if err != nil {
			t.Fatalf("expected valid guest_address 10.0.2.20 to succeed, got %v", err)
		}
		if okSpec.GuestAddr != "10.0.2.20" {
			t.Fatalf("expected canonical guest_address 10.0.2.20, got %q", okSpec.GuestAddr)
		}
	})

	t.Run("EngineReservesConfiguredGuestForwardAliasesOnly", func(t *testing.T) {
		// Boot-time ingress targeting a configured guest-forward IP fails startup.
		if _, err := StartEngine(Config{
			ControlListen: "tcp:127.0.0.1:0",
			ControlToken:  "r38-boot-token",
			Policy:        PolicyConfig{DefaultEgress: "deny"},
			GuestForwards: []GuestForward{
				{GuestIP: "10.0.2.101", GuestPort: 8081, HostAddr: "127.0.0.1", HostPort: 8082},
			},
			Ingress: []IngressSpec{
				{ID: "bad-boot", HostAddr: "127.0.0.1", HostPort: 0, GuestAddr: "10.0.2.101", GuestPort: 8080, Protocol: "tcp"},
			},
		}, EngineOptions{SkipQemuLink: true}); err == nil {
			t.Fatal("expected StartEngine to reject boot-time ingress targeting configured guest-forward IP 10.0.2.101")
		}

		// Live ingress rejects configured guest-forward IP 10.0.2.101, while allowing
		// unconfigured alias 10.0.2.102.
		eng, err := StartEngine(Config{
			ControlListen: "tcp:127.0.0.1:0",
			ControlToken:  "r38-live-token",
			Policy:        PolicyConfig{DefaultEgress: "deny"},
			GuestForwards: []GuestForward{
				{GuestIP: "10.0.2.101", GuestPort: 8081, HostAddr: "127.0.0.1", HostPort: 8082},
			},
		}, EngineOptions{SkipQemuLink: true})
		if err != nil {
			t.Fatalf("StartEngine: %v", err)
		}
		defer eng.Close()

		if _, err := eng.Ingress.Add(IngressSpec{
			ID:        "bad-live",
			HostAddr:  "127.0.0.1",
			HostPort:  0,
			GuestAddr: "10.0.2.101",
			GuestPort: 8080,
			Protocol:  "tcp",
		}); err == nil {
			t.Fatal("expected live Ingress.Add to reject configured guest-forward IP 10.0.2.101")
		}

		okSpec, err := eng.Ingress.Add(IngressSpec{
			ID:        "ok-unclaimed",
			HostAddr:  "127.0.0.1",
			HostPort:  0,
			GuestAddr: "10.0.2.102",
			GuestPort: 8080,
			Protocol:  "tcp",
		})
		if err != nil {
			t.Fatalf("expected unconfigured alias 10.0.2.102 to succeed, got %v", err)
		}
		if okSpec.GuestAddr != "10.0.2.102" {
			t.Fatalf("expected guest_address 10.0.2.102, got %q", okSpec.GuestAddr)
		}
	})

	t.Run("RejectsInvalidGuestForwardIPs", func(t *testing.T) {
		for _, badIP := range []string{
			"10.0.2.0",
			"10.0.2.255",
			"192.168.1.50",
			"10.0.2.2",
			"10.0.2.3",
			"10.0.2.15",
		} {
			if _, err := StartEngine(Config{
				ControlListen: "tcp:127.0.0.1:0",
				ControlToken:  "r39-gf-token",
				Policy:        PolicyConfig{DefaultEgress: "deny"},
				GuestForwards: []GuestForward{
					{GuestIP: badIP, GuestPort: 8081, HostAddr: "127.0.0.1", HostPort: 8082},
				},
			}, EngineOptions{SkipQemuLink: true}); err == nil {
				t.Fatalf("expected StartEngine to reject invalid guest_forward IP %q", badIP)
			}
		}
	})
}

func TestRound41Hardening(t *testing.T) {
	t.Run("WireDNSFailoverPreservesProportionalShareUnderSubSecondDeadline", func(t *testing.T) {
		// Silent first nameserver drops all packets.
		silentPC, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("ListenPacket silent: %v", err)
		}
		defer silentPC.Close()

		// Healthy second nameserver answers TXT immediately.
		healthyPC, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("ListenPacket healthy: %v", err)
		}
		defer healthyPC.Close()
		go func() {
			buf := make([]byte, 1024)
			for {
				n, addr, rerr := healthyPC.ReadFrom(buf)
				if rerr != nil {
					return
				}
				var p dnsmessage.Parser
				hdr, perr := p.Start(buf[:n])
				if perr != nil {
					continue
				}
				q, qerr := p.Question()
				if qerr != nil {
					continue
				}
				b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
					ID:                 hdr.ID,
					Response:           true,
					RecursionAvailable: true,
					RCode:              dnsmessage.RCodeSuccess,
				})
				_ = b.StartQuestions()
				_ = b.Question(q)
				_ = b.StartAnswers()
				_ = b.TXTResource(dnsmessage.ResourceHeader{
					Name:  q.Name,
					Type:  dnsmessage.TypeTXT,
					Class: dnsmessage.ClassINET,
					TTL:   60,
				}, dnsmessage.TXTResource{TXT: []string{"failover-ok"}})
				if resp, ferr := b.Finish(); ferr == nil {
					_, _ = healthyPC.WriteTo(resp, addr)
				}
			}
		}()

		// 800 ms total deadline across 2 servers gives 400 ms (< 500 ms) per server.
		// Previously the 500 ms floor gave the silent first server the full 800 ms.
		ctx, cancel := context.WithTimeout(context.Background(), 800*time.Millisecond)
		defer cancel()
		ans, err := queryWireDNS(ctx, func(string) ([]string, error) {
			return []string{silentPC.LocalAddr().String(), healthyPC.LocalAddr().String()}, nil
		}, "failover.example.com.", dnsmessage.TypeTXT)
		if err != nil {
			t.Fatalf("expected failover to healthy second server within 800ms deadline, got %v", err)
		}
		if len(ans.TXT) != 1 || len(ans.TXT[0]) != 1 || ans.TXT[0][0] != "failover-ok" {
			t.Fatalf("unexpected failover TXT answer: %+v", ans.TXT)
		}
	})

	t.Run("RejectsDuplicateGuestForwardEndpointAllowsDistinctPorts", func(t *testing.T) {
		if _, err := StartEngine(Config{
			ControlListen: "tcp:127.0.0.1:0",
			ControlToken:  "r41-dup-gf-token",
			Policy:        PolicyConfig{DefaultEgress: "deny"},
			GuestForwards: []GuestForward{
				{GuestIP: "10.0.2.100", GuestPort: 8081, HostAddr: "127.0.0.1", HostPort: 9001},
				{GuestIP: "10.0.2.100", GuestPort: 8081, HostAddr: "127.0.0.1", HostPort: 9002},
			},
		}, EngineOptions{SkipQemuLink: true}); err == nil {
			t.Fatal("expected StartEngine to reject duplicate (guest_ip, guest_port) guest_forwards")
		}

		eng, err := StartEngine(Config{
			ControlListen: "tcp:127.0.0.1:0",
			ControlToken:  "r41-multi-port-gf-token",
			Policy:        PolicyConfig{DefaultEgress: "deny"},
			GuestForwards: []GuestForward{
				{GuestIP: "10.0.2.100", GuestPort: 8081, HostAddr: "127.0.0.1", HostPort: 9001},
				{GuestIP: "10.0.2.100", GuestPort: 8082, HostAddr: "127.0.0.1", HostPort: 9002},
			},
		}, EngineOptions{SkipQemuLink: true})
		if err != nil {
			t.Fatalf("expected distinct ports on the same guest_ip to succeed, got %v", err)
		}
		eng.Close()
	})
}

func TestRound44Hardening(t *testing.T) {
	t.Run("QemuLinkDoneIgnoresUnauthorizedAndClosesOnPeerEOF", func(t *testing.T) {
		chEP := channel.New(64, 1500, "")
		defer chEP.Close()

		var allow atomic.Bool
		link, err := listenQemuStreamWithVerifier("tcp:127.0.0.1:0", chEP, os.Getpid(), false, func(_ net.Conn, _ int) error {
			if !allow.Load() {
				return errors.New("unauthorized test peer")
			}
			return nil
		})
		if err != nil {
			t.Fatalf("listenQemuStreamWithVerifier: %v", err)
		}
		defer link.Close()

		// Unauthorized peer rejection must NOT trigger Done().
		badConn, err := net.DialTimeout("tcp", link.Addr().String(), time.Second)
		if err != nil {
			t.Fatalf("dial unauthorized: %v", err)
		}
		_ = badConn.SetReadDeadline(time.Now().Add(time.Second))
		var b [1]byte
		_, _ = badConn.Read(b[:])
		_ = badConn.Close()

		select {
		case <-link.Done():
			t.Fatal("Done() closed after rejected unauthorized peer")
		case <-time.After(150 * time.Millisecond):
		}

		// Authorized peer connects: Done() stays open while connected, then closes on EOF.
		allow.Store(true)
		goodConn, err := net.DialTimeout("tcp", link.Addr().String(), time.Second)
		if err != nil {
			t.Fatalf("dial authorized: %v", err)
		}
		select {
		case <-link.Done():
			_ = goodConn.Close()
			t.Fatal("Done() closed while authenticated QEMU peer is still connected")
		case <-time.After(150 * time.Millisecond):
		}

		_ = goodConn.Close()
		select {
		case <-link.Done():
		case <-time.After(2 * time.Second):
			t.Fatal("Done() did not close after authenticated QEMU peer disconnected")
		}
	})

	t.Run("QemuLinkDoneClosesCleanlyOnExplicitClose", func(t *testing.T) {
		chEP := channel.New(64, 1500, "")
		defer chEP.Close()

		link, err := listenQemuStreamWithVerifier("tcp:127.0.0.1:0", chEP, os.Getpid(), false, func(_ net.Conn, _ int) error {
			return nil
		})
		if err != nil {
			t.Fatalf("listenQemuStreamWithVerifier: %v", err)
		}
		link.Close()
		select {
		case <-link.Done():
		case <-time.After(2 * time.Second):
			t.Fatal("Done() did not close after link.Close()")
		}
		// Calling Close() again must be idempotent and never panic.
		link.Close()
	})
}

func TestRound45Hardening(t *testing.T) {
	t.Run("ForwardedNegativeDNSRepliesPreserveAuthoritySOA", func(t *testing.T) {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen upstream DNS: %v", err)
		}
		defer pc.Close()

		type testCase struct {
			qname       string
			qtype       dnsmessage.Type
			wantRCode   dnsmessage.RCode
			wantCNAME   string
			soaName     string
			soaTTL      uint32
			soaMinTTL   uint32
			soaSerial   uint32
			wantAnswers int
		}
		cases := []testCase{
			{
				qname:       "missing.soa.example.",
				qtype:       dnsmessage.TypeTXT,
				wantRCode:   dnsmessage.RCodeNameError,
				soaName:     "soa.example.",
				soaTTL:      120,
				soaMinTTL:   45,
				soaSerial:   2026041201,
				wantAnswers: 0,
			},
			{
				qname:       "nodata.soa.example.",
				qtype:       dnsmessage.TypeMX,
				wantRCode:   dnsmessage.RCodeSuccess,
				soaName:     "soa.example.",
				soaTTL:      90,
				soaMinTTL:   30,
				soaSerial:   2026041202,
				wantAnswers: 0,
			},
			{
				qname:       "alias-nodata.soa.example.",
				qtype:       dnsmessage.TypeTXT,
				wantRCode:   dnsmessage.RCodeSuccess,
				wantCNAME:   "target.soa.example.",
				soaName:     "soa.example.",
				soaTTL:      60,
				soaMinTTL:   25,
				soaSerial:   2026041203,
				wantAnswers: 1,
			},
			{
				qname:       "alias-nx.soa.example.",
				qtype:       dnsmessage.TypeTXT,
				wantRCode:   dnsmessage.RCodeNameError,
				wantCNAME:   "nowhere.soa.example.",
				soaName:     "soa.example.",
				soaTTL:      75,
				soaMinTTL:   15,
				soaSerial:   2026041204,
				wantAnswers: 1,
			},
		}
		byName := make(map[string]testCase, len(cases)+2)
		for _, tc := range cases {
			byName[tc.qname] = tc
		}
		// Cross-zone incomplete CNAME case: corp.example. SOA does NOT cover
		// target.other.example., so the resolver MUST chase target.other.example.
		// and return the terminal other.example. SOA.
		byName["alias-chase.corp.example."] = testCase{
			qname:     "alias-chase.corp.example.",
			qtype:     dnsmessage.TypeTXT,
			wantRCode: dnsmessage.RCodeSuccess,
			wantCNAME: "target.other.example.",
			soaName:   "corp.example.",
			soaTTL:    180,
			soaMinTTL: 90,
			soaSerial: 2026041299,
		}
		byName["target.other.example."] = testCase{
			qname:     "target.other.example.",
			qtype:     dnsmessage.TypeTXT,
			wantRCode: dnsmessage.RCodeSuccess,
			soaName:   "other.example.",
			soaTTL:    50,
			soaMinTTL: 20,
			soaSerial: 2026041205,
		}
		cases = append(cases, testCase{
			qname:       "alias-chase.corp.example.",
			qtype:       dnsmessage.TypeTXT,
			wantRCode:   dnsmessage.RCodeSuccess,
			wantCNAME:   "target.other.example.",
			soaName:     "other.example.",
			soaTTL:      50,
			soaMinTTL:   20,
			soaSerial:   2026041205,
			wantAnswers: 1,
		})

		var queryMu sync.Mutex
		queried := make(map[string]int)

		go func() {
			buf := make([]byte, 2048)
			for {
				n, addr, rerr := pc.ReadFrom(buf)
				if rerr != nil {
					return
				}
				var p dnsmessage.Parser
				hdr, serr := p.Start(buf[:n])
				if serr != nil {
					continue
				}
				q, qerr := p.Question()
				if qerr != nil {
					continue
				}
				qname := strings.ToLower(q.Name.String())
				queryMu.Lock()
				queried[qname]++
				queryMu.Unlock()
				tc, ok := byName[qname]
				if !ok {
					continue
				}
				b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
					ID:                 hdr.ID,
					Response:           true,
					RecursionDesired:   hdr.RecursionDesired,
					RecursionAvailable: true,
					RCode:              tc.wantRCode,
				})
				_ = b.StartQuestions()
				_ = b.Question(q)
				if tc.wantCNAME != "" {
					_ = b.StartAnswers()
					_ = b.CNAMEResource(
						dnsmessage.ResourceHeader{
							Name:  q.Name,
							Type:  dnsmessage.TypeCNAME,
							Class: dnsmessage.ClassINET,
							TTL:   300,
						},
						dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName(tc.wantCNAME)},
					)
				}
				_ = b.StartAuthorities()
				_ = b.SOAResource(
					dnsmessage.ResourceHeader{
						Name:  dnsmessage.MustNewName(tc.soaName),
						Type:  dnsmessage.TypeSOA,
						Class: dnsmessage.ClassINET,
						TTL:   tc.soaTTL,
					},
					dnsmessage.SOAResource{
						NS:      dnsmessage.MustNewName("ns1.soa.example."),
						MBox:    dnsmessage.MustNewName("hostmaster.soa.example."),
						Serial:  tc.soaSerial,
						Refresh: 3600,
						Retry:   600,
						Expire:  86400,
						MinTTL:  tc.soaMinTTL,
					},
				)
				if resp, ferr := b.Finish(); ferr == nil {
					_, _ = pc.WriteTo(resp, addr)
				}
			}
		}()

		upstreamAddr := pc.LocalAddr().String()
		wireRes := &r16WireResolver{
			wireFn: func(ctx context.Context, name string, qtype dnsmessage.Type) (*wireDNSAnswer, error) {
				return queryWireDNS(ctx, func(string) ([]string, error) {
					return []string{upstreamAddr}, nil
				}, name, qtype)
			},
		}

		pol, err := NewPolicyEngine(PolicyConfig{
			DefaultEgress: "allow",
			BlockPrivate:  boolPtr(false),
			InspectSNI:    boolPtr(false),
		})
		if err != nil {
			t.Fatalf("NewPolicyEngine: %v", err)
		}
		srv := &DNSServer{
			policy:   pol,
			fakeIPs:  NewFakeIPPool(),
			resolver: wireRes,
		}

		for _, tc := range cases {
			reqHdr := dnsmessage.Header{ID: 0x4501, RecursionDesired: true}
			q := dnsmessage.Question{
				Name:  dnsmessage.MustNewName(tc.qname),
				Type:  tc.qtype,
				Class: dnsmessage.ClassINET,
			}
			qb := dnsmessage.NewBuilder(nil, reqHdr)
			_ = qb.StartQuestions()
			_ = qb.Question(q)
			rawQuery, err := qb.Finish()
			if err != nil {
				t.Fatalf("build query %s: %v", tc.qname, err)
			}

			rawResp, err := srv.handleQuery(context.Background(), rawQuery, dnsUDPMaxPayload)
			if err != nil {
				t.Fatalf("handleQuery(%s): %v", tc.qname, err)
			}

			var rp dnsmessage.Parser
			rhdr, err := rp.Start(rawResp)
			if err != nil {
				t.Fatalf("parse response header (%s): %v", tc.qname, err)
			}
			if rhdr.RCode != tc.wantRCode {
				t.Fatalf("%s: RCode=%v, want %v", tc.qname, rhdr.RCode, tc.wantRCode)
			}
			if _, err := rp.AllQuestions(); err != nil {
				t.Fatalf("%s: AllQuestions: %v", tc.qname, err)
			}
			answers, err := rp.AllAnswers()
			if err != nil {
				t.Fatalf("%s: AllAnswers: %v", tc.qname, err)
			}
			if len(answers) != tc.wantAnswers {
				t.Fatalf("%s: got %d answers, want %d", tc.qname, len(answers), tc.wantAnswers)
			}
			if tc.wantCNAME != "" {
				cn, ok := answers[0].Body.(*dnsmessage.CNAMEResource)
				if !ok || cn.CNAME.String() != tc.wantCNAME {
					t.Fatalf("%s: got answer %+v, want CNAME %s", tc.qname, answers[0].Body, tc.wantCNAME)
				}
			}
			auths, err := rp.AllAuthorities()
			if err != nil {
				t.Fatalf("%s: AllAuthorities: %v", tc.qname, err)
			}
			if len(auths) != 1 {
				t.Fatalf("%s: got %d authority records, want 1 SOA", tc.qname, len(auths))
			}
			if auths[0].Header.Type != dnsmessage.TypeSOA {
				t.Fatalf("%s: authority type=%v, want SOA", tc.qname, auths[0].Header.Type)
			}
			if auths[0].Header.Name.String() != tc.soaName || auths[0].Header.TTL != tc.soaTTL {
				t.Fatalf("%s: SOA header=(%s, ttl=%d), want (%s, ttl=%d)",
					tc.qname, auths[0].Header.Name.String(), auths[0].Header.TTL, tc.soaName, tc.soaTTL)
			}
			soaBody, ok := auths[0].Body.(*dnsmessage.SOAResource)
			if !ok {
				t.Fatalf("%s: authority body is %T, want *dnsmessage.SOAResource", tc.qname, auths[0].Body)
			}
			if soaBody.MinTTL != tc.soaMinTTL || soaBody.Serial != tc.soaSerial ||
				soaBody.NS.String() != "ns1.soa.example." || soaBody.MBox.String() != "hostmaster.soa.example." {
				t.Fatalf("%s: unexpected SOA body %+v", tc.qname, soaBody)
			}
		}

		// Verify RFC 2308 §2.2 complete CNAME+SOA NODATA did NOT send a second
		// query for target.soa.example., while cross-zone alias-chase DID chase
		// target.other.example. because corp.example. SOA does not cover it.
		queryMu.Lock()
		gotCompleteTarget := queried["target.soa.example."]
		gotChasedTarget := queried["target.other.example."]
		queryMu.Unlock()
		if gotCompleteTarget != 0 {
			t.Fatalf("expected 0 target queries for complete CNAME+SOA NODATA, got %d", gotCompleteTarget)
		}
		if gotChasedTarget != 1 {
			t.Fatalf("expected 1 target query for cross-zone incomplete CNAME, got %d", gotChasedTarget)
		}
	})
}

func TestRound46Hardening(t *testing.T) {
	t.Run("MalformedAuthorityRecordDoesNotFailPositiveAnswer", func(t *testing.T) {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen upstream DNS: %v", err)
		}
		defer pc.Close()

		go func() {
			buf := make([]byte, 2048)
			for {
				n, addr, rerr := pc.ReadFrom(buf)
				if rerr != nil {
					return
				}
				var p dnsmessage.Parser
				hdr, serr := p.Start(buf[:n])
				if serr != nil {
					continue
				}
				q, qerr := p.Question()
				if qerr != nil {
					continue
				}
				b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
					ID:                 hdr.ID,
					Response:           true,
					RecursionDesired:   hdr.RecursionDesired,
					RecursionAvailable: true,
					RCode:              dnsmessage.RCodeSuccess,
				})
				_ = b.StartQuestions()
				_ = b.Question(q)
				_ = b.StartAnswers()
				_ = b.TXTResource(
					dnsmessage.ResourceHeader{
						Name:  q.Name,
						Type:  dnsmessage.TypeTXT,
						Class: dnsmessage.ClassINET,
						TTL:   60,
					},
					dnsmessage.TXTResource{TXT: []string{"hello-r46"}},
				)
				resp, ferr := b.Finish()
				if ferr != nil {
					continue
				}
				// Claim 1 authority record in NSCOUNT (bytes 8..9) and append a
				// truncated/garbled authority record after the valid TXT answer.
				resp[8] = 0
				resp[9] = 1
				resp = append(resp, 0x03, 'b', 'a', 'd', 0x00, 0x00, 0x06)
				_, _ = pc.WriteTo(resp, addr)
			}
		}()

		upstreamAddr := pc.LocalAddr().String()
		wireRes := &r16WireResolver{
			wireFn: func(ctx context.Context, name string, qtype dnsmessage.Type) (*wireDNSAnswer, error) {
				return queryWireDNS(ctx, func(string) ([]string, error) {
					return []string{upstreamAddr}, nil
				}, name, qtype)
			},
		}

		pol, err := NewPolicyEngine(PolicyConfig{
			DefaultEgress: "allow",
			BlockPrivate:  boolPtr(false),
			InspectSNI:    boolPtr(false),
		})
		if err != nil {
			t.Fatalf("NewPolicyEngine: %v", err)
		}
		srv := &DNSServer{
			policy:   pol,
			fakeIPs:  NewFakeIPPool(),
			resolver: wireRes,
		}

		q := dnsmessage.Question{
			Name:  dnsmessage.MustNewName("good-txt.malformed-auth.example."),
			Type:  dnsmessage.TypeTXT,
			Class: dnsmessage.ClassINET,
		}
		qb := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x4601, RecursionDesired: true})
		_ = qb.StartQuestions()
		_ = qb.Question(q)
		rawQuery, err := qb.Finish()
		if err != nil {
			t.Fatalf("build query: %v", err)
		}

		rawResp, err := srv.handleQuery(context.Background(), rawQuery, dnsUDPMaxPayload)
		if err != nil {
			t.Fatalf("handleQuery: %v", err)
		}

		var rp dnsmessage.Parser
		rhdr, err := rp.Start(rawResp)
		if err != nil {
			t.Fatalf("parse response header: %v", err)
		}
		if rhdr.RCode != dnsmessage.RCodeSuccess {
			t.Fatalf("RCode=%v, want RCodeSuccess", rhdr.RCode)
		}
		if _, err := rp.AllQuestions(); err != nil {
			t.Fatalf("AllQuestions: %v", err)
		}
		answers, err := rp.AllAnswers()
		if err != nil {
			t.Fatalf("AllAnswers: %v", err)
		}
		if len(answers) != 1 {
			t.Fatalf("got %d answers, want 1", len(answers))
		}
		txt, ok := answers[0].Body.(*dnsmessage.TXTResource)
		if !ok || len(txt.TXT) != 1 || txt.TXT[0] != "hello-r46" {
			t.Fatalf("unexpected TXT answer: %+v", answers[0].Body)
		}
	})
}

func TestRound47Hardening(t *testing.T) {
	t.Run("absolute_form_http_target_authority_preserves_target_port", func(t *testing.T) {
		// Unit check: per RFC 9112 §3.2.2, absolute-form request-target authority
		// supersedes the Host header when the hostname matches but ports differ.
		h1, a1, err := parseHTTPHeaderBlockAuthority([]byte("GET http://example.test:8080/a HTTP/1.1\r\nHost: example.test\r\n\r\n"))
		if err != nil || h1 != "example.test" || a1 != "example.test:8080" {
			t.Fatalf("absolute-form with port: got host=%q auth=%q err=%v", h1, a1, err)
		}
		h2, a2, err := parseHTTPHeaderBlockAuthority([]byte("GET http://example.test/b HTTP/1.1\r\nHost: example.test:8080\r\n\r\n"))
		if err != nil || h2 != "example.test" || a2 != "example.test" {
			t.Fatalf("absolute-form without port: got host=%q auth=%q err=%v", h2, a2, err)
		}

		// End-to-end inspected HTTP forwarding check across two requests on the
		// same keep-alive connection.
		upLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen upstream: %v", err)
		}
		defer upLn.Close()
		upAddr := upLn.Addr().String()

		go func() {
			for {
				c, err := upLn.Accept()
				if err != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					br := bufio.NewReader(conn)
					for {
						req, err := http.ReadRequest(br)
						if err != nil {
							return
						}
						_, _ = io.Copy(io.Discard, req.Body)
						_ = req.Body.Close()
						body := fmt.Sprintf("uri=%s host=%s\n", req.RequestURI, req.Host)
						resp := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
						if _, err := io.WriteString(conn, resp); err != nil {
							return
						}
					}
				}(c)
			}
		}()

		inspect := true
		cfg := Config{
			ControlListen: "tcp:127.0.0.1:0",
			ControlToken:  "http-r47-token",
			Policy: PolicyConfig{
				DefaultEgress: "deny",
				InspectSNI:    &inspect,
				Egress:        []EgressRule{{Action: "allow", Domains: []string{"example.test"}, Ports: []int{80}}},
			},
		}
		eng, err := StartEngine(cfg, EngineOptions{
			SkipQemuLink: true,
			Resolver: &stubResolver{records: map[string][]net.IP{
				"example.test": {net.ParseIP("93.184.216.34")},
			}},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, upAddr)
			},
		})
		if err != nil {
			t.Fatalf("StartEngine: %v", err)
		}
		defer eng.Close()

		gs, cleanupGuest := buildMockGuestStack(t, eng.ChEP)
		defer cleanupGuest()

		rcode, ips := queryGuestDNS(t, gs, "example.test", dnsmessage.TypeA)
		if rcode != dnsmessage.RCodeSuccess || len(ips) != 1 {
			t.Fatalf("DNS example.test: rcode=%v ips=%v", rcode, ips)
		}
		fakeAddr := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(ips[0].As4()), Port: 80}

		c, err := gonet.DialTCP(gs, fakeAddr, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatalf("dial example.test: %v", err)
		}
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = io.WriteString(c,
			"GET http://example.test:8080/a HTTP/1.1\r\nHost: example.test\r\n\r\n"+
				"GET http://example.test/b HTTP/1.1\r\nHost: example.test:8080\r\nConnection: close\r\n\r\n")
		out, _ := io.ReadAll(c)
		_ = c.Close()
		got := string(out)
		if !strings.Contains(got, "uri=/a host=example.test:8080\n") {
			t.Fatalf("expected absolute-form port to be preserved in forwarded Host header, got %q", got)
		}
		if !strings.Contains(got, "uri=/b host=example.test\n") {
			t.Fatalf("expected absolute-form port omission to supersede Host header port, got %q", got)
		}
	})
}

func TestRound48Hardening(t *testing.T) {
	t.Run("proxyUDPFlow_unblocks_stalled_single_direction_write_on_idle_timeout", func(t *testing.T) {
		guestClient, guestSide := net.Pipe()
		upstreamSide, upstreamPeer := net.Pipe()
		defer guestClient.Close()
		defer upstreamPeer.Close()

		done := make(chan struct{})
		go func() {
			proxyUDPFlow(guestSide, upstreamSide, 120*time.Millisecond)
			close(done)
		}()

		// Send one datagram from guest so guest->upstream blocks in upstreamSide.Write
		// because upstreamPeer never reads it.
		_ = guestClient.SetWriteDeadline(time.Now().Add(time.Second))
		if _, err := guestClient.Write([]byte("stalled-dgram")); err != nil {
			t.Fatalf("guestClient.Write: %v", err)
		}

		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("proxyUDPFlow hung when guest->upstream write blocked past idle timeout")
		}
	})

	t.Run("proxyUDPFlow_unblocks_simultaneously_stalled_both_direction_writes", func(t *testing.T) {
		guestClient, guestSide := net.Pipe()
		upstreamSide, upstreamPeer := net.Pipe()
		defer guestClient.Close()
		defer upstreamPeer.Close()

		done := make(chan struct{})
		go func() {
			proxyUDPFlow(guestSide, upstreamSide, 120*time.Millisecond)
			close(done)
		}()

		// Send datagrams from BOTH peers simultaneously while neither peer reads,
		// stalling both pump goroutines inside dst.Write at the same time.
		var sendWG sync.WaitGroup
		sendWG.Add(2)
		go func() {
			defer sendWG.Done()
			_ = guestClient.SetWriteDeadline(time.Now().Add(time.Second))
			_, _ = guestClient.Write([]byte("from-guest"))
		}()
		go func() {
			defer sendWG.Done()
			_ = upstreamPeer.SetWriteDeadline(time.Now().Add(time.Second))
			_, _ = upstreamPeer.Write([]byte("from-upstream"))
		}()
		sendWG.Wait()

		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("proxyUDPFlow hung when both UDP writers stalled simultaneously")
		}
	})
}

type r49CountingResolver struct {
	*stubExtendedResolver
	ipLookups  atomic.Int32
	txtLookups atomic.Int32
}

func (r *r49CountingResolver) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	r.ipLookups.Add(1)
	return r.stubExtendedResolver.LookupIPAddr(ctx, host)
}

func (r *r49CountingResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	r.txtLookups.Add(1)
	return r.stubExtendedResolver.LookupTXT(ctx, name)
}

func TestRound49Hardening(t *testing.T) {
	t.Run("dns_rd_zero_refuses_upstream_lookup_but_allows_local_answers", func(t *testing.T) {
		res := &r49CountingResolver{
			stubExtendedResolver: &stubExtendedResolver{
				stubResolver: stubResolver{
					records: map[string][]net.IP{
						"allowed.test": {net.ParseIP("93.184.216.34")},
					},
				},
				txt: map[string][]string{
					"allowed.test": {"v=test"},
				},
			},
		}
		falseVal := false
		eng, err := StartEngine(Config{
			ControlListen: "tcp:127.0.0.1:0",
			ControlToken:  "r49-dns-token",
			Policy: PolicyConfig{
				DefaultEgress: "allow",
				BlockPrivate:  &falseVal,
				InspectSNI:    &falseVal,
			},
		}, EngineOptions{SkipQemuLink: true, Resolver: res})
		if err != nil {
			t.Fatalf("StartEngine: %v", err)
		}
		defer eng.Close()

		gs, cleanupGuest := buildMockGuestStack(t, eng.ChEP)
		defer cleanupGuest()

		sendDNS := func(name string, qtype dnsmessage.Type, rd bool) dnsmessage.Message {
			t.Helper()
			if !strings.HasSuffix(name, ".") {
				name += "."
			}
			msg := dnsmessage.Message{
				Header: dnsmessage.Header{ID: 0x4901, RecursionDesired: rd},
				Questions: []dnsmessage.Question{{
					Name:  dnsmessage.MustNewName(name),
					Type:  qtype,
					Class: dnsmessage.ClassINET,
				}},
			}
			wire, perr := msg.Pack()
			if perr != nil {
				t.Fatalf("pack DNS query: %v", perr)
			}
			dnsAddr := tcpip.FullAddress{
				NIC:  1,
				Addr: tcpip.AddrFrom4(netip.MustParseAddr(DefaultDNSIP).As4()),
				Port: 53,
			}
			conn, derr := gonet.DialUDP(gs, nil, &dnsAddr, ipv4.ProtocolNumber)
			if derr != nil {
				t.Fatalf("DialUDP DNS: %v", derr)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			if _, werr := conn.Write(wire); werr != nil {
				t.Fatalf("Write DNS: %v", werr)
			}
			buf := make([]byte, 2048)
			n, rerr := conn.Read(buf)
			if rerr != nil {
				t.Fatalf("Read DNS: %v", rerr)
			}
			var resp dnsmessage.Message
			if uerr := resp.Unpack(buf[:n]); uerr != nil {
				t.Fatalf("Unpack DNS: %v", uerr)
			}
			return resp
		}

		// RD=0 on A and TXT must return REFUSED without contacting the host resolver.
		respA := sendDNS("allowed.test", dnsmessage.TypeA, false)
		if respA.RCode != dnsmessage.RCodeRefused || respA.RecursionDesired {
			t.Fatalf("A RD=0: got rcode=%v rd=%v, want REFUSED rd=false", respA.RCode, respA.RecursionDesired)
		}
		respTXT := sendDNS("allowed.test", dnsmessage.TypeTXT, false)
		if respTXT.RCode != dnsmessage.RCodeRefused || respTXT.RecursionDesired {
			t.Fatalf("TXT RD=0: got rcode=%v rd=%v, want REFUSED rd=false", respTXT.RCode, respTXT.RecursionDesired)
		}
		if res.ipLookups.Load() != 0 || res.txtLookups.Load() != 0 {
			t.Fatalf("RD=0 queries must not touch host resolver: ip=%d txt=%d", res.ipLookups.Load(), res.txtLookups.Load())
		}

		// Local IPv4-only AAAA answer still succeeds locally with RD=0.
		respAAAA := sendDNS("allowed.test", dnsmessage.TypeAAAA, false)
		if respAAAA.RCode != dnsmessage.RCodeSuccess || len(respAAAA.Answers) != 0 {
			t.Fatalf("AAAA RD=0: got rcode=%v answers=%d, want NOERROR empty", respAAAA.RCode, len(respAAAA.Answers))
		}

		// Populate synthetic Fake-IP with RD=1, then verify local synthetic PTR works with RD=0.
		respARD1 := sendDNS("allowed.test", dnsmessage.TypeA, true)
		if respARD1.RCode != dnsmessage.RCodeSuccess || len(respARD1.Answers) != 1 {
			t.Fatalf("A RD=1: got rcode=%v answers=%d", respARD1.RCode, len(respARD1.Answers))
		}
		fakeIP := netip.AddrFrom4(respARD1.Answers[0].Body.(*dnsmessage.AResource).A)
		octets := fakeIP.As4()
		ptrName := fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa", octets[3], octets[2], octets[1], octets[0])
		respPTR := sendDNS(ptrName, dnsmessage.TypePTR, false)
		if respPTR.RCode != dnsmessage.RCodeSuccess || len(respPTR.Answers) != 1 {
			t.Fatalf("fake-IP PTR RD=0: got rcode=%v answers=%d", respPTR.RCode, len(respPTR.Answers))
		}
		if got := respPTR.Answers[0].Body.(*dnsmessage.PTRResource).PTR.String(); got != "allowed.test." {
			t.Fatalf("fake-IP PTR RD=0 = %q, want allowed.test.", got)
		}
		if res.ipLookups.Load() != 1 || res.txtLookups.Load() != 0 {
			t.Fatalf("unexpected upstream lookup counts: ip=%d txt=%d", res.ipLookups.Load(), res.txtLookups.Load())
		}
	})

	t.Run("http_status_600_rejected_and_http10_suppresses_1xx", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen upstream: %v", err)
		}
		defer ln.Close()
		upAddr := ln.Addr().String()

		go func() {
			for {
				conn, aerr := ln.Accept()
				if aerr != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					_ = c.SetDeadline(time.Now().Add(5 * time.Second))
					br := bufio.NewReader(c)
					req, rerr := http.ReadRequest(br)
					if rerr != nil {
						return
					}
					switch req.URL.Path {
					case "/status-600":
						_, _ = io.WriteString(c, "HTTP/1.1 600 Bogus\r\nContent-Length: 0\r\n\r\n")
					case "/early-hints":
						_, _ = io.WriteString(c, "HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\n")
						_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nhints-ok")
					}
				}(conn)
			}
		}()

		inspect := true
		eng, err := StartEngine(Config{
			ControlListen: "tcp:127.0.0.1:0",
			ControlToken:  "r49-http-token",
			Policy: PolicyConfig{
				DefaultEgress: "deny",
				InspectSNI:    &inspect,
				Egress: []EgressRule{{
					Action:  "allow",
					Domains: []string{"r49.example"},
					Ports:   []int{80},
				}},
			},
		}, EngineOptions{
			SkipQemuLink: true,
			Resolver: &stubResolver{records: map[string][]net.IP{
				"r49.example": {net.ParseIP("93.184.216.34")},
			}},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, upAddr)
			},
		})
		if err != nil {
			t.Fatalf("StartEngine: %v", err)
		}
		defer eng.Close()

		gs, cleanupGuest := buildMockGuestStack(t, eng.ChEP)
		defer cleanupGuest()

		rcode, ips := queryGuestDNS(t, gs, "r49.example", dnsmessage.TypeA)
		if rcode != dnsmessage.RCodeSuccess || len(ips) != 1 {
			t.Fatalf("DNS r49.example: rcode=%v ips=%v", rcode, ips)
		}
		addr80 := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(ips[0].As4()), Port: 80}

		// (a) Invalid upstream status 600 (> 599 per RFC 9110 §15) fails closed cleanly.
		c600, err := gonet.DialTCP(gs, addr80, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatalf("dial /status-600: %v", err)
		}
		_ = c600.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.WriteString(c600, "GET /status-600 HTTP/1.1\r\nHost: r49.example\r\n\r\n")
		out600, _ := io.ReadAll(c600)
		_ = c600.Close()
		if len(out600) != 0 {
			t.Fatalf("expected invalid 600 status to fail closed, got %q", string(out600))
		}

		// (b) HTTP/1.0 client must NOT receive 103 Early Hints; only the final 200 OK.
		c10, err := gonet.DialTCP(gs, addr80, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatalf("dial /early-hints HTTP/1.0: %v", err)
		}
		_ = c10.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.WriteString(c10, "GET /early-hints HTTP/1.0\r\nHost: r49.example\r\n\r\n")
		out10, _ := io.ReadAll(c10)
		_ = c10.Close()
		if strings.Contains(string(out10), "103 Early Hints") {
			t.Fatalf("HTTP/1.0 client must not receive 1xx interim response, got %q", string(out10))
		}
		if !strings.HasPrefix(string(out10), "HTTP/1.1 200 OK\r\n") || !strings.HasSuffix(string(out10), "hints-ok") {
			t.Fatalf("HTTP/1.0 client did not receive expected final 200 response: %q", string(out10))
		}

		// (c) HTTP/1.1 client still receives 103 Early Hints followed by 200 OK.
		c11, err := gonet.DialTCP(gs, addr80, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatalf("dial /early-hints HTTP/1.1: %v", err)
		}
		_ = c11.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.WriteString(c11, "GET /early-hints HTTP/1.1\r\nHost: r49.example\r\nConnection: close\r\n\r\n")
		out11, _ := io.ReadAll(c11)
		_ = c11.Close()
		if !strings.HasPrefix(string(out11), "HTTP/1.1 103 Early Hints\r\n") || !strings.Contains(string(out11), "HTTP/1.1 200 OK\r\n") || !strings.HasSuffix(string(out11), "hints-ok") {
			t.Fatalf("HTTP/1.1 client should receive 103 + 200 + body, got %q", string(out11))
		}
	})

	t.Run("udp_flow_limit_drops_silently_without_icmp_port_unreachable", func(t *testing.T) {
		upConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatalf("ListenUDP: %v", err)
		}
		defer upConn.Close()
		upAddr := upConn.LocalAddr().String()

		go func() {
			buf := make([]byte, 2048)
			for {
				n, raddr, rerr := upConn.ReadFromUDP(buf)
				if rerr != nil {
					return
				}
				_, _ = upConn.WriteToUDP(append([]byte("echo:"), buf[:n]...), raddr)
			}
		}()

		eng, err := StartEngine(Config{
			ControlListen:     "tcp:127.0.0.1:0",
			ControlToken:      "r49-udp-token",
			MaxUDPEgressFlows: 1,
			Policy: PolicyConfig{
				DefaultEgress: "deny",
				Egress: []EgressRule{{
					Action:   "allow",
					CIDRs:    []string{"0.0.0.0/0"},
					Protocol: "udp",
				}},
			},
		}, EngineOptions{
			SkipQemuLink: true,
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, upAddr)
			},
		})
		if err != nil {
			t.Fatalf("StartEngine: %v", err)
		}
		defer eng.Close()

		gs, cleanupGuest := buildMockGuestStack(t, eng.ChEP)
		defer cleanupGuest()

		// Occupy the single allowed UDP flow slot.
		dst1 := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{93, 184, 216, 34}), Port: 9001}
		u1, err := gonet.DialUDP(gs, nil, &dst1, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatalf("DialUDP flow 1: %v", err)
		}
		defer u1.Close()
		_ = u1.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := u1.Write([]byte("ping-1")); err != nil {
			t.Fatalf("flow 1 write: %v", err)
		}
		buf := make([]byte, 128)
		n, err := u1.Read(buf)
		if err != nil || string(buf[:n]) != "echo:ping-1" {
			t.Fatalf("flow 1 read = %q err=%v, want echo:ping-1", string(buf[:n]), err)
		}

		// Second connected UDP socket overflows MaxUDPEgressFlows=1 and must time
		// out silently rather than receiving ICMP Port Unreachable (ECONNREFUSED).
		dst2 := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{93, 184, 216, 34}), Port: 9002}
		u2, err := gonet.DialUDP(gs, nil, &dst2, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatalf("DialUDP flow 2: %v", err)
		}
		defer u2.Close()
		if _, err := u2.Write([]byte("ping-2")); err != nil {
			t.Fatalf("flow 2 write: %v", err)
		}
		_ = u2.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		_, err = u2.Read(buf)
		var netErr net.Error
		if err == nil || !errors.As(err, &netErr) || !netErr.Timeout() {
			t.Fatalf("overflow UDP flow expected silent timeout, got err=%v", err)
		}

		// Verify audit trail recorded the overflow drop.
		events := eng.Policy.Events()
		foundOverflow := false
		for _, ev := range events {
			if ev.Protocol == "udp" && ev.Port == 9002 && !ev.Allowed && ev.Reason == "egress UDP flow limit reached" {
				foundOverflow = true
				break
			}
		}
		if !foundOverflow {
			t.Fatalf("expected audit event for UDP flow limit overflow on port 9002, got %+v", events)
		}
	})
}

func TestRound50Hardening(t *testing.T) {
	t.Run("udp_ingress_stalled_peer_does_not_block_other_peers", func(t *testing.T) {
		pe, err := NewPolicyEngine(PolicyConfig{DefaultEgress: "deny"})
		if err != nil {
			t.Fatalf("NewPolicyEngine: %v", err)
		}
		im := NewIngressManager(nil, 1, netip.MustParseAddr(DefaultGuestIP), pe)
		im.udpWriteTimeout = 150 * time.Millisecond

		var mu sync.Mutex
		var stalledRemote net.Conn
		var dialCount int
		peerADialed := make(chan struct{})

		im.dialGuestUDP = func(_ tcpip.FullAddress) (net.Conn, error) {
			mu.Lock()
			dialCount++
			idx := dialCount
			mu.Unlock()
			c1, c2 := net.Pipe()
			if idx == 1 {
				// Peer A: never drain c2 so writes from ingress to guest stall until write deadline.
				mu.Lock()
				stalledRemote = c2
				mu.Unlock()
				close(peerADialed)
				return c1, nil
			}
			// Peer B: healthy echoing guest endpoint.
			go func() {
				defer c2.Close()
				buf := make([]byte, 2048)
				for {
					n, rerr := c2.Read(buf)
					if rerr != nil {
						return
					}
					if _, werr := c2.Write(append([]byte("ok:"), buf[:n]...)); werr != nil {
						return
					}
				}
			}()
			return c1, nil
		}

		res, err := im.Add(IngressSpec{
			ID:        "udp-iso",
			HostAddr:  "127.0.0.1",
			HostPort:  0,
			GuestPort: 9999,
			Protocol:  "udp",
		})
		if err != nil {
			t.Fatalf("IngressManager.Add: %v", err)
		}
		defer func() {
			im.CloseAll()
			mu.Lock()
			sr := stalledRemote
			mu.Unlock()
			if sr != nil {
				_ = sr.Close()
			}
		}()

		dstAddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: int(res.HostPort)}
		peerA, err := net.DialUDP("udp4", nil, dstAddr)
		if err != nil {
			t.Fatalf("DialUDP peerA: %v", err)
		}
		defer peerA.Close()

		// Trigger peer A session creation and flood past defaultUDPWriteQueueSize
		// so its per-session writer blocks on net.Pipe and its queue overflows.
		if _, err := peerA.Write([]byte("stall-0")); err != nil {
			t.Fatalf("peerA initial write: %v", err)
		}
		select {
		case <-peerADialed:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for peerA guest dial")
		}
		for i := 0; i < defaultUDPWriteQueueSize+20; i++ {
			_, _ = peerA.Write([]byte("flood"))
		}

		// Peer B must still get prompt responses despite peer A's stalled guest endpoint.
		peerB, err := net.DialUDP("udp4", nil, dstAddr)
		if err != nil {
			t.Fatalf("DialUDP peerB: %v", err)
		}
		defer peerB.Close()

		start := time.Now()
		buf := make([]byte, 128)
		for i := 0; i < 5; i++ {
			msg := fmt.Sprintf("ping-%d", i)
			if _, err := peerB.Write([]byte(msg)); err != nil {
				t.Fatalf("peerB write %d: %v", i, err)
			}
			_ = peerB.SetReadDeadline(time.Now().Add(1 * time.Second))
			n, err := peerB.Read(buf)
			if err != nil {
				t.Fatalf("peerB read %d failed while peerA stalled: %v", i, err)
			}
			if got := string(buf[:n]); got != "ok:"+msg {
				t.Fatalf("peerB reply %d = %q, want %q", i, got, "ok:"+msg)
			}
		}
		if elapsed := time.Since(start); elapsed > 1*time.Second {
			t.Fatalf("peerB stalled behind peerA: elapsed %v", elapsed)
		}
	})

	t.Run("happy_eyeballs_dual_stack_falls_back_promptly_and_closes_loser", func(t *testing.T) {
		pol, err := NewPolicyEngine(PolicyConfig{
			DefaultEgress: "deny",
			Egress: []EgressRule{
				{Domains: []string{"dual.example"}, Ports: []int{443}, Protocol: "tcp"},
			},
		})
		if err != nil {
			t.Fatalf("NewPolicyEngine: %v", err)
		}

		ipv6Started := make(chan struct{}, 1)
		ipv6Cancelled := make(chan struct{}, 1)
		eh := NewEgressHandler(pol, nil, &stubResolver{
			records: map[string][]net.IP{
				"dual.example": {net.ParseIP("2606:2800:220:1::1"), net.ParseIP("93.184.216.34")},
			},
		}, nil, EgressOptions{
			UpstreamDialTimeout: 8 * time.Second,
			HappyEyeballsDelay:  50 * time.Millisecond,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				host, _, _ := net.SplitHostPort(addr)
				if host == "2606:2800:220:1::1" {
					select {
					case ipv6Started <- struct{}{}:
					default:
					}
					<-ctx.Done()
					select {
					case ipv6Cancelled <- struct{}{}:
					default:
					}
					return nil, ctx.Err()
				}
				c1, c2 := net.Pipe()
				_ = c2.Close()
				return c1, nil
			},
		})

		start := time.Now()
		conn, chosenIP, _, err := eh.dialDomainSafe(context.Background(), nil, "tcp", "dual.example", 443, true, "dual.example")
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("dialDomainSafe failed: %v", err)
		}
		_ = conn.Close()
		if chosenIP != netip.MustParseAddr("93.184.216.34") {
			t.Fatalf("chosenIP = %v, want 93.184.216.34", chosenIP)
		}
		if elapsed > 1500*time.Millisecond {
			t.Fatalf("expected Happy Eyeballs fallback well under 1.5s (blackholed IPv6), took %v", elapsed)
		}
		select {
		case <-ipv6Started:
		default:
			t.Fatal("expected IPv6 candidate to be dialed first")
		}
		select {
		case <-ipv6Cancelled:
		case <-time.After(1 * time.Second):
			t.Fatal("expected blackholed IPv6 dial context to be cancelled after IPv4 won")
		}

		// Losing connection cleanup: if slow IPv6 dial ignores ctx and still returns a
		// net.Conn after IPv4 already won, dialCandidatesTCP must close the losing conn.
		loserClosed := make(chan struct{}, 1)
		ipv4Won := make(chan struct{})
		ehLoser := NewEgressHandler(pol, nil, &stubResolver{
			records: map[string][]net.IP{
				"dual.example": {net.ParseIP("2606:2800:220:1::2"), net.ParseIP("93.184.216.34")},
			},
		}, nil, EgressOptions{
			UpstreamDialTimeout: 5 * time.Second,
			HappyEyeballsDelay:  30 * time.Millisecond,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				host, _, _ := net.SplitHostPort(addr)
				c1, c2 := net.Pipe()
				if host == "2606:2800:220:1::2" {
					<-ipv4Won
					go func() {
						// Reading c2 detects when dialCandidatesTCP closes c1.
						var b [1]byte
						_, _ = c2.Read(b[:])
						_ = c2.Close()
						select {
						case loserClosed <- struct{}{}:
						default:
						}
					}()
					return c1, nil
				}
				_ = c2.Close()
				return c1, nil
			},
		})
		conn2, _, _, err := ehLoser.dialDomainSafe(context.Background(), nil, "tcp", "dual.example", 443, true, "dual.example")
		if err != nil {
			t.Fatalf("dialDomainSafe loser test failed: %v", err)
		}
		close(ipv4Won)
		_ = conn2.Close()
		select {
		case <-loserClosed:
		case <-time.After(1 * time.Second):
			t.Fatal("expected losing Happy Eyeballs net.Conn to be closed")
		}
	})

	t.Run("happy_eyeballs_cidr_candidates_and_live_policy_revocation", func(t *testing.T) {
		inspectTrue := true
		// 1. End-to-end guest TCP through tryDialExplicitCIDRDomainTCP staggers past
		//    blackholed IPv6 to healthy IPv4.
		cidrV6Started := make(chan struct{}, 1)
		cidrV6Cancelled := make(chan struct{}, 1)
		eng, err := StartEngine(Config{
			ControlListen: "tcp:127.0.0.1:0",
			ControlToken:  "r50-cidr-dual-token",
			Policy: PolicyConfig{
				DefaultEgress: "deny",
				InspectSNI:    &inspectTrue,
				Egress: []EgressRule{
					{CIDRs: []string{"2606:2800:220::/48", "93.184.216.0/24"}, Ports: []int{443}, Protocol: "tcp"},
				},
			},
		}, EngineOptions{
			SkipQemuLink: true,
			Resolver: &stubResolver{
				records: map[string][]net.IP{
					"cidr-dual.example": {net.ParseIP("2606:2800:220:1::10"), net.ParseIP("93.184.216.34")},
				},
			},
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				host, _, _ := net.SplitHostPort(addr)
				if host == "2606:2800:220:1::10" {
					select {
					case cidrV6Started <- struct{}{}:
					default:
					}
					<-ctx.Done()
					select {
					case cidrV6Cancelled <- struct{}{}:
					default:
					}
					return nil, ctx.Err()
				}
				c1, c2 := net.Pipe()
				go func() {
					defer c2.Close()
					_, _ = c2.Write([]byte("cidr-ok"))
				}()
				return c1, nil
			},
		})
		if err != nil {
			t.Fatalf("StartEngine cidr-dual: %v", err)
		}
		defer eng.Close()
		eng.Egress.upstreamDialTimeout = 8 * time.Second
		eng.Egress.happyEyeballsDelay = 50 * time.Millisecond

		gs, cancel := buildMockGuestStack(t, eng.ChEP)
		defer cancel()

		fakeIP, err := eng.FakeIPs.Allocate("cidr-dual.example")
		if err != nil {
			t.Fatalf("FakeIPs.Allocate failed: %v", err)
		}
		start := time.Now()
		gc, err := gonet.DialTCP(gs, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(fakeIP.As4()), Port: 443}, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatalf("guest DialTCP cidr-dual: %v", err)
		}
		_ = gc.SetDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 32)
		n, err := gc.Read(buf)
		_ = gc.Close()
		elapsed := time.Since(start)
		if err != nil || string(buf[:n]) != "cidr-ok" {
			t.Fatalf("guest read cidr-dual = %q err=%v, want cidr-ok", string(buf[:n]), err)
		}
		if elapsed > 1500*time.Millisecond {
			t.Fatalf("CIDR Happy Eyeballs took %v, expected <1.5s", elapsed)
		}
		select {
		case <-cidrV6Started:
		default:
			t.Fatal("expected CIDR IPv6 candidate to be dialed first")
		}
		select {
		case <-cidrV6Cancelled:
		case <-time.After(1 * time.Second):
			t.Fatal("expected CIDR IPv6 candidate to be cancelled after IPv4 won")
		}

		// 2. Live policy update revoking IPv6 CIDR cancels the in-flight IPv6 candidate
		//    immediately while letting the still-allowed IPv4 candidate win.
		ipv6Started := make(chan struct{}, 1)
		ipv6Cancelled := make(chan struct{}, 1)
		engRev, err := StartEngine(Config{
			ControlListen: "tcp:127.0.0.1:0",
			ControlToken:  "r50-cidr-revoke-token",
			Policy: PolicyConfig{
				DefaultEgress: "deny",
				InspectSNI:    &inspectTrue,
				Egress: []EgressRule{
					{CIDRs: []string{"2606:2800:220::/48", "93.184.216.0/24"}, Ports: []int{443}, Protocol: "tcp"},
				},
			},
		}, EngineOptions{
			SkipQemuLink: true,
			Resolver: &stubResolver{
				records: map[string][]net.IP{
					"cidr-revoke.example": {net.ParseIP("2606:2800:220:1::11"), net.ParseIP("93.184.216.35")},
				},
			},
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				host, _, _ := net.SplitHostPort(addr)
				if host == "2606:2800:220:1::11" {
					select {
					case ipv6Started <- struct{}{}:
					default:
					}
					<-ctx.Done()
					select {
					case ipv6Cancelled <- struct{}{}:
					default:
					}
					return nil, ctx.Err()
				}
				c1, c2 := net.Pipe()
				go func() {
					defer c2.Close()
					_, _ = c2.Write([]byte("revoked-v6-ok-v4"))
				}()
				return c1, nil
			},
		})
		if err != nil {
			t.Fatalf("StartEngine cidr-revoke: %v", err)
		}
		defer engRev.Close()
		engRev.Egress.upstreamDialTimeout = 8 * time.Second
		engRev.Egress.happyEyeballsDelay = 5 * time.Second

		gsRev, cancelRev := buildMockGuestStack(t, engRev.ChEP)
		defer cancelRev()

		fakeRevIP, err := engRev.FakeIPs.Allocate("cidr-revoke.example")
		if err != nil {
			t.Fatalf("FakeIPs.Allocate revoke failed: %v", err)
		}
		go func() {
			<-ipv6Started
			_ = engRev.Policy.Update(PolicyConfig{
				DefaultEgress: "deny",
				InspectSNI:    &inspectTrue,
				Egress: []EgressRule{
					{CIDRs: []string{"93.184.216.0/24"}, Ports: []int{443}, Protocol: "tcp"},
				},
			})
			engRev.Egress.RevokeDisallowed()
		}()

		start = time.Now()
		gcRev, err := gonet.DialTCP(gsRev, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(fakeRevIP.As4()), Port: 443}, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatalf("guest DialTCP cidr-revoke: %v", err)
		}
		_ = gcRev.SetDeadline(time.Now().Add(2 * time.Second))
		n, err = gcRev.Read(buf)
		_ = gcRev.Close()
		elapsed = time.Since(start)
		if err != nil || string(buf[:n]) != "revoked-v6-ok-v4" {
			t.Fatalf("guest read cidr-revoke = %q err=%v, want revoked-v6-ok-v4", string(buf[:n]), err)
		}
		if elapsed > 1500*time.Millisecond {
			t.Fatalf("expected immediate cancellation of revoked IPv6 candidate, took %v", elapsed)
		}
		select {
		case <-ipv6Cancelled:
		case <-time.After(1 * time.Second):
			t.Fatal("revoked IPv6 candidate was not cancelled")
		}
	})

	t.Run("guest_forward_records_allowed_event_and_skips_internal_smb", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer ln.Close()
		go func() {
			for {
				c, aerr := ln.Accept()
				if aerr != nil {
					return
				}
				go func(cc net.Conn) {
					defer cc.Close()
					_, _ = cc.Write([]byte("pong"))
				}(c)
			}
		}()
		hostPort := uint16(ln.Addr().(*net.TCPAddr).Port)

		eng, err := StartEngine(Config{
			ControlListen: "tcp:127.0.0.1:0",
			ControlToken:  "r50-fwd-audit-token",
			Policy:        PolicyConfig{DefaultEgress: "deny"},
			GuestForwards: []GuestForward{
				{GuestIP: DefaultSMBIP, GuestPort: DefaultSMBPort, HostAddr: "127.0.0.1", HostPort: hostPort, Internal: true},
				{GuestIP: "10.0.2.101", GuestPort: 8085, HostAddr: "127.0.0.1", HostPort: hostPort},
			},
		}, EngineOptions{SkipQemuLink: true})
		if err != nil {
			t.Fatalf("StartEngine: %v", err)
		}
		defer eng.Close()

		gs, cancel := buildMockGuestStack(t, eng.ChEP)
		defer cancel()

		dialAndRead := func(ip [4]byte, port uint16) {
			t.Helper()
			c, derr := gonet.DialTCP(gs, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(ip), Port: port}, ipv4.ProtocolNumber)
			if derr != nil {
				t.Fatalf("DialTCP %v:%d: %v", ip, port, derr)
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(2 * time.Second))
			buf := make([]byte, 16)
			n, rerr := c.Read(buf)
			if rerr != nil || string(buf[:n]) != "pong" {
				t.Fatalf("read %v:%d = %q err=%v", ip, port, string(buf[:n]), rerr)
			}
		}

		dialAndRead([4]byte{10, 0, 2, 100}, DefaultSMBPort)
		dialAndRead([4]byte{10, 0, 2, 101}, 8085)

		events := eng.Policy.Events()
		foundUserFwd := false
		for _, ev := range events {
			if ev.Target == DefaultSMBIP && ev.Port == DefaultSMBPort && ev.Allowed {
				t.Fatalf("internal SMB guest forward should not emit allowed audit event: %+v", ev)
			}
			if ev.Direction == "egress" && ev.Protocol == "tcp" && ev.Target == "10.0.2.101" &&
				ev.Port == 8085 && ev.Allowed && ev.Reason == "guest forward allowed" {
				foundUserFwd = true
			}
		}
		if !foundUserFwd {
			t.Fatalf("expected allowed audit event for user guest forward 10.0.2.101:8085, got %+v", events)
		}
	})
}

func TestRound51Hardening(t *testing.T) {
	t.Run("single_candidate_concurrent_policy_revoke_never_returns_nil_err_or_panics", func(t *testing.T) {
		// Regression test: when the only TCP dial candidate finishes its handshake
		// after PolicyEngine.Update denies it (before RevokeDisallowed cancels ctx),
		// dialDomainSafe must return a non-nil error rather than (nil, nil), and
		// HandleTCP must never panic on defer upstream.Close().
		pe, err := NewPolicyEngine(PolicyConfig{
			DefaultEgress: "deny",
			BlockPrivate:  boolPtr(true),
			Egress: []EgressRule{
				{Action: "allow", Domains: []string{"api.example.com"}, Ports: []int{443}},
			},
		})
		if err != nil {
			t.Fatalf("NewPolicyEngine: %v", err)
		}

		onlyIP := netip.MustParseAddr("93.184.216.34")
		var dialCount atomic.Int32
		var peerClosed atomic.Bool
		eg := NewEgressHandler(
			pe,
			NewFakeIPPool(),
			&stubResolver{records: map[string][]net.IP{
				"api.example.com": {net.IP(onlyIP.AsSlice())},
			}},
			nil,
			EgressOptions{
				DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
					dialCount.Add(1)
					// Apply a CIDR deny right before returning a live connection,
					// simulating the window between PolicyEngine.Update and RevokeDisallowed.
					if uerr := pe.Update(PolicyConfig{
						DefaultEgress: "deny",
						BlockPrivate:  boolPtr(true),
						Egress: []EgressRule{
							{Action: "deny", CIDRs: []string{"93.184.216.34/32"}, Ports: []int{443}},
							{Action: "allow", Domains: []string{"api.example.com"}, Ports: []int{443}},
						},
					}); uerr != nil {
						t.Errorf("PolicyEngine.Update: %v", uerr)
					}
					c1, c2 := net.Pipe()
					go func() {
						_, _ = io.Copy(io.Discard, c2)
						peerClosed.Store(true)
						_ = c2.Close()
					}()
					return c1, nil
				},
			},
		)
		eg.upstreamDialTimeout = 2 * time.Second

		flow := &activeFlow{proto: "tcp", dstPort: 443, domain: "api.example.com", inspected: true, l7Host: "api.example.com"}
		conn, ip, reason, derr := eg.dialDomainSafe(context.Background(), flow, "tcp", "api.example.com", 443, true, "api.example.com")
		if conn != nil {
			_ = conn.Close()
			t.Fatalf("expected nil conn after concurrent candidate revocation, got ip=%s", ip)
		}
		if dialCount.Load() != 1 {
			t.Fatalf("expected DialContext to be invoked once, got %d", dialCount.Load())
		}
		if derr == nil {
			t.Fatalf("dialDomainSafe returned conn=nil with err=nil (reason=%q), which would panic callers", reason)
		}
		deadline := time.Now().Add(time.Second)
		for !peerClosed.Load() && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if !peerClosed.Load() {
			t.Fatalf("expected revoked candidate connection to be closed")
		}

		// End-to-end guest TCP path through StartEngine must also cleanly reject
		// without panicking at defer upstream.Close().
		var eng *Engine
		eng, err = StartEngine(Config{
			ControlListen: "tcp:127.0.0.1:0",
			ControlToken:  "r51-nil-conn-token",
			Policy: PolicyConfig{
				DefaultEgress: "deny",
				BlockPrivate:  boolPtr(true),
				Egress: []EgressRule{
					{Action: "allow", Domains: []string{"solo.example.com"}, Ports: []int{80}},
				},
			},
		}, EngineOptions{
			SkipQemuLink: true,
			Resolver: &stubResolver{records: map[string][]net.IP{
				"solo.example.com": {net.IP(onlyIP.AsSlice())},
			}},
			DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				_ = eng.Policy.Update(PolicyConfig{
					DefaultEgress: "deny",
					BlockPrivate:  boolPtr(true),
					Egress: []EgressRule{
						{Action: "deny", CIDRs: []string{"93.184.216.34/32"}, Ports: []int{80}},
						{Action: "allow", Domains: []string{"solo.example.com"}, Ports: []int{80}},
					},
				})
				c1, c2 := net.Pipe()
				go func() {
					_, _ = io.Copy(io.Discard, c2)
					_ = c2.Close()
				}()
				return c1, nil
			},
		})
		if err != nil {
			t.Fatalf("StartEngine: %v", err)
		}
		defer eng.Close()
		eng.Egress.upstreamDialTimeout = 2 * time.Second

		fakeIP, err := eng.FakeIPs.Allocate("solo.example.com")
		if err != nil {
			t.Fatalf("Allocate fake IP: %v", err)
		}
		gs, cancel := buildMockGuestStack(t, eng.ChEP)
		defer cancel()

		gc, gerr := gonet.DialTCP(gs, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(fakeIP.As4()), Port: 80}, ipv4.ProtocolNumber)
		if gerr != nil {
			t.Fatalf("guest DialTCP: %v", gerr)
		}
		defer gc.Close()
		_ = gc.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = gc.Write([]byte("GET / HTTP/1.1\r\nHost: solo.example.com\r\n\r\n"))
		buf := make([]byte, 64)
		n, rerr := gc.Read(buf)
		if rerr == nil || n > 0 {
			t.Fatalf("expected guest read to fail cleanly after concurrent deny, got n=%d data=%q err=%v", n, string(buf[:n]), rerr)
		}
	})

	t.Run("commit_dial_ip_revoked_flow_returns_revoked_true", func(t *testing.T) {
		pe, err := NewPolicyEngine(PolicyConfig{
			DefaultEgress: "allow",
			BlockPrivate:  boolPtr(true),
		})
		if err != nil {
			t.Fatalf("NewPolicyEngine: %v", err)
		}
		candIP := netip.MustParseAddr("93.184.216.34")
		flow := &activeFlow{proto: "tcp", dstPort: 443, domain: "rev.example.com", inspected: true, l7Host: "rev.example.com"}

		var dialCount atomic.Int32
		var peerClosed atomic.Bool
		eg := NewEgressHandler(pe, NewFakeIPPool(), nil, nil, EgressOptions{
			DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				dialCount.Add(1)
				// Simulate closeFlow marking flow.revoked = true before ctx cancel fires.
				flow.mu.Lock()
				flow.revoked = true
				flow.mu.Unlock()
				c1, c2 := net.Pipe()
				go func() {
					_, _ = io.Copy(io.Discard, c2)
					peerClosed.Store(true)
					_ = c2.Close()
				}()
				return c1, nil
			},
		})
		eg.upstreamDialTimeout = 2 * time.Second

		attemptCtx, cancelAttempt := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancelAttempt()
		conn, _, _, attempted, revoked, derr := eg.dialCandidatesTCP(
			context.Background(),
			attemptCtx,
			flow,
			[]dialCandidate{{ip: candIP}},
			443,
			func(cand dialCandidate) (string, bool) { return "allowed", true },
		)
		if conn != nil {
			_ = conn.Close()
			t.Fatalf("expected nil conn when flow was already marked revoked")
		}
		if dialCount.Load() != 1 {
			t.Fatalf("expected DialContext to be invoked once, got %d", dialCount.Load())
		}
		if !attempted || !revoked || derr == nil {
			t.Fatalf("expected attempted=true revoked=true err!=nil, got attempted=%v revoked=%v err=%v", attempted, revoked, derr)
		}
		deadline := time.Now().Add(time.Second)
		for !peerClosed.Load() && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if !peerClosed.Load() {
			t.Fatalf("expected winning connection to be closed when commitDialIP fails")
		}
	})

	t.Run("concurrent_ctx_cancel_always_reports_revoked_over_attempt_ctx", func(t *testing.T) {
		pe, err := NewPolicyEngine(PolicyConfig{DefaultEgress: "allow", BlockPrivate: boolPtr(true)})
		if err != nil {
			t.Fatalf("NewPolicyEngine: %v", err)
		}
		candIP := netip.MustParseAddr("93.184.216.34")

		for iter := range 100 {
			ctx, cancelCtx := context.WithCancel(context.Background())
			attemptCtx, cancelAttempt := context.WithTimeout(ctx, 5*time.Second)
			eg := NewEgressHandler(pe, NewFakeIPPool(), nil, nil, EgressOptions{
				DialContext: func(dCtx context.Context, network, address string) (net.Conn, error) {
					cancelCtx()
					<-dCtx.Done()
					return nil, dCtx.Err()
				},
			})
			eg.upstreamDialTimeout = 5 * time.Second
			conn, _, _, _, revoked, derr := eg.dialCandidatesTCP(
				ctx,
				attemptCtx,
				nil,
				[]dialCandidate{{ip: candIP}},
				443,
				func(cand dialCandidate) (string, bool) { return "allowed", true },
			)
			cancelAttempt()
			cancelCtx()
			if conn != nil {
				_ = conn.Close()
				t.Fatalf("iter %d: unexpected conn", iter)
			}
			if !revoked || !errors.Is(derr, context.Canceled) {
				t.Fatalf("iter %d: expected revoked=true err=context.Canceled, got revoked=%v err=%v", iter, revoked, derr)
			}
		}
	})
}

func TestRound52Hardening(t *testing.T) {
	t.Run("mid_launch_single_ip_deny_continues_to_allowed_candidate_and_preserves_inflight", func(t *testing.T) {
		// Regression test: if a policy update between authorize(cand) and
		// isFlowCandidateIPAllowed(flow, cand.ip) denies only cand's IP while
		// the domain and other candidate IPs remain allowed, dialCandidatesTCP
		// must skip only that candidate without aborting already-running dials
		// or queued permitted candidates.
		ip0 := netip.MustParseAddr("93.184.216.10")
		ip1 := netip.MustParseAddr("93.184.216.11")
		ip2 := netip.MustParseAddr("93.184.216.12")

		pe, err := NewPolicyEngine(PolicyConfig{
			DefaultEgress: "deny",
			BlockPrivate:  boolPtr(true),
			Egress: []EgressRule{
				{Action: "allow", Domains: []string{"multi.example.com"}, Ports: []int{443}},
			},
		})
		if err != nil {
			t.Fatalf("NewPolicyEngine: %v", err)
		}

		ip0Started := make(chan struct{}, 1)
		ip0Release := make(chan struct{})
		var dialedIP1 atomic.Bool
		var dialedIP2 atomic.Bool

		eg := NewEgressHandler(pe, NewFakeIPPool(), nil, nil, EgressOptions{
			DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				host, _, _ := net.SplitHostPort(address)
				switch host {
				case ip0.String():
					select {
					case ip0Started <- struct{}{}:
					default:
					}
					select {
					case <-ip0Release:
						return nil, errors.New("ip0 failed after ip2 launched")
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				case ip1.String():
					dialedIP1.Store(true)
					return nil, errors.New("ip1 should not have been dialed")
				case ip2.String():
					dialedIP2.Store(true)
					c1, c2 := net.Pipe()
					go func() {
						_, _ = io.Copy(io.Discard, c2)
						_ = c2.Close()
					}()
					return c1, nil
				default:
					return nil, fmt.Errorf("unexpected host %s", host)
				}
			},
		})
		eg.upstreamDialTimeout = 3 * time.Second
		eg.happyEyeballsDelay = 20 * time.Millisecond

		flow := &activeFlow{
			proto:     "tcp",
			dstPort:   443,
			domain:    "multi.example.com",
			inspected: true,
			l7Host:    "multi.example.com",
		}
		attemptCtx, cancelAttempt := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancelAttempt()

		conn, chosenIP, _, attempted, revoked, derr := eg.dialCandidatesTCP(
			context.Background(),
			attemptCtx,
			flow,
			[]dialCandidate{{ip: ip0}, {ip: ip1}, {ip: ip2}},
			443,
			func(cand dialCandidate) (string, bool) {
				if cand.ip == ip1 {
					// Wait until ip0 is definitely in flight, then deny ONLY ip1
					// right before returning ok=true so launchNext hits the
					// !isFlowCandidateIPAllowed check for ip1 while ip0 is active
					// and ip2 is still queued.
					<-ip0Started
					if uerr := pe.Update(PolicyConfig{
						DefaultEgress: "deny",
						BlockPrivate:  boolPtr(true),
						Egress: []EgressRule{
							{Action: "deny", CIDRs: []string{"93.184.216.11/32"}, Ports: []int{443}},
							{Action: "allow", Domains: []string{"multi.example.com"}, Ports: []int{443}},
						},
					}); uerr != nil {
						t.Errorf("PolicyEngine.Update: %v", uerr)
					}
					return "allowed", true
				}
				dec := pe.EvaluateDomainAndIP("multi.example.com", cand.ip, "tcp", 443)
				return dec.Reason, dec.Allowed
			},
		)
		close(ip0Release)
		if conn != nil {
			defer conn.Close()
		}
		if derr != nil || revoked || !attempted || conn == nil {
			t.Fatalf("expected fallback to ip2 without revoking race, got conn=%v ip=%s attempted=%v revoked=%v err=%v", conn != nil, chosenIP, attempted, revoked, derr)
		}
		if chosenIP != ip2 {
			t.Fatalf("expected chosenIP=%s, got %s", ip2, chosenIP)
		}
		if dialedIP1.Load() {
			t.Fatalf("denied candidate ip1 must not be dialed")
		}
		if !dialedIP2.Load() {
			t.Fatalf("expected queued permitted candidate ip2 to be dialed")
		}
	})
}
