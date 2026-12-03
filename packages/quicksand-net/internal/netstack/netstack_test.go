package netstack

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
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
