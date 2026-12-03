package netstack

import (
	"crypto/tls"
	"net"
	"testing"
)

func TestExtractTLSSNI(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	go func() {
		tc := tls.Client(clientConn, &tls.Config{
			ServerName:         "api.Example.COM",
			InsecureSkipVerify: true,
		})
		_ = tc.Handshake()
	}()

	buf := make([]byte, 4096)
	n, err := serverConn.Read(buf)
	if err != nil {
		t.Fatalf("read ClientHello: %v", err)
	}

	sni, ok := ExtractTLSSNI(buf[:n])
	if !ok {
		t.Fatal("expected SNI to be extracted")
	}
	if sni != "api.example.com" {
		t.Fatalf("got SNI %q, want %q", sni, "api.example.com")
	}
}

func TestExtractHTTPHost(t *testing.T) {
	req := "GET /index.html HTTP/1.1\r\nHost: Evil.Example.com:8080\r\nUser-Agent: curl\r\n\r\n"
	host, ok := ExtractHTTPHost([]byte(req))
	if !ok || host != "evil.example.com" {
		t.Fatalf("got (%q, %v), want (%q, true)", host, ok, "evil.example.com")
	}

	if _, ok := ExtractHTTPHost([]byte("SSH-2.0-OpenSSH_9.0\r\n")); ok {
		t.Fatal("expected SSH banner not to parse as HTTP")
	}
}
