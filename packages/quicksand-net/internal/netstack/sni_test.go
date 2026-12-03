package netstack

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func captureClientHello(t *testing.T, serverName string) []byte {
	t.Helper()
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	go func() {
		tc := tls.Client(clientConn, &tls.Config{
			ServerName:         serverName,
			InsecureSkipVerify: true,
		})
		_ = tc.Handshake()
	}()

	buf := make([]byte, 8192)
	_ = serverConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := serverConn.Read(buf)
	if err != nil {
		t.Fatalf("read ClientHello: %v", err)
	}
	return buf[:n]
}

func TestExtractTLSSNI(t *testing.T) {
	raw := captureClientHello(t, "api.Example.COM")

	sni, ok := ExtractTLSSNI(raw)
	if !ok {
		t.Fatal("expected SNI to be extracted")
	}
	if sni != "api.example.com" {
		t.Fatalf("got SNI %q, want %q", sni, "api.example.com")
	}
}

func TestReadTLSClientHelloFragmentedRecordsAndReads(t *testing.T) {
	raw := captureClientHello(t, "fragmented.Example.ORG")
	// Re-fragment the single TLS handshake record payload into 17-byte TLS records
	// AND send them in tiny 7-byte TCP chunks over net.Pipe.
	if len(raw) < 5 || raw[0] != 0x16 {
		t.Fatalf("unexpected TLS record header")
	}
	recVer := raw[1:3]
	handshakePayload := raw[5:]

	var multiRec bytes.Buffer
	for off := 0; off < len(handshakePayload); off += 17 {
		end := off + 17
		if end > len(handshakePayload) {
			end = len(handshakePayload)
		}
		chunk := handshakePayload[off:end]
		multiRec.WriteByte(0x16)
		multiRec.Write(recVer)
		var l [2]byte
		binary.BigEndian.PutUint16(l[:], uint16(len(chunk)))
		multiRec.Write(l[:])
		multiRec.Write(chunk)
	}
	wire := multiRec.Bytes()

	c, s := net.Pipe()
	defer c.Close()
	defer s.Close()

	go func() {
		for off := 0; off < len(wire); off += 7 {
			end := off + 7
			if end > len(wire) {
				end = len(wire)
			}
			_, _ = c.Write(wire[off:end])
		}
	}()

	buf, sni, err := ReadTLSClientHello(s, maxInspectBytes, inspectReadTimeout)
	if err != nil {
		t.Fatalf("ReadTLSClientHello fragmented: %v", err)
	}
	if sni != "fragmented.example.org" {
		t.Fatalf("got SNI %q, want fragmented.example.org", sni)
	}
	if !bytes.Equal(buf, wire) {
		t.Fatalf("buffered bytes (%d) did not match original wire bytes (%d)", len(buf), len(wire))
	}
}

func TestReadTLSClientHelloRejectsMissingSNIAndNonTLS(t *testing.T) {
	// ClientHello without ServerName (IP literal / empty SNI) must fail closed.
	noSNI := captureClientHello(t, "")
	c, s := net.Pipe()
	go func() {
		_, _ = c.Write(noSNI)
		_ = c.Close()
	}()
	if _, _, err := ReadTLSClientHello(s, maxInspectBytes, inspectReadTimeout); err == nil {
		t.Fatal("expected ClientHello without SNI to fail closed")
	}
	_ = s.Close()

	// Non-TLS bytes must fail closed.
	c2, s2 := net.Pipe()
	go func() {
		_, _ = c2.Write([]byte("SSH-2.0-OpenSSH_9.0\r\n"))
		_ = c2.Close()
	}()
	if _, _, err := ReadTLSClientHello(s2, maxInspectBytes, inspectReadTimeout); err == nil {
		t.Fatal("expected non-TLS bytes to fail closed")
	}
	_ = s2.Close()
}

func TestExtractHTTPHostStrict(t *testing.T) {
	valid := []struct {
		name string
		req  string
		want string
	}{
		{
			name: "standard HTTP/1.1",
			req:  "GET /index.html HTTP/1.1\r\nHost: Evil.Example.com:8080\r\nUser-Agent: curl\r\n\r\n",
			want: "evil.example.com",
		},
		{
			name: "absolute-form matching Host",
			req:  "GET http://api.example.com/v1 HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
			want: "api.example.com",
		},
		{
			name: "CONNECT matching Host",
			req:  "CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\n\r\n",
			want: "api.example.com",
		},
		{
			name: "HTTP/1.0 with Host",
			req:  "GET / HTTP/1.0\r\nHost: legacy.example.com\r\n\r\n",
			want: "legacy.example.com",
		},
	}
	for _, tc := range valid {
		host, ok := ExtractHTTPHost([]byte(tc.req))
		if !ok || host != tc.want {
			t.Errorf("%s: ExtractHTTPHost = (%q, %v), want (%q, true)", tc.name, host, ok, tc.want)
		}
	}

	invalid := []struct {
		name string
		req  string
	}{
		{"SSH banner", "SSH-2.0-OpenSSH_9.0\r\n\r\n"},
		{"HTTP/2 cleartext preface", "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"},
		{"missing Host", "GET / HTTP/1.1\r\nUser-Agent: test\r\n\r\n"},
		{"duplicate Host", "GET / HTTP/1.1\r\nHost: a.example\r\nHost: b.example\r\n\r\n"},
		{"mismatched absolute-form", "GET http://evil.example/ HTTP/1.1\r\nHost: allowed.example\r\n\r\n"},
		{"mismatched CONNECT", "CONNECT evil.example:443 HTTP/1.1\r\nHost: allowed.example:443\r\n\r\n"},
		{"bare LF smuggling", "GET / HTTP/1.1\nHost: allowed.example\r\n\r\n"},
		{"obsolete line folding", "GET / HTTP/1.1\r\nHost: allowed.example\r\n\tevil.example\r\n\r\n"},
		{"bad HTTP version", "GET / HTTP/2.0\r\nHost: allowed.example\r\n\r\n"},
	}
	for _, tc := range invalid {
		if host, ok := ExtractHTTPHost([]byte(tc.req)); ok {
			t.Errorf("%s: expected rejection, got (%q, true)", tc.name, host)
		}
	}
}

