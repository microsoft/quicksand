package netstack

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"net"
	"testing"
	"time"
)

func captureClientHello(t *testing.T, cfg *tls.Config) []byte {
	t.Helper()
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	go func() {
		tc := tls.Client(clientConn, cfg)
		_ = tc.Handshake()
	}()

	buf := make([]byte, 16*1024)
	_ = serverConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := serverConn.Read(buf)
	if err != nil {
		t.Fatalf("read ClientHello: %v", err)
	}
	return buf[:n]
}

// buildTestECHConfigList constructs a minimal RFC 9849 ECHConfigList for
// crypto/tls.Client so stdlib itself generates a real TLS 1.3 ECH ClientHello.
func buildTestECHConfigList(t *testing.T, publicName string) []byte {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate X25519 key: %v", err)
	}
	pub := key.PublicKey().Bytes()

	var contents bytes.Buffer
	contents.WriteByte(0x42)                                      // config_id
	_ = binary.Write(&contents, binary.BigEndian, uint16(0x0020)) // KEM: DHKEM(X25519, HKDF-SHA256)
	_ = binary.Write(&contents, binary.BigEndian, uint16(len(pub)))
	contents.Write(pub)
	_ = binary.Write(&contents, binary.BigEndian, uint16(4))      // cipher_suites length
	_ = binary.Write(&contents, binary.BigEndian, uint16(0x0001)) // KDF: HKDF-SHA256
	_ = binary.Write(&contents, binary.BigEndian, uint16(0x0001)) // AEAD: AES-128-GCM
	contents.WriteByte(64)                                        // maximum_name_length
	contents.WriteByte(byte(len(publicName)))
	contents.WriteString(publicName)
	_ = binary.Write(&contents, binary.BigEndian, uint16(0)) // extensions length

	var config bytes.Buffer
	_ = binary.Write(&config, binary.BigEndian, uint16(0xfe0d)) // ECHConfig version
	_ = binary.Write(&config, binary.BigEndian, uint16(contents.Len()))
	config.Write(contents.Bytes())

	var list bytes.Buffer
	_ = binary.Write(&list, binary.BigEndian, uint16(config.Len()))
	list.Write(config.Bytes())
	return list.Bytes()
}

func TestPeekTLSClientHelloExtractsSNI(t *testing.T) {
	c, s := net.Pipe()
	defer c.Close()
	defer s.Close()

	go func() {
		_ = tls.Client(c, &tls.Config{
			ServerName:         "api.Example.COM",
			InsecureSkipVerify: true,
		}).Handshake()
	}()

	raw, sni, err := PeekTLSClientHello(s, maxInspectBytes, inspectReadTimeout)
	if err != nil {
		t.Fatalf("PeekTLSClientHello: %v", err)
	}
	if sni != "api.example.com" {
		t.Fatalf("got SNI %q, want %q", sni, "api.example.com")
	}
	if len(raw) == 0 || raw[0] != 0x16 {
		t.Fatalf("expected recorded TLS ClientHello bytes, got len=%d", len(raw))
	}
}

func TestPeekTLSClientHelloFragmentedRecordsAndReads(t *testing.T) {
	raw := captureClientHello(t, &tls.Config{
		ServerName:         "fragmented.Example.ORG",
		InsecureSkipVerify: true,
	})
	if len(raw) < 5 || raw[0] != 0x16 {
		t.Fatalf("unexpected TLS record header")
	}
	recVer := raw[1:3]
	handshakePayload := raw[5:]

	var multiRec bytes.Buffer
	for off := 0; off < len(handshakePayload); off += 17 {
		end := min(off+17, len(handshakePayload))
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
			end := min(off+7, len(wire))
			_, _ = c.Write(wire[off:end])
		}
	}()

	buf, sni, err := PeekTLSClientHello(s, maxInspectBytes, inspectReadTimeout)
	if err != nil {
		t.Fatalf("PeekTLSClientHello fragmented: %v", err)
	}
	if sni != "fragmented.example.org" {
		t.Fatalf("got SNI %q, want fragmented.example.org", sni)
	}
	if !bytes.Equal(buf, wire) {
		t.Fatalf("buffered bytes (%d) did not match original wire bytes (%d)", len(buf), len(wire))
	}
}

func TestPeekTLSClientHelloRejectsMissingSNIAndNonTLS(t *testing.T) {
	noSNI := captureClientHello(t, &tls.Config{InsecureSkipVerify: true})
	c, s := net.Pipe()
	go func() {
		_, _ = c.Write(noSNI)
		_ = c.Close()
	}()
	if _, _, err := PeekTLSClientHello(s, maxInspectBytes, inspectReadTimeout); err == nil {
		t.Fatal("expected ClientHello without SNI to fail closed")
	}
	_ = s.Close()

	c2, s2 := net.Pipe()
	go func() {
		_, _ = c2.Write([]byte("SSH-2.0-OpenSSH_9.0\r\n"))
		_ = c2.Close()
	}()
	if _, _, err := PeekTLSClientHello(s2, maxInspectBytes, inspectReadTimeout); err == nil {
		t.Fatal("expected non-TLS bytes to fail closed")
	}
	_ = s2.Close()
}

func TestPeekTLSClientHelloRejectsECH(t *testing.T) {
	echList := buildTestECHConfigList(t, "public.example")
	c, s := net.Pipe()
	defer c.Close()
	defer s.Close()

	go func() {
		_ = tls.Client(c, &tls.Config{
			ServerName:                     "secret.example",
			EncryptedClientHelloConfigList: echList,
			InsecureSkipVerify:             true,
		}).Handshake()
	}()

	_, _, err := PeekTLSClientHello(s, maxInspectBytes, inspectReadTimeout)
	if !errors.Is(err, errTLSClientHelloECH) {
		t.Fatalf("PeekTLSClientHello ECH err = %v, want %v", err, errTLSClientHelloECH)
	}
}

func TestNormalizeWireHostnameStrictValidation(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want string
	}{
		{"Api.Example.COM", "api.example.com"},
		{"_dmarc.example.com", "_dmarc.example.com"},
		{"foo_bar.example.com", "foo_bar.example.com"},
	} {
		got, err := normalizeWireHostname(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("normalizeWireHostname(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}

	for _, bad := range []string{
		"",
		" good.example",
		"good.example ",
		"good.example.",
		".good.example",
		"good..example",
		"\u212A.example",
		"-bad.example",
		"bad-.example",
		"good.example\x00",
		"good\texample.com",
		"127.0.0.1",
		"::1",
	} {
		if got, err := normalizeWireHostname(bad); err == nil {
			t.Errorf("normalizeWireHostname(%q) succeeded with %q; expected rejection", bad, got)
		}
	}
}

func TestParseAuthorityHost(t *testing.T) {
	for _, tc := range []struct {
		raw      string
		wantHost string
		wantPort string
	}{
		{"Example.COM", "example.com", ""},
		{"Api.Example.COM:8080", "api.example.com", "8080"},
		{"_svc.example.com:80", "_svc.example.com", "80"},
	} {
		host, port, err := parseAuthorityHost(tc.raw)
		if err != nil {
			t.Errorf("parseAuthorityHost(%q) error: %v", tc.raw, err)
			continue
		}
		if host != tc.wantHost || port != tc.wantPort {
			t.Errorf("parseAuthorityHost(%q) = (%q, %q), want (%q, %q)", tc.raw, host, port, tc.wantHost, tc.wantPort)
		}
	}

	for _, bad := range []string{
		"",
		"bücher.example",
		"\u212a.example",
		"a..b.example",
		"-bad.example",
		"good.example:notaport",
		"good.example:0",
		"good.example:99999",
		"good.example ",
		" good.example",
		"[::1]:80",
		"127.0.0.1:80",
	} {
		if host, port, err := parseAuthorityHost(bad); err == nil {
			t.Errorf("parseAuthorityHost(%q) = (%q, %q), want error", bad, host, port)
		}
	}
}
