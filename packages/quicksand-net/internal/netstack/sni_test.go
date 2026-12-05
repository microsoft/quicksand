package netstack

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"errors"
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

func buildRawClientHelloRecord(exts []byte, extDeclaredLen int, trailingBody []byte) []byte {
	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03})             // legacy_version TLS 1.2
	body.Write(make([]byte, 32))               // random
	body.WriteByte(0)                          // session_id
	body.Write([]byte{0x00, 0x02, 0x13, 0x01}) // cipher_suites (TLS_AES_128_GCM_SHA256)
	body.Write([]byte{0x01, 0x00})             // compression_methods
	if extDeclaredLen < 0 {
		extDeclaredLen = len(exts)
	}
	_ = binary.Write(&body, binary.BigEndian, uint16(extDeclaredLen))
	body.Write(exts)
	body.Write(trailingBody)

	var hs bytes.Buffer
	hs.WriteByte(0x01)
	hsLen := body.Len()
	hs.Write([]byte{byte(hsLen >> 16), byte(hsLen >> 8), byte(hsLen)})
	hs.Write(body.Bytes())

	var rec bytes.Buffer
	rec.Write([]byte{0x16, 0x03, 0x01})
	_ = binary.Write(&rec, binary.BigEndian, uint16(hs.Len()))
	rec.Write(hs.Bytes())
	return rec.Bytes()
}

func buildSNIExt(host string) []byte {
	var sni bytes.Buffer
	_ = binary.Write(&sni, binary.BigEndian, uint16(1+2+len(host)))
	sni.WriteByte(0x00)
	_ = binary.Write(&sni, binary.BigEndian, uint16(len(host)))
	sni.WriteString(host)
	var ext bytes.Buffer
	_ = binary.Write(&ext, binary.BigEndian, uint16(0x0000))
	_ = binary.Write(&ext, binary.BigEndian, uint16(sni.Len()))
	ext.Write(sni.Bytes())
	return ext.Bytes()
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

func TestPeekTLSClientHelloFragmentedRecordsAndReads(t *testing.T) {
	raw := captureClientHello(t, "fragmented.Example.ORG")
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
	noSNI := captureClientHello(t, "")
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
	var exts bytes.Buffer
	exts.Write(buildSNIExt("allowed.example"))
	echPayload := []byte{0x00, 0x01, 0x02, 0x03, 0x04}
	_ = binary.Write(&exts, binary.BigEndian, uint16(tlsExtEncryptedClientHello))
	_ = binary.Write(&exts, binary.BigEndian, uint16(len(echPayload)))
	exts.Write(echPayload)

	rec := buildRawClientHelloRecord(exts.Bytes(), -1, nil)
	if sni, ok := ExtractTLSSNI(rec); ok {
		t.Fatalf("expected ECH ClientHello to be rejected by ExtractTLSSNI, got %q", sni)
	}

	c, s := net.Pipe()
	go func() {
		_, _ = c.Write(rec)
		_ = c.Close()
	}()
	_, _, err := PeekTLSClientHello(s, maxInspectBytes, inspectReadTimeout)
	_ = s.Close()
	if !errors.Is(err, errTLSClientHelloECH) {
		t.Fatalf("PeekTLSClientHello ECH err = %v, want %v", err, errTLSClientHelloECH)
	}
}

func TestPeekTLSClientHelloStrictWireValidation(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want string
	}{
		{"Api.Example.COM", "api.example.com"},
		{"_dmarc.example.com", "_dmarc.example.com"},
		{"foo_bar.example.com", "foo_bar.example.com"},
	} {
		rec := buildRawClientHelloRecord(buildSNIExt(tc.in), -1, nil)
		sni, ok := ExtractTLSSNI(rec)
		if !ok || sni != tc.want {
			t.Errorf("ExtractTLSSNI(%q) = (%q, %v), want (%q, true)", tc.in, sni, ok, tc.want)
		}
	}

	for _, bad := range []string{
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
	} {
		rec := buildRawClientHelloRecord(buildSNIExt(bad), -1, nil)
		if sni, ok := ExtractTLSSNI(rec); ok {
			t.Errorf("ExtractTLSSNI(%q) succeeded with %q; expected rejection", bad, sni)
		}
	}

	validSNI := buildSNIExt("good.example")
	if sni, ok := ExtractTLSSNI(buildRawClientHelloRecord(validSNI, len(validSNI), []byte{0xaa, 0xbb})); ok {
		t.Errorf("expected trailing ClientHello bytes rejected, got %q", sni)
	}
	dupExt := append(append([]byte(nil), validSNI...), validSNI...)
	if sni, ok := ExtractTLSSNI(buildRawClientHelloRecord(dupExt, -1, nil)); ok {
		t.Errorf("expected duplicate SNI extension rejected, got %q", sni)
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
