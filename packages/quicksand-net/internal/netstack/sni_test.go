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
		{"CONNECT rejected in inspected HTTP mode", "CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\n\r\n"},
		{"missing Host", "GET / HTTP/1.1\r\nUser-Agent: test\r\n\r\n"},
		{"duplicate Host", "GET / HTTP/1.1\r\nHost: a.example\r\nHost: b.example\r\n\r\n"},
		{"non-ASCII UTF-8 Host", "GET / HTTP/1.1\r\nHost: bücher.example\r\n\r\n"},
		{"non-ASCII eszett Host", "GET / HTTP/1.1\r\nHost: faß.example\r\n\r\n"},
		{"invalid hostname empty label", "GET / HTTP/1.1\r\nHost: a..b.example\r\n\r\n"},
		{"invalid hostname leading hyphen", "GET / HTTP/1.1\r\nHost: -bad.example\r\n\r\n"},
		{"mismatched absolute-form", "GET http://evil.example/ HTTP/1.1\r\nHost: allowed.example\r\n\r\n"},
		{"mismatched CONNECT", "CONNECT evil.example:443 HTTP/1.1\r\nHost: allowed.example:443\r\n\r\n"},
		{"bare LF smuggling", "GET / HTTP/1.1\nHost: allowed.example\r\n\r\n"},
		{"obsolete line folding", "GET / HTTP/1.1\r\nHost: allowed.example\r\n\tevil.example\r\n\r\n"},
		{"bad HTTP version", "GET / HTTP/2.0\r\nHost: allowed.example\r\n\r\n"},
		{"HTTP/1.0 with Transfer-Encoding", "POST / HTTP/1.0\r\nHost: allowed.example\r\nTransfer-Encoding: chunked\r\n\r\n"},
		{"Transfer-Encoding plus Content-Length", "POST / HTTP/1.1\r\nHost: allowed.example\r\nTransfer-Encoding: chunked\r\nContent-Length: 48\r\n\r\n"},
		{"HTTP/1.0 TE plus CL smuggling", "POST / HTTP/1.0\r\nHost: allowed.example\r\nExpect: 100-continue\r\nConnection: keep-alive\r\nTransfer-Encoding: chunked\r\nContent-Length: 48\r\n\r\n"},
		{"duplicate Content-Length", "POST / HTTP/1.1\r\nHost: allowed.example\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n"},
		{"non-chunked Transfer-Encoding", "POST / HTTP/1.1\r\nHost: allowed.example\r\nTransfer-Encoding: gzip, chunked\r\n\r\n"},
		{"non-numeric Content-Length", "POST / HTTP/1.1\r\nHost: allowed.example\r\nContent-Length: +5\r\n\r\n"},
	}
	for _, tc := range invalid {
		if host, ok := ExtractHTTPHost([]byte(tc.req)); ok {
			t.Errorf("%s: expected rejection, got (%q, true)", tc.name, host)
		}
	}
}

func TestReadTLSClientHelloRejectsECH(t *testing.T) {
	// Build a minimal valid ClientHello carrying BOTH outer server_name ("allowed.example")
	// and an Encrypted ClientHello extension (0xfe0d). Must fail closed.
	outerName := "allowed.example"
	var sniExt bytes.Buffer
	listLen := 1 + 2 + len(outerName)
	_ = binary.Write(&sniExt, binary.BigEndian, uint16(listLen))
	sniExt.WriteByte(0x00) // host_name
	_ = binary.Write(&sniExt, binary.BigEndian, uint16(len(outerName)))
	sniExt.WriteString(outerName)

	var exts bytes.Buffer
	// Extension 0x0000: server_name
	_ = binary.Write(&exts, binary.BigEndian, uint16(0x0000))
	_ = binary.Write(&exts, binary.BigEndian, uint16(sniExt.Len()))
	exts.Write(sniExt.Bytes())
	// Extension 0xfe0d: encrypted_client_hello (dummy payload)
	echPayload := []byte{0x00, 0x01, 0x02, 0x03, 0x04}
	_ = binary.Write(&exts, binary.BigEndian, uint16(tlsExtEncryptedClientHello))
	_ = binary.Write(&exts, binary.BigEndian, uint16(len(echPayload)))
	exts.Write(echPayload)

	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03})             // legacy_version TLS 1.2
	body.Write(make([]byte, 32))               // random
	body.WriteByte(0)                          // session_id len
	body.Write([]byte{0x00, 0x02, 0x13, 0x01}) // cipher_suites (TLS_AES_128_GCM_SHA256)
	body.Write([]byte{0x01, 0x00})             // compression_methods
	_ = binary.Write(&body, binary.BigEndian, uint16(exts.Len()))
	body.Write(exts.Bytes())

	var hs bytes.Buffer
	hs.WriteByte(0x01) // ClientHello
	hsLen := body.Len()
	hs.Write([]byte{byte(hsLen >> 16), byte(hsLen >> 8), byte(hsLen)})
	hs.Write(body.Bytes())

	var rec bytes.Buffer
	rec.Write([]byte{0x16, 0x03, 0x01})
	_ = binary.Write(&rec, binary.BigEndian, uint16(hs.Len()))
	rec.Write(hs.Bytes())

	if sni, ok := ExtractTLSSNI(rec.Bytes()); ok {
		t.Fatalf("expected ECH ClientHello to be rejected by ExtractTLSSNI, got %q", sni)
	}

	c, s := net.Pipe()
	go func() {
		_, _ = c.Write(rec.Bytes())
		_ = c.Close()
	}()
	_, _, err := ReadTLSClientHello(s, maxInspectBytes, inspectReadTimeout)
	_ = s.Close()
	if err == nil || err != errTLSClientHelloECH {
		t.Fatalf("ReadTLSClientHello ECH err = %v, want %v", err, errTLSClientHelloECH)
	}
}

func buildRawClientHelloRecord(exts []byte, extDeclaredLen int, trailingBody []byte) []byte {
	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03})             // legacy_version
	body.Write(make([]byte, 32))               // random
	body.WriteByte(0)                          // session_id
	body.Write([]byte{0x00, 0x02, 0x13, 0x01}) // cipher_suites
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

func TestTLSClientHelloStrictVectorsAndDuplicates(t *testing.T) {
	validSNI := buildSNIExt("good.example")

	// Sanity check: well-formed ClientHello succeeds.
	if sni, ok := ExtractTLSSNI(buildRawClientHelloRecord(validSNI, -1, nil)); !ok || sni != "good.example" {
		t.Fatalf("sanity ClientHello failed: sni=%q ok=%v", sni, ok)
	}

	// 1. Short extensions length leaving unconsumed trailing bytes in ClientHello body.
	if sni, ok := ExtractTLSSNI(buildRawClientHelloRecord(validSNI, len(validSNI), []byte{0xaa, 0xbb})); ok {
		t.Fatalf("expected trailing bytes after extensions to fail closed, got %q", sni)
	}

	// 2. Incomplete trailing 2-byte extension header inside extensions block.
	withIncompleteExtHdr := append(append([]byte(nil), validSNI...), 0xfe, 0x0d)
	if sni, ok := ExtractTLSSNI(buildRawClientHelloRecord(withIncompleteExtHdr, -1, nil)); ok {
		t.Fatalf("expected incomplete trailing extension header to fail closed, got %q", sni)
	}

	// 3. Short server_name_list length leaving unconsumed bytes inside SNI extension.
	var shortList bytes.Buffer
	host := "good.example"
	_ = binary.Write(&shortList, binary.BigEndian, uint16(1+2+len(host)))
	shortList.WriteByte(0x00)
	_ = binary.Write(&shortList, binary.BigEndian, uint16(len(host)))
	shortList.WriteString(host)
	shortList.Write([]byte{0x99}) // unconsumed trailing byte inside SNI ext
	var shortListExt bytes.Buffer
	_ = binary.Write(&shortListExt, binary.BigEndian, uint16(0x0000))
	_ = binary.Write(&shortListExt, binary.BigEndian, uint16(shortList.Len()))
	shortListExt.Write(shortList.Bytes())
	if sni, ok := ExtractTLSSNI(buildRawClientHelloRecord(shortListExt.Bytes(), -1, nil)); ok {
		t.Fatalf("expected short SNI list with trailing bytes to fail closed, got %q", sni)
	}

	// 4. Incomplete 2-byte trailing entry header inside server_name_list.
	var badEntryList bytes.Buffer
	_ = binary.Write(&badEntryList, binary.BigEndian, uint16(1+2+len(host)+2))
	badEntryList.WriteByte(0x00)
	_ = binary.Write(&badEntryList, binary.BigEndian, uint16(len(host)))
	badEntryList.WriteString(host)
	badEntryList.Write([]byte{0x00, 0x05}) // incomplete entry header
	var badEntryExt bytes.Buffer
	_ = binary.Write(&badEntryExt, binary.BigEndian, uint16(0x0000))
	_ = binary.Write(&badEntryExt, binary.BigEndian, uint16(badEntryList.Len()))
	badEntryExt.Write(badEntryList.Bytes())
	if sni, ok := ExtractTLSSNI(buildRawClientHelloRecord(badEntryExt.Bytes(), -1, nil)); ok {
		t.Fatalf("expected incomplete trailing SNI entry header to fail closed, got %q", sni)
	}

	// 5. Duplicate server_name (0x0000) extensions (even with identical hostnames).
	dupExt := append(append([]byte(nil), validSNI...), validSNI...)
	if sni, ok := ExtractTLSSNI(buildRawClientHelloRecord(dupExt, -1, nil)); ok {
		t.Fatalf("expected duplicate server_name extensions to fail closed, got %q", sni)
	}

	// 6. Duplicate host_name (0x00) entries within one SNI extension (even identical).
	var dupEntries bytes.Buffer
	entryLen := 1 + 2 + len(host)
	_ = binary.Write(&dupEntries, binary.BigEndian, uint16(2*entryLen))
	for i := 0; i < 2; i++ {
		dupEntries.WriteByte(0x00)
		_ = binary.Write(&dupEntries, binary.BigEndian, uint16(len(host)))
		dupEntries.WriteString(host)
	}
	var dupEntriesExt bytes.Buffer
	_ = binary.Write(&dupEntriesExt, binary.BigEndian, uint16(0x0000))
	_ = binary.Write(&dupEntriesExt, binary.BigEndian, uint16(dupEntries.Len()))
	dupEntriesExt.Write(dupEntries.Bytes())
	if sni, ok := ExtractTLSSNI(buildRawClientHelloRecord(dupEntriesExt.Bytes(), -1, nil)); ok {
		t.Fatalf("expected duplicate SNI host_name entries to fail closed, got %q", sni)
	}
}

func TestRound5StrictWireSNIAndUnderscoreHostnames(t *testing.T) {
	// Valid uppercase ASCII SNI is accepted and ASCII-lowercased.
	if sni, ok := ExtractTLSSNI(buildRawClientHelloRecord(buildSNIExt("Api.Example.COM"), -1, nil)); !ok || sni != "api.example.com" {
		t.Fatalf("expected valid ASCII SNI to normalize to api.example.com, got sni=%q ok=%v", sni, ok)
	}

	// Valid underscore labels in wire SNI and HTTP Host are accepted (Finding #11).
	for _, host := range []string{"_dmarc.example.com", "foo_bar.example.com"} {
		if sni, ok := ExtractTLSSNI(buildRawClientHelloRecord(buildSNIExt(host), -1, nil)); !ok || sni != host {
			t.Fatalf("expected underscore SNI %q to succeed, got sni=%q ok=%v", host, sni, ok)
		}
		gotHost, ok := ExtractHTTPHost([]byte("GET / HTTP/1.1\r\nHost: " + host + "\r\n\r\n"))
		if !ok || gotHost != host {
			t.Fatalf("expected underscore HTTP Host %q to succeed, got host=%q ok=%v", host, gotHost, ok)
		}
	}

	// Finding #7: Malformed wire SNI bytes MUST fail closed before normalization
	// (whitespace, trailing/leading dots, Unicode case-fold trap U+212A Kelvin sign,
	// leading/trailing hyphens, control bytes).
	malformedWireSNIs := []string{
		" good.example",
		"good.example ",
		"good.example.",
		".good.example",
		"good..example",
		"\u212A.example", // Kelvin sign U+212A folds to ASCII 'k' under strings.ToLower
		"good.\u212A.example",
		"-bad.example",
		"bad-.example",
		"-_bad.example",
		"bad_-.example",
		"good.example\x00",
		"good\texample.com",
	}
	for _, bad := range malformedWireSNIs {
		rec := buildRawClientHelloRecord(buildSNIExt(bad), -1, nil)
		if sni, ok := ExtractTLSSNI(rec); ok {
			t.Errorf("ExtractTLSSNI(%q) succeeded with %q; expected fail-closed rejection", bad, sni)
		}
		c, s := net.Pipe()
		go func(payload []byte) {
			_, _ = c.Write(payload)
			_ = c.Close()
		}(rec)
		_, sni, err := ReadTLSClientHello(s, maxInspectBytes, inspectReadTimeout)
		_ = s.Close()
		if err == nil {
			t.Errorf("ReadTLSClientHello(%q) succeeded with %q; expected error", bad, sni)
		}
	}
}

func TestRound6StrictHTTPAuthorityAndOWS(t *testing.T) {
	// RFC 9110 OWS (SP and HTAB) around Host value is accepted and canonicalized.
	for _, tc := range []struct {
		name     string
		req      string
		wantHost string
		wantAuth string
	}{
		{
			name:     "spaces and tabs around host and port",
			req:      "GET / HTTP/1.1\r\nHost: \t Api.Example.COM:8080 \t \r\n\r\n",
			wantHost: "api.example.com",
			wantAuth: "api.example.com:8080",
		},
		{
			name:     "leading tab only",
			req:      "GET / HTTP/1.1\r\nHost:\tGood.Example\r\n\r\n",
			wantHost: "good.example",
			wantAuth: "good.example",
		},
	} {
		host, auth, err := parseHTTPHeaderBlockAuthority([]byte(tc.req))
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", tc.name, err)
		}
		if host != tc.wantHost || auth != tc.wantAuth {
			t.Fatalf("%s: got (%q, %q), want (%q, %q)", tc.name, host, auth, tc.wantHost, tc.wantAuth)
		}
	}

	// Non-OWS whitespace (\v, \f, NBSP) and Unicode case-fold traps (Kelvin sign)
	// in Host or absolute-form request-target MUST fail closed.
	rejected := []struct {
		name string
		req  string
	}{
		{"vertical tab in Host", "GET / HTTP/1.1\r\nHost: \vgood.example\r\n\r\n"},
		{"form feed in Host", "GET / HTTP/1.1\r\nHost: good.example\f\r\n\r\n"},
		{"NBSP in Host", "GET / HTTP/1.1\r\nHost: \u00a0good.example\r\n\r\n"},
		{"Kelvin sign in Host", "GET / HTTP/1.1\r\nHost: \u212a.example\r\n\r\n"},
		{"Kelvin sign in absolute-form target", "GET http://\u212a.example/ HTTP/1.1\r\nHost: k.example\r\n\r\n"},
	}
	for _, tc := range rejected {
		if host, auth, err := parseHTTPHeaderBlockAuthority([]byte(tc.req)); err == nil {
			t.Errorf("%s: expected rejection, got (%q, %q)", tc.name, host, auth)
		}
	}
}
