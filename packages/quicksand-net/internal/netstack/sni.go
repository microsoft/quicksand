package netstack

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	// maxInspectBytes caps buffered TLS ClientHello / HTTP request headers during L7 inspection.
	// 16 KiB accommodates post-quantum TLS ClientHellos (e.g. X25519MLKEM768) and large HTTP headers.
	maxInspectBytes = 16 * 1024
	// maxTLSServerInspectBytes accommodates a full RFC 8446 16 KiB TLSPlaintext record
	// plus record header and optional middlebox compatibility ChangeCipherSpec.
	maxTLSServerInspectBytes = maxInspectBytes + 1024
	// inspectReadTimeout bounds how long we wait for a complete TLS ClientHello or HTTP headers.
	inspectReadTimeout = 5 * time.Second
)

// RFC 8446 §4.1.3 SHA-256("HelloRetryRequest") magic ServerHello.random value.
var tlsHelloRetryRequestRandom = [32]byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
	0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
	0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

// ExtractTLSSNI parses one or more TLS handshake records containing a ClientHello
// and returns the SNI hostname, if present. Supports ClientHellos fragmented across
// multiple TLS records per RFC 8446 §5.1.
func ExtractTLSSNI(data []byte) (string, bool) {
	var hsBuf []byte
	pos := 0
	for pos < len(data) {
		if len(data)-pos < 5 {
			break
		}
		if data[pos] != 0x16 || data[pos+1] != 0x03 {
			return "", false
		}
		recLen := int(binary.BigEndian.Uint16(data[pos+3 : pos+5]))
		if recLen == 0 || pos+5+recLen > len(data) {
			break
		}
		hsBuf = append(hsBuf, data[pos+5:pos+5+recLen]...)
		pos += 5 + recLen
		if len(hsBuf) >= 4 {
			if hsBuf[0] != 0x01 {
				return "", false
			}
			hsLen := int(hsBuf[1])<<16 | int(hsBuf[2])<<8 | int(hsBuf[3])
			if len(hsBuf) >= 4+hsLen {
				return extractSNIFromHandshake(hsBuf[:4+hsLen])
			}
		}
	}
	return "", false
}

const (
	tlsExtEarlyData            = 0x002a
	tlsExtEncryptedClientHello = 0xfe0d
)

var errTLSClientHelloECH = errors.New("TLS Encrypted ClientHello (ECH) rejected while inspect_sni is enabled")

func extractSNIFromHandshake(hsRecord []byte) (string, bool) {
	sni, _, err := extractClientHelloMeta(hsRecord)
	return sni, err == nil
}

func extractSNIFromHandshakeErr(hsRecord []byte) (string, error) {
	sni, _, err := extractClientHelloMeta(hsRecord)
	return sni, err
}

func extractClientHelloMeta(hsRecord []byte) (string, bool, error) {
	if len(hsRecord) < 4 || hsRecord[0] != 0x01 {
		return "", false, errors.New("not a TLS ClientHello")
	}
	hsLen := int(hsRecord[1])<<16 | int(hsRecord[2])<<8 | int(hsRecord[3])
	if len(hsRecord) != 4+hsLen {
		return "", false, errors.New("malformed TLS ClientHello length")
	}
	hs := hsRecord[4 : 4+hsLen]

	// ClientHello: legacy_version(2) + random(32)
	pos := 2 + 32
	if len(hs) < pos+1 {
		return "", false, errors.New("truncated TLS ClientHello header")
	}
	// session_id
	sessionIDLen := int(hs[pos])
	pos += 1 + sessionIDLen
	if len(hs) < pos+2 {
		return "", false, errors.New("truncated TLS ClientHello session_id")
	}
	// cipher_suites
	cipherLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	if cipherLen == 0 || cipherLen%2 != 0 {
		return "", false, errors.New("invalid TLS ClientHello cipher_suites length")
	}
	pos += 2 + cipherLen
	if len(hs) < pos+1 {
		return "", false, errors.New("truncated TLS ClientHello cipher_suites")
	}
	// compression_methods
	compLen := int(hs[pos])
	if compLen == 0 {
		return "", false, errors.New("invalid TLS ClientHello compression_methods length")
	}
	pos += 1 + compLen
	if len(hs) < pos+2 {
		return "", false, errors.New("truncated TLS ClientHello compression_methods")
	}
	// extensions: must consume the remainder of the ClientHello message exactly.
	extTotalLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2
	if pos+extTotalLen != len(hs) {
		return "", false, errors.New("malformed TLS ClientHello extensions length")
	}
	end := pos + extTotalLen

	var foundSNI string
	seenSNIExt := false
	hasEarlyData := false
	for pos < end {
		if end-pos < 4 {
			return "", false, errors.New("truncated TLS ClientHello extension header")
		}
		extType := binary.BigEndian.Uint16(hs[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(hs[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > end {
			return "", false, errors.New("truncated TLS ClientHello extension")
		}
		if extType == tlsExtEncryptedClientHello {
			// Encrypted ClientHello hides the effective inner server_name behind
			// an encrypted payload; fail closed when SNI inspection is enforced.
			return "", false, errTLSClientHelloECH
		}
		if extType == tlsExtEarlyData {
			// RFC 8446 §4.2.10 early_data (0-RTT) extension.
			hasEarlyData = true
		}
		if extType == 0x0000 { // server_name extension
			if seenSNIExt {
				return "", false, errors.New("duplicate TLS SNI extension")
			}
			seenSNIExt = true
			ext := hs[pos : pos+extLen]
			if len(ext) < 2 {
				return "", false, errors.New("malformed TLS SNI extension")
			}
			listLen := int(binary.BigEndian.Uint16(ext[0:2]))
			if listLen == 0 || 2+listLen != len(ext) {
				return "", false, errors.New("malformed TLS SNI list length")
			}
			p := 2
			listEnd := 2 + listLen
			seenHostName := false
			for p < listEnd {
				if listEnd-p < 3 {
					return "", false, errors.New("truncated TLS SNI entry header")
				}
				nameType := ext[p]
				nameLen := int(binary.BigEndian.Uint16(ext[p+1 : p+3]))
				p += 3
				if nameLen == 0 || p+nameLen > listEnd {
					return "", false, errors.New("truncated TLS SNI entry")
				}
				if nameType == 0x00 { // host_name
					if seenHostName {
						return "", false, errors.New("duplicate TLS SNI host_name entry")
					}
					seenHostName = true
					norm, err := parseWireSNIHostname(ext[p : p+nameLen])
					if err != nil {
						return "", false, err
					}
					foundSNI = norm
				}
				p += nameLen
			}
		}
		pos += extLen
	}
	if foundSNI == "" {
		return "", false, errors.New("TLS ClientHello missing valid SNI extension")
	}
	return foundSNI, hasEarlyData, nil
}

// ReadTLSClientHello reads from conn across TCP segments and TLS handshake records
// until a complete TLS ClientHello is buffered (bounded by maxBytes and timeout),
// then extracts its SNI hostname. Fails closed on non-TLS data, fragmentation
// exceeding limits, timeout, malformed records, or missing SNI.
func ReadTLSClientHello(conn net.Conn, maxBytes int, timeout time.Duration) ([]byte, string, error) {
	chRec, tail, sni, _, err := readTLSClientHelloSplit(conn, maxBytes, timeout, false, false)
	if len(tail) == 0 {
		return chRec, sni, err
	}
	full := make([]byte, 0, len(chRec)+len(tail))
	full = append(full, chRec...)
	full = append(full, tail...)
	return full, sni, err
}

func readTLSClientHelloSplit(
	conn net.Conn,
	maxBytes int,
	timeout time.Duration,
	allowLeadingCCS bool,
	allowEarlyData bool,
) (chRec []byte, tail []byte, sni string, hasEarlyData bool, err error) {
	deadline := time.Now().Add(timeout)
	_ = conn.SetReadDeadline(deadline)
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()

	raw := make([]byte, 0, 2048)
	var hsBuf []byte
	recOffset := 0
	consumedCCS := false
	skippedEarlyData := 0
	maxEarlyDataSkip := maxTLSServerInspectBytes

	readAtLeast := func(need int) error {
		if need > maxBytes {
			return fmt.Errorf("TLS ClientHello exceeds %d-byte inspection limit", maxBytes)
		}
		for len(raw) < need {
			tmp := make([]byte, min(4096, maxBytes-len(raw)))
			n, rerr := conn.Read(tmp)
			if n > 0 {
				raw = append(raw, tmp[:n]...)
			}
			if rerr != nil {
				if len(raw) >= need {
					return nil
				}
				return rerr
			}
		}
		return nil
	}

	for {
		if err := readAtLeast(recOffset + 5); err != nil {
			return raw, nil, "", false, fmt.Errorf("incomplete TLS record header: %w", err)
		}
		// RFC 8446 §D.4: after a HelloRetryRequest a TLS 1.3 client may emit a
		// single middlebox-compatibility ChangeCipherSpec record (0x14, 0x03 0x01..0x03,
		// len=1, payload=0x01) immediately before early data or ClientHello2.
		if allowLeadingCCS && !consumedCCS && len(hsBuf) == 0 && raw[recOffset] == 0x14 {
			if raw[recOffset+1] != 0x03 || raw[recOffset+2] < 0x01 || raw[recOffset+2] > 0x03 {
				return raw, nil, "", false, errors.New("malformed TLS ChangeCipherSpec version before ClientHello2")
			}
			ccsLen := int(binary.BigEndian.Uint16(raw[recOffset+3 : recOffset+5]))
			if ccsLen != 1 {
				return raw, nil, "", false, errors.New("malformed TLS ChangeCipherSpec length before ClientHello2")
			}
			if err := readAtLeast(recOffset + 6); err != nil {
				return raw, nil, "", false, fmt.Errorf("incomplete TLS ChangeCipherSpec record: %w", err)
			}
			if raw[recOffset+5] != 0x01 {
				return raw, nil, "", false, errors.New("invalid TLS ChangeCipherSpec payload before ClientHello2")
			}
			recOffset += 6
			consumedCCS = true
			continue
		}
		// RFC 8446 §4.2.10: when CH1 offered early_data (ext 42), a client may
		// send 0-RTT application_data (0x17) records before receiving HRR. The
		// server discards them after HRR, so skip and drop contiguous well-formed
		// 0x17 records within maxEarlyDataSkip before reading ClientHello2.
		if allowEarlyData && len(hsBuf) == 0 && raw[recOffset] == 0x17 {
			if raw[recOffset+1] != 0x03 || raw[recOffset+2] < 0x01 || raw[recOffset+2] > 0x03 {
				return raw, nil, "", false, errors.New("malformed TLS early_data record version before ClientHello2")
			}
			edLen := int(binary.BigEndian.Uint16(raw[recOffset+3 : recOffset+5]))
			if edLen == 0 || edLen > 16640 {
				return raw, nil, "", false, errors.New("invalid TLS early_data record length before ClientHello2")
			}
			recTotal := 5 + edLen
			if skippedEarlyData+recTotal > maxEarlyDataSkip {
				return raw, nil, "", false, fmt.Errorf("TLS 0-RTT early data before ClientHello2 exceeds %d-byte inspection limit", maxEarlyDataSkip)
			}
			avail := len(raw) - recOffset
			if avail >= recTotal {
				raw = append(raw[:recOffset], raw[recOffset+recTotal:]...)
			} else {
				raw = raw[:recOffset]
				if _, derr := io.CopyN(io.Discard, conn, int64(recTotal-avail)); derr != nil {
					return raw, nil, "", false, fmt.Errorf("incomplete TLS 0-RTT early_data record before ClientHello2: %w", derr)
				}
			}
			skippedEarlyData += recTotal
			continue
		}
		if raw[recOffset] != 0x16 || raw[recOffset+1] != 0x03 {
			return raw, nil, "", false, errors.New("expected TLS handshake record on port 443")
		}
		recLen := int(binary.BigEndian.Uint16(raw[recOffset+3 : recOffset+5]))
		if recLen == 0 {
			return raw, nil, "", false, errors.New("empty TLS handshake record")
		}
		if err := readAtLeast(recOffset + 5 + recLen); err != nil {
			return raw, nil, "", false, fmt.Errorf("incomplete TLS record payload: %w", err)
		}
		hsBuf = append(hsBuf, raw[recOffset+5:recOffset+5+recLen]...)
		recOffset += 5 + recLen

		if len(hsBuf) < 4 {
			continue
		}
		if hsBuf[0] != 0x01 {
			return raw, nil, "", false, errors.New("expected TLS ClientHello handshake message")
		}
		hsLen := int(hsBuf[1])<<16 | int(hsBuf[2])<<8 | int(hsBuf[3])
		if 4+hsLen > maxBytes {
			return raw, nil, "", false, fmt.Errorf("TLS ClientHello message (%d bytes) exceeds inspection limit", 4+hsLen)
		}
		if len(hsBuf) >= 4+hsLen {
			if len(hsBuf) > 4+hsLen {
				return raw, nil, "", false, errors.New("unexpected trailing handshake data in TLS ClientHello record")
			}
			sni, hasEarlyData, serr := extractClientHelloMeta(hsBuf[:4+hsLen])
			if serr != nil {
				return raw, nil, "", false, serr
			}
			return raw[:recOffset], raw[recOffset:], sni, hasEarlyData, nil
		}
	}
}

// readTLSServerFlightForHRR inspects the server's initial TLS response record(s)
// to detect a TLS 1.3 HelloRetryRequest (ServerHello whose random matches
// RFC 8446 §4.1.3 SHA-256("HelloRetryRequest")). Normal ServerHellos, alerts,
// and non-TLS replies return isHRR=false immediately once classified, preserving
// all already-read bytes in raw so the caller can splice them unchanged.
func readTLSServerFlightForHRR(
	conn net.Conn,
	maxBytes int,
	timeout time.Duration,
	allowLeadingCCS bool,
) (flight []byte, tail []byte, isHRR bool, err error) {
	if timeout > 0 {
		_ = conn.SetReadDeadline(time.Now().Add(timeout))
		defer func() { _ = conn.SetReadDeadline(time.Time{}) }()
	}

	raw := make([]byte, 0, 2048)
	var hsBuf []byte
	recOffset := 0
	consumedCCS := false

	readAtLeast := func(need int) error {
		if need > maxBytes {
			return fmt.Errorf("TLS ServerHello exceeds %d-byte inspection limit", maxBytes)
		}
		for len(raw) < need {
			tmp := make([]byte, min(4096, maxBytes-len(raw)))
			n, rerr := conn.Read(tmp)
			if n > 0 {
				raw = append(raw, tmp[:n]...)
			}
			if rerr != nil {
				if len(raw) >= need {
					return nil
				}
				return rerr
			}
		}
		return nil
	}

	for {
		if rerr := readAtLeast(recOffset + 5); rerr != nil {
			return raw, nil, false, rerr
		}
		if allowLeadingCCS && !consumedCCS && len(hsBuf) == 0 && raw[recOffset] == 0x14 {
			if raw[recOffset+1] == 0x03 && raw[recOffset+2] >= 0x01 && raw[recOffset+2] <= 0x03 &&
				binary.BigEndian.Uint16(raw[recOffset+3:recOffset+5]) == 1 {
				if rerr := readAtLeast(recOffset + 6); rerr != nil {
					return raw, nil, false, rerr
				}
				if raw[recOffset+5] == 0x01 {
					recOffset += 6
					consumedCCS = true
					continue
				}
			}
			return raw, nil, false, nil
		}
		if raw[recOffset] != 0x16 || raw[recOffset+1] != 0x03 {
			return raw, nil, false, nil
		}
		recLen := int(binary.BigEndian.Uint16(raw[recOffset+3 : recOffset+5]))
		if recLen == 0 {
			return raw, nil, false, nil
		}
		if rerr := readAtLeast(recOffset + 5 + recLen); rerr != nil {
			return raw, nil, false, rerr
		}
		hsBuf = append(hsBuf, raw[recOffset+5:recOffset+5+recLen]...)
		recOffset += 5 + recLen

		if len(hsBuf) < 4 {
			continue
		}
		if hsBuf[0] != 0x02 { // not ServerHello
			return raw, nil, false, nil
		}
		hsLen := int(hsBuf[1])<<16 | int(hsBuf[2])<<8 | int(hsBuf[3])
		if hsLen < 2+32 {
			return raw, nil, false, nil
		}
		if len(hsBuf) < 4+2+32 {
			continue
		}
		if !bytes.Equal(hsBuf[6:38], tlsHelloRetryRequestRandom[:]) {
			return raw, nil, false, nil
		}
		// Matched HRR magic random: finish buffering the full HRR handshake
		// message before forwarding it to the client.
		if 4+hsLen > maxBytes {
			return raw, nil, true, fmt.Errorf("TLS HelloRetryRequest (%d bytes) exceeds inspection limit", 4+hsLen)
		}
		if len(hsBuf) >= 4+hsLen {
			if len(hsBuf) > 4+hsLen {
				return raw, nil, true, errors.New("unexpected trailing handshake data in TLS HelloRetryRequest record")
			}
			// Include an immediately coalesced RFC 8446 §D.4 ChangeCipherSpec
			// record in the HRR flight, while keeping any further bytes in tail
			// so the post-CH2 server-flight inspection examines them.
			flightEnd := recOffset
			if len(raw) >= flightEnd+6 &&
				raw[flightEnd] == 0x14 &&
				raw[flightEnd+1] == 0x03 &&
				raw[flightEnd+2] >= 0x01 && raw[flightEnd+2] <= 0x03 &&
				binary.BigEndian.Uint16(raw[flightEnd+3:flightEnd+5]) == 1 &&
				raw[flightEnd+5] == 0x01 {
				flightEnd += 6
			}
			return raw[:flightEnd], raw[flightEnd:], true, nil
		}
	}
}

// ExtractHTTPHost strictly parses a complete HTTP/1.x request header block (terminated
// by \r\n\r\n) and returns the effective normalized authority hostname.
// Rejects HTTP/2 prior-knowledge ("PRI * HTTP/2.0"), invalid methods/versions,
// missing or duplicate Host headers, and conflicting absolute-form / CONNECT targets.
func ExtractHTTPHost(data []byte) (string, bool) {
	host, err := parseHTTPHeaderBlockHost(data)
	if err != nil {
		return "", false
	}
	return host, true
}

func isHTTPToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
		if !ok {
			return false
		}
	}
	return true
}

// parseWireSNIHostname validates raw TLS SNI host_name wire bytes strictly
// BEFORE ASCII lowercasing so whitespace, trailing dots, control bytes, or
// Unicode characters that fold to ASCII (e.g. Kelvin sign U+212A) fail closed
// instead of passing validation while the original wire bytes are forwarded.
func parseWireSNIHostname(raw []byte) (string, error) {
	if len(raw) == 0 || len(raw) > 253 {
		return "", errors.New("invalid TLS SNI hostname")
	}
	lower := make([]byte, len(raw))
	for i, b := range raw {
		switch {
		case b >= 'A' && b <= 'Z':
			lower[i] = b + ('a' - 'A')
		case (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '-' || b == '_' || b == '.':
			lower[i] = b
		default:
			return "", errors.New("invalid TLS SNI hostname")
		}
	}
	norm := string(lower)
	if !isValidASCIIHostname(norm) {
		return "", errors.New("invalid TLS SNI hostname")
	}
	return norm, nil
}

func isValidASCIIHostname(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
			if !ok {
				return false
			}
		}
	}
	return true
}

func asciiLower(s string) string {
	b := make([]byte, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		b[i] = c
	}
	return string(b)
}

// trimHTTPOWS trims only RFC 9110 optional whitespace (SP 0x20 and HTAB 0x09),
// matching Go's net/http header parser without silently stripping vertical tab,
// form feed, or Unicode whitespace characters (e.g. U+00A0, U+2003).
func trimHTTPOWS(s string) string {
	start := 0
	for start < len(s) && (s[start] == ' ' || s[start] == '\t') {
		start++
	}
	end := len(s)
	for end > start && (s[end-1] == ' ' || s[end-1] == '\t') {
		end--
	}
	return s[start:end]
}

// parseAuthorityHost validates an HTTP Host/authority value using strict RFC 9110
// OWS trimming and pure-ASCII byte validation (preventing Go's net/http from
// rewriting non-ASCII/whitespace bytes via PunycodeHostPort after inspection).
// Returns (normalizedHost, canonicalASCIIAuthority, error).
func parseAuthorityHost(raw string) (string, string, error) {
	val := trimHTTPOWS(raw)
	if val == "" {
		return "", "", errors.New("empty HTTP host")
	}
	// Reject non-ASCII bytes and any control/whitespace characters on the wire
	// (including \v, \f, U+00A0, U+2003, etc.) before parsing.
	for i := 0; i < len(val); i++ {
		if val[i] <= 0x20 || val[i] >= 0x7f {
			return "", "", fmt.Errorf("non-ASCII or invalid character in HTTP host %q", raw)
		}
	}
	if strings.ContainsAny(val, "/@\\") {
		return "", "", fmt.Errorf("invalid HTTP host %q", raw)
	}
	portStr := ""
	if h, p, err := net.SplitHostPort(val); err == nil {
		if p == "" {
			return "", "", fmt.Errorf("empty port in HTTP host %q", raw)
		}
		for i := 0; i < len(p); i++ {
			if p[i] < '0' || p[i] > '9' {
				return "", "", fmt.Errorf("invalid port in HTTP host %q", raw)
			}
		}
		pNum, perr := strconv.ParseUint(p, 10, 16)
		if perr != nil || pNum == 0 {
			return "", "", fmt.Errorf("invalid port in HTTP host %q", raw)
		}
		val = h
		portStr = strconv.FormatUint(pNum, 10)
	} else if strings.HasPrefix(val, "[") && strings.HasSuffix(val, "]") {
		val = strings.Trim(val, "[]")
	} else if strings.Contains(val, ":") {
		return "", "", fmt.Errorf("malformed HTTP host %q", raw)
	}
	if addr, err := netip.ParseAddr(val); err == nil {
		unmapped := addr.Unmap()
		host := unmapped.String()
		auth := host
		if portStr != "" {
			auth = net.JoinHostPort(host, portStr)
		} else if unmapped.Is6() {
			auth = "[" + host + "]"
		}
		return host, auth, nil
	}
	norm := strings.TrimSuffix(asciiLower(val), ".")
	if !isValidASCIIHostname(norm) {
		return "", "", fmt.Errorf("invalid HTTP hostname %q", raw)
	}
	auth := norm
	if portStr != "" {
		auth = norm + ":" + portStr
	}
	return norm, auth, nil
}

func normalizeAuthorityHost(raw string) (string, error) {
	host, _, err := parseAuthorityHost(raw)
	return host, err
}

func parseHTTPHeaderBlockHost(data []byte) (string, error) {
	host, _, err := parseHTTPHeaderBlockAuthority(data)
	return host, err
}

func parseHTTPHeaderBlockAuthority(data []byte) (string, string, error) {
	headerEnd := bytes.Index(data, []byte("\r\n\r\n"))
	if headerEnd < 0 {
		return "", "", errors.New("incomplete HTTP header block")
	}
	block := string(data[:headerEnd])
	lines := strings.Split(block, "\r\n")
	if len(lines) < 2 {
		return "", "", errors.New("HTTP request missing headers")
	}

	// Validate request line: METHOD SP request-target SP HTTP/1.x
	reqLine := lines[0]
	parts := strings.Split(reqLine, " ")
	if len(parts) != 3 {
		return "", "", errors.New("malformed HTTP request line")
	}
	method, target, version := parts[0], parts[1], parts[2]
	// Reject HTTP/2 prior-knowledge ("PRI") and CONNECT tunneling in inspected
	// HTTP mode — CONNECT transitions to an unframed bidirectional tunnel that
	// cannot be inspected per-request.
	if method == "PRI" || method == "CONNECT" || !isHTTPToken(method) {
		return "", "", fmt.Errorf("unsupported HTTP method %q", method)
	}
	if version != "HTTP/1.1" && version != "HTTP/1.0" {
		return "", "", fmt.Errorf("unsupported HTTP version %q", version)
	}
	if target == "" {
		return "", "", errors.New("empty HTTP request-target")
	}

	// Scan header lines for Host (must appear exactly once; no bare LF smuggling)
	// and fail closed on ambiguous Transfer-Encoding / Content-Length framing
	// (RFC 9112 §6.1 & §6.3) so inspector and upstream never disagree on message
	// boundaries.
	hostCount := 0
	var hostHeader string
	teCount := 0
	clCount := 0
	for _, line := range lines[1:] {
		if strings.ContainsRune(line, '\n') || strings.ContainsRune(line, '\r') {
			return "", "", errors.New("invalid CR/LF inside HTTP header line")
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			return "", "", errors.New("malformed HTTP header line")
		}
		name := line[:colon]
		if !isHTTPToken(name) {
			return "", "", fmt.Errorf("invalid HTTP header name %q", name)
		}
		// Trim only HTTP OWS (SP / HTAB) so non-ASCII whitespace or control
		// characters preserved by net/http.ReadRequest are never hidden.
		val := trimHTTPOWS(line[colon+1:])
		switch {
		case strings.EqualFold(name, "host"):
			hostCount++
			hostHeader = val
		case strings.EqualFold(name, "transfer-encoding"):
			teCount++
			if version == "HTTP/1.0" {
				return "", "", errors.New("Transfer-Encoding not allowed in HTTP/1.0")
			}
			if !strings.EqualFold(val, "chunked") {
				return "", "", fmt.Errorf("unsupported Transfer-Encoding %q", val)
			}
		case strings.EqualFold(name, "content-length"):
			clCount++
			if val == "" {
				return "", "", errors.New("empty Content-Length header")
			}
			for i := 0; i < len(val); i++ {
				if val[i] < '0' || val[i] > '9' {
					return "", "", fmt.Errorf("invalid Content-Length %q", val)
				}
			}
		}
	}
	if teCount > 1 {
		return "", "", errors.New("duplicate Transfer-Encoding headers not allowed")
	}
	if clCount > 1 {
		return "", "", errors.New("duplicate Content-Length headers not allowed")
	}
	if teCount > 0 && clCount > 0 {
		return "", "", errors.New("ambiguous HTTP framing: both Transfer-Encoding and Content-Length present")
	}
	if hostCount == 0 {
		return "", "", errors.New("HTTP request missing Host header")
	}
	if hostCount > 1 {
		return "", "", errors.New("HTTP request contains duplicate Host headers")
	}

	normHost, canonAuth, err := parseAuthorityHost(hostHeader)
	if err != nil {
		return "", "", err
	}

	// Per RFC 9110 §7.2 / RFC 9112 §3.2, if request-target carries a host component
	// (absolute-form or scheme-relative target parsed by net/http.ReadRequest), its
	// host MUST match the Host header. Origin-form targets such as
	// "/login?next=https://example.org/" have u.Host == "" and are valid.
	if target != "*" {
		u, err := url.ParseRequestURI(target)
		if err != nil {
			return "", "", fmt.Errorf("invalid HTTP request target %q: %w", target, err)
		}
		if !strings.HasPrefix(target, "/") {
			if u.Scheme == "" || u.Host == "" {
				return "", "", fmt.Errorf("invalid absolute-form HTTP target %q", target)
			}
		}
		if u.Host != "" {
			if u.User != nil {
				return "", "", errors.New("userinfo not allowed in HTTP target")
			}
			targetHost, targetAuth, err := parseAuthorityHost(u.Host)
			if err != nil {
				return "", "", err
			}
			if targetHost != normHost {
				return "", "", fmt.Errorf("request target host %q conflicts with Host %q", targetHost, normHost)
			}
			if u.Scheme != "" {
				// Per RFC 9112 §3.2.2, an absolute-form request-target's
				// authority supersedes the Host header when forwarding.
				canonAuth = targetAuth
			}
		}
	}

	return normHost, canonAuth, nil
}

func readBoundedHTTPHeaderBlock(
	conn net.Conn,
	br *bufio.Reader,
	maxBytes int,
	timeout time.Duration,
	requireCRLF bool,
	label string,
) ([]byte, error) {
	if timeout > 0 {
		_ = conn.SetReadDeadline(time.Now().Add(timeout))
		defer func() { _ = conn.SetReadDeadline(time.Time{}) }()
	}

	var raw bytes.Buffer
	continued := false
	for {
		line, err := br.ReadSlice('\n')
		if len(line) > 0 {
			if raw.Len()+len(line) > maxBytes {
				return nil, fmt.Errorf("%s headers exceed %d-byte limit", label, maxBytes)
			}
			raw.Write(line)
		}
		if err != nil {
			if errors.Is(err, bufio.ErrBufferFull) {
				if raw.Len() >= maxBytes {
					return nil, fmt.Errorf("%s header line exceeds %d-byte limit", label, maxBytes)
				}
				continued = true
				continue
			}
			return nil, err
		}
		if requireCRLF && !bytes.HasSuffix(line, []byte("\r\n")) {
			return nil, fmt.Errorf("%s header line missing CRLF terminator", label)
		}
		if !continued && (bytes.Equal(line, []byte("\r\n")) || (!requireCRLF && bytes.Equal(line, []byte("\n")))) {
			break
		}
		continued = false
	}
	return raw.Bytes(), nil
}

// ReadHTTPRequestHeaderBlock reads a complete HTTP/1.x header block (up to \r\n\r\n)
// from br across TCP segments, bounded by maxBytes and timeout, and validates its Host.
func ReadHTTPRequestHeaderBlock(
	conn net.Conn,
	br *bufio.Reader,
	maxBytes int,
	timeout time.Duration,
) ([]byte, string, error) {
	rawBytes, host, _, err := readHTTPRequestHeaderBlockWithAuthority(conn, br, maxBytes, timeout)
	return rawBytes, host, err
}

func readHTTPRequestHeaderBlockWithAuthority(
	conn net.Conn,
	br *bufio.Reader,
	maxBytes int,
	timeout time.Duration,
) ([]byte, string, string, error) {
	rawBytes, err := readBoundedHTTPHeaderBlock(conn, br, maxBytes, timeout, true, "HTTP request")
	if err != nil {
		return nil, "", "", err
	}
	host, authority, err := parseHTTPHeaderBlockAuthority(rawBytes)
	if err != nil {
		return rawBytes, "", "", err
	}
	return rawBytes, host, authority, nil
}

// ReadHTTPResponseHeaderBlock reads a complete HTTP/1.x response status line and
// MIME header block (up to the blank line), bounded by maxBytes and timeout so a
// misbehaving upstream server cannot exhaust host memory via unbounded headers.
func ReadHTTPResponseHeaderBlock(
	conn net.Conn,
	br *bufio.Reader,
	maxBytes int,
	timeout time.Duration,
) ([]byte, error) {
	return readBoundedHTTPHeaderBlock(conn, br, maxBytes, timeout, false, "HTTP response")
}

// replayReader buffers pushed-back bytes ahead of an underlying io.Reader so a
// single persistent bufio.Reader can inspect bounded headers and then parse the
// exact same stream without discarding prefetched pipelined bytes.
type replayReader struct {
	buf []byte
	r   io.Reader
}

func (rr *replayReader) Read(p []byte) (int, error) {
	if len(rr.buf) > 0 {
		n := copy(p, rr.buf)
		rr.buf = rr.buf[n:]
		return n, nil
	}
	return rr.r.Read(p)
}

func pushBackToReader(rr *replayReader, br *bufio.Reader, prefix []byte) {
	var leftover []byte
	if n := br.Buffered(); n > 0 {
		peeked, _ := br.Peek(n)
		leftover = append([]byte(nil), peeked...)
	}
	combined := make([]byte, 0, len(prefix)+len(leftover)+len(rr.buf))
	combined = append(combined, prefix...)
	combined = append(combined, leftover...)
	combined = append(combined, rr.buf...)
	rr.buf = combined
	br.Reset(rr)
}

// prefixedConn replays already-peeked bytes before reading from the underlying net.Conn,
// while forwarding TCP half-close methods (CloseWrite / CloseRead) so bidirectional
// splicing propagates upstream/downstream EOF cleanly.
type prefixedConn struct {
	net.Conn
	prefix []byte
}

func (c *prefixedConn) Read(p []byte) (int, error) {
	if len(c.prefix) > 0 {
		n := copy(p, c.prefix)
		c.prefix = c.prefix[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

func (c *prefixedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (c *prefixedConn) CloseRead() error {
	if cr, ok := c.Conn.(interface{ CloseRead() error }); ok {
		return cr.CloseRead()
	}
	return nil
}
