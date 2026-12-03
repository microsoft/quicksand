package netstack

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"time"
)

// ExtractTLSSNI parses a TLS ClientHello record and returns the SNI hostname, if present.
// Returns ("", false) if data is not a TLS ClientHello or carries no SNI extension.
func ExtractTLSSNI(data []byte) (string, bool) {
	// TLS record header: type(1)=0x16, version(2)=0x03xx, length(2)
	if len(data) < 5 || data[0] != 0x16 || data[1] != 0x03 {
		return "", false
	}
	recordLen := int(binary.BigEndian.Uint16(data[3:5]))
	payload := data[5:]
	if len(payload) > recordLen {
		payload = payload[:recordLen]
	}
	// Handshake header: type(1)=0x01 (ClientHello), length(3)
	if len(payload) < 4 || payload[0] != 0x01 {
		return "", false
	}
	hsLen := int(payload[1])<<16 | int(payload[2])<<8 | int(payload[3])
	hs := payload[4:]
	if len(hs) > hsLen {
		hs = hs[:hsLen]
	}

	// ClientHello: legacy_version(2) + random(32)
	pos := 2 + 32
	if len(hs) < pos+1 {
		return "", false
	}
	// session_id
	sessionIDLen := int(hs[pos])
	pos += 1 + sessionIDLen
	if len(hs) < pos+2 {
		return "", false
	}
	// cipher_suites
	cipherLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2 + cipherLen
	if len(hs) < pos+1 {
		return "", false
	}
	// compression_methods
	compLen := int(hs[pos])
	pos += 1 + compLen
	if len(hs) < pos+2 {
		return "", false
	}
	// extensions
	extTotalLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2
	end := pos + extTotalLen
	if end > len(hs) {
		end = len(hs)
	}

	for pos+4 <= end {
		extType := binary.BigEndian.Uint16(hs[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(hs[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > end {
			break
		}
		if extType == 0x0000 { // server_name extension
			ext := hs[pos : pos+extLen]
			if len(ext) < 2 {
				return "", false
			}
			listLen := int(binary.BigEndian.Uint16(ext[0:2]))
			if listLen+2 > len(ext) {
				listLen = len(ext) - 2
			}
			p := 2
			listEnd := 2 + listLen
			for p+3 <= listEnd {
				nameType := ext[p]
				nameLen := int(binary.BigEndian.Uint16(ext[p+1 : p+3]))
				p += 3
				if p+nameLen > listEnd {
					break
				}
				if nameType == 0x00 { // host_name
					return normalizeDomain(string(ext[p : p+nameLen])), true
				}
				p += nameLen
			}
		}
		pos += extLen
	}
	return "", false
}

// ExtractHTTPHost parses an HTTP/1.x request prefix and returns the Host header hostname
// (without port). Returns ("", false) if data does not look like an HTTP request with Host.
func ExtractHTTPHost(data []byte) (string, bool) {
	// Quick check for an HTTP method prefix.
	methods := [][]byte{
		[]byte("GET "), []byte("POST "), []byte("PUT "), []byte("DELETE "),
		[]byte("HEAD "), []byte("OPTIONS "), []byte("PATCH "), []byte("CONNECT "),
	}
	isHTTP := false
	for _, m := range methods {
		if bytes.HasPrefix(data, m) {
			isHTTP = true
			break
		}
	}
	if !isHTTP {
		return "", false
	}

	// Scan header lines up to blank line (\r\n\r\n).
	headerEnd := bytes.Index(data, []byte("\r\n\r\n"))
	if headerEnd < 0 {
		headerEnd = len(data)
	}
	lines := strings.Split(string(data[:headerEnd]), "\r\n")
	for _, line := range lines[1:] {
		if len(line) > 5 && strings.EqualFold(line[:5], "host:") {
			val := strings.TrimSpace(line[5:])
			if val == "" {
				return "", false
			}
			// Strip optional :port (handle bracketed IPv6 if present).
			if h, _, err := net.SplitHostPort(val); err == nil {
				val = h
			}
			val = strings.Trim(val, "[]")
			return normalizeDomain(val), true
		}
	}
	return "", false
}

// peekClientInitial reads the first chunk of client bytes (up to maxBytes) with a short
// deadline so we can inspect TLS SNI or HTTP Host without hanging non-HTTP/TLS protocols.
func peekClientInitial(conn net.Conn, maxBytes int, timeout time.Duration) ([]byte, error) {
	buf := make([]byte, maxBytes)
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	n, err := conn.Read(buf)
	_ = conn.SetReadDeadline(time.Time{})
	if n > 0 {
		return buf[:n], nil
	}
	if err == io.EOF {
		return nil, io.EOF
	}
	return nil, err
}

// prefixedConn replays already-peeked bytes before reading from the underlying net.Conn.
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
