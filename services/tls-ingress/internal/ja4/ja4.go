package ja4

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"
	"time"
)

const (
	tlsContentTypeHandshake = 0x16
	tlsHandshakeClientHello = 0x01

	extServerName          uint16 = 0x0000
	extSignatureAlgorithms uint16 = 0x000d
	extALPN                uint16 = 0x0010
	extSupportedVersions   uint16 = 0x002b
	extEncryptedClientHello uint16 = 0xfe0d

	// maxClientHelloBytes bounds memory consumed while peeking ClientHello records.
	maxClientHelloBytes = 64 * 1024
	// maxRecordPayload bounds a single TLS record payload (RFC 8446 max plaintext is 16384 + overhead).
	maxRecordPayload = 18432
)

var (
	// ErrNotClientHello is returned when the peeked stream does not start with a TLS ClientHello.
	ErrNotClientHello = errors.New("ja4: stream is not a TLS ClientHello")
	// ErrTruncated is returned when the TLS ClientHello is incomplete or truncated.
	ErrTruncated = errors.New("ja4: truncated TLS ClientHello")
	// ErrOversized is returned when the TLS ClientHello exceeds maxClientHelloBytes.
	ErrOversized = errors.New("ja4: TLS ClientHello exceeds size limit")
	// ErrMalformed is returned when ClientHello fields fail structural bounds checks.
	ErrMalformed = errors.New("ja4: malformed TLS ClientHello")
)

// ClientHelloInfo holds parsed non-PII fields extracted from a TLS ClientHello.
type ClientHelloInfo struct {
	JA4                 string
	JA4A                string
	JA4B                string
	JA4C                string
	Protocol            byte
	TLSVersion          uint16
	LegacyVersion       uint16
	SNIPresent          bool
	ServerName          string
	CipherSuites        []uint16
	Extensions          []uint16
	SignatureAlgorithms []uint16
	ALPNProtocols       []string
	ECHOffered          bool
	GREASECount         int
}

// IsGREASE reports whether v is an RFC 8701 TLS GREASE value (0x?a?a with matching bytes).
func IsGREASE(v uint16) bool {
	return (v&0x0f0f) == 0x0a0a && (v>>8) == (v&0xff)
}

// OffersECH reports whether the raw ClientHello handshake body contains the ECH extension (0xfe0d).
func OffersECH(rawRecordOrHandshake []byte) bool {
	info, err := ParseClientHelloRecord(rawRecordOrHandshake)
	if err == nil {
		return info.ECHOffered
	}
	info, err = ParseClientHelloHandshake(rawRecordOrHandshake)
	if err == nil {
		return info.ECHOffered
	}
	return false
}

// NewNoECHTLSConfig builds a hardened TLS server config for RKN/TSPU compatibility.
// ECH is explicitly disabled (EncryptedClientHelloKeys is nil) so TSPU DPI does not drop handshakes.
func NewNoECHTLSConfig(certs []tls.Certificate) *tls.Config {
	return &tls.Config{
		Certificates:               certs,
		MinVersion:                 tls.VersionTLS12,
		NextProtos:                 []string{"h2", "http/1.1"},
		EncryptedClientHelloKeys:   nil, // Explicit: NO ECH for RU/TSPU compatibility.
		PreferServerCipherSuites:   false,
		SessionTicketsDisabled:     false,
		DynamicRecordSizingDisabled: false,
	}
}

// PeekConn wraps a net.Conn so that peeking the initial TLS ClientHello leaves
// the underlying byte stream completely intact for Go's crypto/tls handshake.
type PeekConn struct {
	net.Conn
	peeked []byte
	offset int
}

// PeekClientHello reads just enough TLS record(s) from conn to parse the unencrypted
// ClientHello without consuming bytes from the returned PeekConn.
// If reading or parsing fails, the already-read bytes are still replayed intact.
func PeekClientHello(conn net.Conn, timeout time.Duration) (*PeekConn, *ClientHelloInfo, error) {
	if timeout > 0 {
		_ = conn.SetReadDeadline(time.Now().Add(timeout))
		defer func() { _ = conn.SetReadDeadline(time.Time{}) }()
	}

	var raw bytes.Buffer
	var handshakeBuf bytes.Buffer
	var expectedHandshakeLen int = -1

	hdr := make([]byte, 5)
	for {
		if raw.Len() >= maxClientHelloBytes {
			return &PeekConn{Conn: conn, peeked: raw.Bytes()}, nil, ErrOversized
		}

		if _, err := io.ReadFull(conn, hdr); err != nil {
			// Preserve any partial header bytes? ReadFull returns n read into hdr only if we track it.
			return &PeekConn{Conn: conn, peeked: raw.Bytes()}, nil, err
		}
		raw.Write(hdr)

		contentType := hdr[0]
		recordLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		if contentType != tlsContentTypeHandshake {
			return &PeekConn{Conn: conn, peeked: raw.Bytes()}, nil, ErrNotClientHello
		}
		if recordLen == 0 || recordLen > maxRecordPayload {
			return &PeekConn{Conn: conn, peeked: raw.Bytes()}, nil, ErrMalformed
		}
		if raw.Len()+recordLen > maxClientHelloBytes {
			return &PeekConn{Conn: conn, peeked: raw.Bytes()}, nil, ErrOversized
		}

		payload := make([]byte, recordLen)
		if _, err := io.ReadFull(conn, payload); err != nil {
			return &PeekConn{Conn: conn, peeked: raw.Bytes()}, nil, ErrTruncated
		}
		raw.Write(payload)
		handshakeBuf.Write(payload)

		hs := handshakeBuf.Bytes()
		if expectedHandshakeLen < 0 && len(hs) >= 4 {
			if hs[0] != tlsHandshakeClientHello {
				return &PeekConn{Conn: conn, peeked: raw.Bytes()}, nil, ErrNotClientHello
			}
			msgLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
			expectedHandshakeLen = 4 + msgLen
			if expectedHandshakeLen > maxClientHelloBytes {
				return &PeekConn{Conn: conn, peeked: raw.Bytes()}, nil, ErrOversized
			}
		}

		if expectedHandshakeLen > 0 && len(hs) >= expectedHandshakeLen {
			info, err := ParseClientHelloHandshake(hs[:expectedHandshakeLen])
			return &PeekConn{Conn: conn, peeked: raw.Bytes()}, info, err
		}
	}
}

// Read replays any peeked bytes before delegating to the wrapped net.Conn.
func (p *PeekConn) Read(b []byte) (int, error) {
	if p.offset < len(p.peeked) {
		n := copy(b, p.peeked[p.offset:])
		p.offset += n
		return n, nil
	}
	return p.Conn.Read(b)
}

// NetConn exposes the underlying net.Conn for TCP_INFO inspection.
func (p *PeekConn) NetConn() net.Conn {
	return p.Conn
}

// ParseClientHelloRecord parses one or more concatenated TLS handshake records
// containing a ClientHello message and computes its FoxIO JA4 fingerprint.
func ParseClientHelloRecord(records []byte) (*ClientHelloInfo, error) {
	if len(records) < 5 {
		return nil, ErrTruncated
	}
	var handshake bytes.Buffer
	pos := 0
	for pos < len(records) {
		if len(records)-pos < 5 {
			return nil, ErrTruncated
		}
		ct := records[pos]
		recLen := int(binary.BigEndian.Uint16(records[pos+3 : pos+5]))
		if ct != tlsContentTypeHandshake {
			return nil, ErrNotClientHello
		}
		if recLen == 0 || recLen > maxRecordPayload {
			return nil, ErrMalformed
		}
		pos += 5
		if len(records)-pos < recLen {
			return nil, ErrTruncated
		}
		if handshake.Len()+recLen > maxClientHelloBytes {
			return nil, ErrOversized
		}
		handshake.Write(records[pos : pos+recLen])
		pos += recLen

		if handshake.Len() >= 4 {
			hs := handshake.Bytes()
			msgLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
			if handshake.Len() >= 4+msgLen {
				return ParseClientHelloHandshake(hs[:4+msgLen])
			}
		}
	}
	return nil, ErrTruncated
}

// ParseClientHelloHandshake parses a single TLS handshake ClientHello message
// (starting at the 0x01 HandshakeType byte) and computes its FoxIO JA4 fingerprint.
func ParseClientHelloHandshake(hs []byte) (*ClientHelloInfo, error) {
	if len(hs) < 4 {
		return nil, ErrTruncated
	}
	if hs[0] != tlsHandshakeClientHello {
		return nil, ErrNotClientHello
	}
	msgLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if msgLen > maxClientHelloBytes {
		return nil, ErrOversized
	}
	if len(hs)-4 < msgLen {
		return nil, ErrTruncated
	}
	body := hs[4 : 4+msgLen]

	// Minimum: legacy_version(2) + random(32) + session_id_len(1)
	if len(body) < 35 {
		return nil, ErrTruncated
	}

	info := &ClientHelloInfo{
		Protocol:      't',
		LegacyVersion: binary.BigEndian.Uint16(body[0:2]),
	}
	info.TLSVersion = info.LegacyVersion

	pos := 34 // skip legacy_version(2) + random(32)
	sessLen := int(body[pos])
	pos++
	if len(body)-pos < sessLen {
		return nil, ErrTruncated
	}
	pos += sessLen

	// Cipher suites
	if len(body)-pos < 2 {
		return nil, ErrTruncated
	}
	csLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if csLen%2 != 0 || len(body)-pos < csLen {
		return nil, ErrMalformed
	}
	for i := 0; i < csLen; i += 2 {
		cs := binary.BigEndian.Uint16(body[pos+i : pos+i+2])
		if IsGREASE(cs) {
			info.GREASECount++
			continue
		}
		info.CipherSuites = append(info.CipherSuites, cs)
	}
	pos += csLen

	// Compression methods
	if len(body)-pos < 1 {
		return nil, ErrTruncated
	}
	compLen := int(body[pos])
	pos++
	if len(body)-pos < compLen {
		return nil, ErrTruncated
	}
	pos += compLen

	// Extensions (optional in TLS 1.0/1.1, always present in modern browsers)
	if pos < len(body) {
		if len(body)-pos < 2 {
			return nil, ErrTruncated
		}
		extsLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
		pos += 2
		if len(body)-pos < extsLen {
			return nil, ErrTruncated
		}
		end := pos + extsLen
		seenExts := make(map[uint16]struct{})
		for pos < end {
			if end-pos < 4 {
				return nil, ErrMalformed
			}
			extType := binary.BigEndian.Uint16(body[pos : pos+2])
			extLen := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
			pos += 4
			if end-pos < extLen {
				return nil, ErrMalformed
			}
			extData := body[pos : pos+extLen]
			pos += extLen

			if IsGREASE(extType) {
				info.GREASECount++
				continue
			}
			if _, dup := seenExts[extType]; dup {
				return nil, ErrMalformed
			}
			seenExts[extType] = struct{}{}

			info.Extensions = append(info.Extensions, extType)

			switch extType {
			case extServerName:
				if name, ok := parseSNI(extData); ok {
					info.SNIPresent = true
					info.ServerName = name
				}
			case extSupportedVersions:
				if ver, ok := parseSupportedVersions(extData); ok {
					info.TLSVersion = ver
				}
			case extALPN:
				info.ALPNProtocols = parseALPN(extData)
			case extSignatureAlgorithms:
				info.SignatureAlgorithms = parseSigAlgs(extData)
			case extEncryptedClientHello:
				info.ECHOffered = true
			}
		}
	}

	computeJA4(info)
	return info, nil
}

func parseSNI(data []byte) (string, bool) {
	if len(data) < 2 {
		return "", false
	}
	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	if listLen > len(data)-2 {
		return "", false
	}
	pos := 2
	end := 2 + listLen
	for pos+3 <= end {
		nameType := data[pos]
		nameLen := int(binary.BigEndian.Uint16(data[pos+1 : pos+3]))
		pos += 3
		if pos+nameLen > end {
			return "", false
		}
		if nameType == 0x00 && nameLen > 0 {
			name := strings.ToLower(string(data[pos : pos+nameLen]))
			// Per JA4 spec, IP literals (including bracketed IPv6) count as no domain SNI ('i').
			ipCandidate := name
			if strings.HasPrefix(ipCandidate, "[") && strings.HasSuffix(ipCandidate, "]") {
				ipCandidate = ipCandidate[1 : len(ipCandidate)-1]
			}
			if net.ParseIP(ipCandidate) != nil {
				return name, false
			}
			return name, true
		}
		pos += nameLen
	}
	return "", false
}

func parseSupportedVersions(data []byte) (uint16, bool) {
	if len(data) < 3 {
		return 0, false
	}
	listLen := int(data[0])
	if listLen%2 != 0 || listLen > len(data)-1 {
		return 0, false
	}
	var highestKnown uint16
	var highestAny uint16
	for i := 1; i < 1+listLen; i += 2 {
		v := binary.BigEndian.Uint16(data[i : i+2])
		if IsGREASE(v) {
			continue
		}
		if isKnownTLSVersion(v) && v > highestKnown {
			highestKnown = v
		}
		if v > highestAny {
			highestAny = v
		}
	}
	if highestKnown > 0 {
		return highestKnown, true
	}
	return highestAny, highestAny > 0
}

func isKnownTLSVersion(v uint16) bool {
	switch v {
	case 0x0304, 0x0303, 0x0302, 0x0301, 0x0300, 0x0200:
		return true
	default:
		return false
	}
}

func parseALPN(data []byte) []string {
	if len(data) < 2 {
		return nil
	}
	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	if listLen > len(data)-2 {
		return nil
	}
	var protos []string
	pos := 2
	end := 2 + listLen
	for pos < end {
		pLen := int(data[pos])
		pos++
		if pLen == 0 || pos+pLen > end {
			break
		}
		protos = append(protos, string(data[pos:pos+pLen]))
		pos += pLen
	}
	return protos
}

func parseSigAlgs(data []byte) []uint16 {
	if len(data) < 2 {
		return nil
	}
	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	if listLen%2 != 0 || listLen > len(data)-2 {
		return nil
	}
	out := make([]uint16, 0, listLen/2)
	for i := 2; i < 2+listLen; i += 2 {
		sa := binary.BigEndian.Uint16(data[i : i+2])
		if IsGREASE(sa) {
			continue
		}
		out = append(out, sa)
	}
	return out
}

func computeJA4(info *ClientHelloInfo) {
	verStr := formatTLSVersion(info.TLSVersion)
	sniFlag := 'i'
	if info.SNIPresent {
		sniFlag = 'd'
	}

	cipherCount := len(info.CipherSuites)
	if cipherCount > 99 {
		cipherCount = 99
	}
	extCount := len(info.Extensions)
	if extCount > 99 {
		extCount = 99
	}

	alpnStr := formatALPN(info.ALPNProtocols)
	info.JA4A = fmt.Sprintf("%c%s%c%02d%02d%s", info.Protocol, verStr, sniFlag, cipherCount, extCount, alpnStr)

	// JA4_b: sorted non-GREASE ciphers, 4-char lowercase hex joined by comma, truncated SHA-256 (12 chars).
	if len(info.CipherSuites) == 0 {
		info.JA4B = "000000000000"
	} else {
		sortedCiphers := make([]uint16, len(info.CipherSuites))
		copy(sortedCiphers, info.CipherSuites)
		sort.Slice(sortedCiphers, func(i, j int) bool { return sortedCiphers[i] < sortedCiphers[j] })
		info.JA4B = truncatedSHA256(joinHex16(sortedCiphers))
	}

	// JA4_c: sorted non-GREASE extensions excluding SNI(0x0000) and ALPN(0x0010),
	// followed by '_' and original-order signature_algorithms (if present).
	filteredExts := make([]uint16, 0, len(info.Extensions))
	for _, ext := range info.Extensions {
		if ext == extServerName || ext == extALPN {
			continue
		}
		filteredExts = append(filteredExts, ext)
	}
	if len(filteredExts) == 0 && len(info.SignatureAlgorithms) == 0 {
		info.JA4C = "000000000000"
	} else {
		sort.Slice(filteredExts, func(i, j int) bool { return filteredExts[i] < filteredExts[j] })
		cInput := joinHex16(filteredExts)
		if len(info.SignatureAlgorithms) > 0 {
			cInput = cInput + "_" + joinHex16(info.SignatureAlgorithms)
		}
		info.JA4C = truncatedSHA256(cInput)
	}

	info.JA4 = info.JA4A + "_" + info.JA4B + "_" + info.JA4C
}

func formatTLSVersion(v uint16) string {
	switch v {
	case 0x0304:
		return "13"
	case 0x0303:
		return "12"
	case 0x0302:
		return "11"
	case 0x0301:
		return "10"
	case 0x0300:
		return "s3"
	case 0x0200:
		return "s2"
	default:
		return "00"
	}
}

func formatALPN(protos []string) string {
	if len(protos) == 0 || len(protos[0]) == 0 {
		return "00"
	}
	p := protos[0]
	first := p[0]
	last := p[len(p)-1]
	return alpnChar(first) + alpnChar(last)
}

func alpnChar(b byte) string {
	if (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') {
		return string(b)
	}
	return fmt.Sprintf("%x", b>>4)
}

func joinHex16(vals []uint16) string {
	if len(vals) == 0 {
		return ""
	}
	var sb strings.Builder
	sb.Grow(len(vals)*5 - 1)
	for i, v := range vals {
		if i > 0 {
			sb.WriteByte(',')
		}
		fmt.Fprintf(&sb, "%04x", v)
	}
	return sb.String()
}

func truncatedSHA256(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:12]
}
