package http2fp

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
)

// ClientPreface is the RFC 9113 HTTP/2 connection preface sent by clients.
const ClientPreface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

// HTTP/2 frame types (RFC 9113).
const (
	frameHeaders      uint8 = 0x1
	framePriority     uint8 = 0x2
	frameSettings     uint8 = 0x4
	frameWindowUpdate uint8 = 0x8

	flagEndHeaders uint8 = 0x4
	flagPadded     uint8 = 0x8
	flagPriority   uint8 = 0x20
	flagAck        uint8 = 0x1
)

// Safety bounds preventing OOM or DoS from malformed/oversized HTTP/2 frames.
const (
	MaxCaptureBytes    = 64 * 1024
	MaxFramePayload    = 16 * 1024
	MaxFramesParsed    = 32
	MaxHPACKTableSize  = 128
	MaxPseudoHeaders   = 16
	MaxHeaderFieldSize = 4096
)

var (
	// ErrNotHTTP2 indicates the captured stream did not begin with the HTTP/2 preface.
	ErrNotHTTP2 = errors.New("http2fp: stream does not start with HTTP/2 client preface")
	// ErrTruncated indicates the captured bytes ended mid-frame.
	ErrTruncated = errors.New("http2fp: truncated HTTP/2 frame")
	// ErrMalformed indicates an invalid or oversized HTTP/2 frame structure.
	ErrMalformed = errors.New("http2fp: malformed HTTP/2 frame")
)

// SettingParam preserves parameter ID and value in wire order.
type SettingParam struct {
	ID    uint16
	Value uint32
}

// PriorityFrame captures HTTP/2 PRIORITY frame fields.
type PriorityFrame struct {
	StreamID  uint32
	Exclusive uint8
	DependsOn uint32
	Weight    uint8 // wire byte (0..255); Akamai string uses wire+1
}

// H2Fingerprint holds the parsed HTTP/2 passive fingerprint components.
type H2Fingerprint struct {
	Settings           []SettingParam
	WindowUpdate       uint32
	HasWindowUpdate    bool
	Priorities         []PriorityFrame
	PseudoHeaderOrder  []string // e.g. [":method", ":authority", ":scheme", ":path"]
	RegularHeaderOrder []string // wire-ordered lowercase header names from initial HEADERS
	AkamaiString       string   // S|WU|P|PH
}

// ParsePrefaceAndFrames safely parses the HTTP/2 client preface and initial frames
// (SETTINGS, WINDOW_UPDATE, PRIORITY, HEADERS) from raw bytes.
// Truncated trailing frames do not discard already-parsed fields; an AkamaiString
// is still computed from the frames parsed before truncation.
func ParsePrefaceAndFrames(data []byte) (*H2Fingerprint, error) {
	if len(data) < len(ClientPreface) {
		return nil, ErrTruncated
	}
	if string(data[:len(ClientPreface)]) != ClientPreface {
		return nil, ErrNotHTTP2
	}
	if len(data) > MaxCaptureBytes {
		data = data[:MaxCaptureBytes]
	}

	fp := &H2Fingerprint{}
	pos := len(ClientPreface)
	framesParsed := 0
	var headerBlock bytes.Buffer
	gotInitialHeaders := false
	var parseErr error

	for pos+9 <= len(data) && framesParsed < MaxFramesParsed {
		length := int(data[pos])<<16 | int(data[pos+1])<<8 | int(data[pos+2])
		frameType := data[pos+3]
		flags := data[pos+4]
		streamID := binary.BigEndian.Uint32(data[pos+5:pos+9]) & 0x7fffffff
		pos += 9

		if length > MaxFramePayload {
			parseErr = ErrMalformed
			break
		}
		if pos+length > len(data) {
			parseErr = ErrTruncated
			break
		}

		payload := data[pos : pos+length]
		pos += length
		framesParsed++

		switch frameType {
		case frameSettings:
			if flags&flagAck != 0 {
				if length != 0 {
					parseErr = ErrMalformed
				}
				continue
			}
			if length%6 != 0 {
				parseErr = ErrMalformed
				continue
			}
			for i := 0; i < len(payload); i += 6 {
				id := binary.BigEndian.Uint16(payload[i : i+2])
				val := binary.BigEndian.Uint32(payload[i+2 : i+6])
				fp.Settings = append(fp.Settings, SettingParam{ID: id, Value: val})
			}

		case frameWindowUpdate:
			if length != 4 {
				parseErr = ErrMalformed
				continue
			}
			inc := binary.BigEndian.Uint32(payload[0:4]) & 0x7fffffff
			if inc == 0 {
				parseErr = ErrMalformed
				continue
			}
			if streamID == 0 && !fp.HasWindowUpdate {
				fp.WindowUpdate = inc
				fp.HasWindowUpdate = true
			}

		case framePriority:
			if length != 5 {
				parseErr = ErrMalformed
				continue
			}
			rawDep := binary.BigEndian.Uint32(payload[0:4])
			excl := uint8(0)
			if rawDep&0x80000000 != 0 {
				excl = 1
			}
			fp.Priorities = append(fp.Priorities, PriorityFrame{
				StreamID:  streamID,
				Exclusive: excl,
				DependsOn: rawDep & 0x7fffffff,
				Weight:    payload[4],
			})

		case frameHeaders:
			if gotInitialHeaders {
				continue
			}
			frag, ok := extractHeaderFragment(payload, flags)
			if !ok {
				parseErr = ErrMalformed
				continue
			}
			if headerBlock.Len()+len(frag) <= MaxCaptureBytes {
				headerBlock.Write(frag)
			}
			gotInitialHeaders = true
		}
	}

	if headerBlock.Len() > 0 {
		pseudos, regulars := decodeHPACKHeaderNames(headerBlock.Bytes())
		fp.PseudoHeaderOrder = pseudos
		fp.RegularHeaderOrder = regulars
	}

	fp.AkamaiString = FormatAkamai(fp)
	if framesParsed == 0 && parseErr != nil {
		return fp, parseErr
	}
	return fp, parseErr
}

// FormatAkamai formats parsed HTTP/2 parameters into the standard Akamai string:
// S|WU|P|PH
func FormatAkamai(fp *H2Fingerprint) string {
	// S: SETTINGS id:value;...
	var sParts []string
	for _, s := range fp.Settings {
		sParts = append(sParts, fmt.Sprintf("%d:%d", s.ID, s.Value))
	}
	sStr := strings.Join(sParts, ";")

	// WU: connection-level WINDOW_UPDATE increment or "00"
	wuStr := "00"
	if fp.HasWindowUpdate {
		wuStr = fmt.Sprintf("%d", fp.WindowUpdate)
	}

	// P: PRIORITY frames or "0"
	pStr := "0"
	if len(fp.Priorities) > 0 {
		var pParts []string
		for _, p := range fp.Priorities {
			pParts = append(pParts, fmt.Sprintf("%d:%d:%d:%d", p.StreamID, p.Exclusive, p.DependsOn, int(p.Weight)+1))
		}
		pStr = strings.Join(pParts, ",")
	}

	// PH: pseudo-header order shorthand (m,a,s,p)
	var phParts []string
	for _, ph := range fp.PseudoHeaderOrder {
		switch ph {
		case ":method":
			phParts = append(phParts, "m")
		case ":authority":
			phParts = append(phParts, "a")
		case ":scheme":
			phParts = append(phParts, "s")
		case ":path":
			phParts = append(phParts, "p")
		}
	}
	phStr := strings.Join(phParts, ",")

	return sStr + "|" + wuStr + "|" + pStr + "|" + phStr
}

func extractHeaderFragment(payload []byte, flags uint8) ([]byte, bool) {
	start := 0
	end := len(payload)

	var padLen int
	if flags&flagPadded != 0 {
		if end-start < 1 {
			return nil, false
		}
		padLen = int(payload[start])
		start++
	}
	if flags&flagPriority != 0 {
		if end-start < 5 {
			return nil, false
		}
		start += 5
	}
	if end-start < padLen {
		return nil, false
	}
	end -= padLen
	if start > end {
		return nil, false
	}
	return payload[start:end], true
}

// ComputeJA4H calculates the FoxIO JA4H HTTP request fingerprint.
// wireHeaderOrder optionally supplies lowercase header names in exact wire order;
// when empty, headers are sorted deterministically by lowercase name.
func ComputeJA4H(r *http.Request, wireHeaderOrder []string) string {
	if r == nil {
		return "0000nn000000_000000000000_000000000000_000000000000"
	}

	method := strings.ToLower(r.Method)
	if len(method) >= 2 {
		method = method[:2]
	} else if len(method) == 1 {
		method = method + "0"
	} else {
		method = "00"
	}

	ver := "00"
	switch r.ProtoMajor {
	case 2:
		ver = "20"
	case 1:
		if r.ProtoMinor == 1 {
			ver = "11"
		} else {
			ver = "10"
		}
	case 3:
		ver = "30"
	}

	hasCookie := 'n'
	if len(r.Header.Values("Cookie")) > 0 {
		hasCookie = 'c'
	}
	hasReferer := 'n'
	if r.Header.Get("Referer") != "" {
		hasReferer = 'r'
	}

	// Build header name list excluding Cookie, Referer, and pseudo-headers.
	headerNames := make([]string, 0, len(r.Header))
	seen := make(map[string]struct{}, len(r.Header))
	if len(wireHeaderOrder) > 0 {
		for _, raw := range wireHeaderOrder {
			name := strings.ToLower(strings.TrimSpace(raw))
			if name == "" || strings.HasPrefix(name, ":") || name == "cookie" || name == "referer" {
				continue
			}
			if _, ok := seen[name]; !ok {
				seen[name] = struct{}{}
				headerNames = append(headerNames, name)
			}
		}
	}
	// Include any headers present on r.Header not covered by wireHeaderOrder.
	var extra []string
	for k := range r.Header {
		name := strings.ToLower(k)
		if name == "cookie" || name == "referer" {
			continue
		}
		if _, ok := seen[name]; !ok {
			seen[name] = struct{}{}
			extra = append(extra, name)
		}
	}
	sort.Strings(extra)
	headerNames = append(headerNames, extra...)

	hdrCount := len(headerNames)
	if hdrCount > 99 {
		hdrCount = 99
	}

	lang4 := formatAcceptLanguage(r.Header.Get("Accept-Language"))
	partA := fmt.Sprintf("%s%s%c%c%02d%s", method, ver, hasCookie, hasReferer, hdrCount, lang4)

	partB := "000000000000"
	if len(headerNames) > 0 {
		partB = truncatedSHA256(strings.Join(headerNames, ","))
	}

	// Cookie name & name=value hashes (parts C and D).
	cookieNames, cookiePairs := parseCookieFields(r.Header.Values("Cookie"))
	partC := "000000000000"
	partD := "000000000000"
	if len(cookieNames) > 0 {
		sort.Strings(cookieNames)
		sort.Strings(cookiePairs)
		partC = truncatedSHA256(strings.Join(cookieNames, ","))
		partD = truncatedSHA256(strings.Join(cookiePairs, ","))
	}

	return partA + "_" + partB + "_" + partC + "_" + partD
}

func formatAcceptLanguage(raw string) string {
	if raw == "" {
		return "0000"
	}
	primary := raw
	if idx := strings.IndexByte(primary, ','); idx != -1 {
		primary = primary[:idx]
	}
	if idx := strings.IndexByte(primary, ';'); idx != -1 {
		primary = primary[:idx]
	}
	var out [4]byte
	n := 0
	for i := 0; i < len(primary) && n < 4; i++ {
		c := primary[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			out[n] = c
			n++
		}
	}
	for n < 4 {
		out[n] = '0'
		n++
	}
	return string(out[:])
}

func parseCookieFields(headerVals []string) (names, pairs []string) {
	for _, hv := range headerVals {
		for _, part := range strings.Split(hv, ";") {
			p := strings.TrimSpace(part)
			if p == "" {
				continue
			}
			eq := strings.IndexByte(p, '=')
			if eq <= 0 {
				continue
			}
			k := strings.ToLower(strings.TrimSpace(p[:eq]))
			v := strings.TrimSpace(p[eq+1:])
			names = append(names, k)
			pairs = append(pairs, k+"="+v)
		}
	}
	return names, pairs
}

func truncatedSHA256(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:12]
}

// ConnectionSniffer buffers the first client-to-server bytes on a TLS-terminated
// connection (up to MaxCaptureBytes) without delaying reads, then lazily parses
// the HTTP/2 preface and initial frames once requested.
type ConnectionSniffer struct {
	mu     sync.Mutex
	buf    []byte
	parsed bool
	fp     *H2Fingerprint
	err    error
}

// Append records bytes observed from the client stream up to MaxCaptureBytes.
func (s *ConnectionSniffer) Append(p []byte) {
	if len(p) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.parsed || len(s.buf) >= MaxCaptureBytes {
		return
	}
	rem := MaxCaptureBytes - len(s.buf)
	if len(p) > rem {
		p = p[:rem]
	}
	s.buf = append(s.buf, p...)
}

// Fingerprint parses the captured bytes (idempotently once complete or on demand).
func (s *ConnectionSniffer) Fingerprint() (*H2Fingerprint, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.buf) == 0 {
		return nil, ErrTruncated
	}
	if s.parsed && s.fp != nil && s.fp.AkamaiString != "" {
		return s.fp, s.err
	}
	fp, err := ParsePrefaceAndFrames(s.buf)
	if errors.Is(err, ErrNotHTTP2) || (fp != nil && len(fp.Settings) > 0 && len(fp.PseudoHeaderOrder) > 0) || len(s.buf) >= MaxCaptureBytes {
		s.parsed = true
	}
	s.fp = fp
	s.err = err
	return fp, err
}

// Minimal HPACK static table names (RFC 7541 Appendix A) for passive header-name extraction.
var hpackStaticNames = [...]string{
	"", // 1-indexed
	":authority",
	":method",
	":method",
	":path",
	":path",
	":scheme",
	":scheme",
	":status",
	":status",
	":status",
	":status",
	":status",
	":status",
	":status",
	"accept-charset",
	"accept-encoding",
	"accept-language",
	"accept-ranges",
	"accept",
	"access-control-allow-origin",
	"age",
	"allow",
	"authorization",
	"cache-control",
	"content-disposition",
	"content-encoding",
	"content-language",
	"content-length",
	"content-location",
	"content-range",
	"content-type",
	"cookie",
	"date",
	"etag",
	"expect",
	"expires",
	"from",
	"host",
	"if-match",
	"if-modified-since",
	"if-none-match",
	"if-range",
	"if-unmodified-since",
	"last-modified",
	"link",
	"location",
	"max-forwards",
	"proxy-authenticate",
	"proxy-authorization",
	"range",
	"referer",
	"refresh",
	"retry-after",
	"server",
	"set-cookie",
	"strict-transport-security",
	"transfer-encoding",
	"user-agent",
	"vary",
	"via",
	"www-authenticate",
}

// decodeHPACKHeaderNames extracts pseudo-header order and regular header names from
// an initial HPACK header block safely without panicking on Huffman-encoded or truncated strings.
// For Huffman-encoded literal names (bit 0x80), we skip decoding the string bytes and record "".
func decodeHPACKHeaderNames(block []byte) (pseudos, regulars []string) {
	var dynBuf [MaxHPACKTableSize]string
	dynHead := 0
	dynLen := 0
	pos := 0
	limit := len(block)

	lookupName := func(idx int) string {
		if idx <= 0 {
			return ""
		}
		if idx < len(hpackStaticNames) {
			return hpackStaticNames[idx]
		}
		dynIdx := idx - len(hpackStaticNames)
		if dynIdx >= 0 && dynIdx < dynLen {
			return dynBuf[(dynHead+dynIdx)%MaxHPACKTableSize]
		}
		return ""
	}
	pushDyn := func(name string) {
		dynHead = (dynHead - 1 + MaxHPACKTableSize) % MaxHPACKTableSize
		dynBuf[dynHead] = name
		if dynLen < MaxHPACKTableSize {
			dynLen++
		}
	}
	record := func(name string) {
		if name == "" {
			return
		}
		name = strings.ToLower(name)
		if strings.HasPrefix(name, ":") {
			if len(pseudos) < MaxPseudoHeaders {
				pseudos = append(pseudos, name)
			}
			return
		}
		if len(regulars) < 64 {
			regulars = append(regulars, name)
		}
	}

	for pos < limit {
		b := block[pos]
		switch {
		case b&0x80 != 0:
			// Indexed header field (RFC 7541 §6.1)
			idx, next, ok := readHPACKInt(block, pos, 7)
			if !ok {
				return pseudos, regulars
			}
			pos = next
			record(lookupName(idx))

		case b&0xc0 == 0x40:
			// Literal header field with incremental indexing (§6.2.1)
			idx, next, ok := readHPACKInt(block, pos, 6)
			if !ok {
				return pseudos, regulars
			}
			pos = next
			var name string
			if idx == 0 {
				name, next, ok = readHPACKString(block, pos)
				if !ok {
					return pseudos, regulars
				}
				pos = next
			} else {
				name = lookupName(idx)
			}
			// Skip value string
			_, next, ok = readHPACKString(block, pos)
			if !ok {
				record(name)
				return pseudos, regulars
			}
			pos = next
			pushDyn(name)
			record(name)

		case b&0xe0 == 0x20:
			// Dynamic table size update (§6.3)
			_, next, ok := readHPACKInt(block, pos, 5)
			if !ok {
				return pseudos, regulars
			}
			pos = next

		default:
			// Literal header field without indexing (§6.2.2) or never indexed (§6.2.3)
			idx, next, ok := readHPACKInt(block, pos, 4)
			if !ok {
				return pseudos, regulars
			}
			pos = next
			var name string
			if idx == 0 {
				name, next, ok = readHPACKString(block, pos)
				if !ok {
					return pseudos, regulars
				}
				pos = next
			} else {
				name = lookupName(idx)
			}
			_, next, ok = readHPACKString(block, pos)
			if !ok {
				record(name)
				return pseudos, regulars
			}
			pos = next
			record(name)
		}
	}

	return pseudos, regulars
}

func readHPACKInt(data []byte, pos int, prefixBits uint) (int, int, bool) {
	if pos >= len(data) {
		return 0, pos, false
	}
	mask := (1 << prefixBits) - 1
	val := int(data[pos]) & mask
	pos++
	if val < mask {
		return val, pos, true
	}
	var m uint
	for {
		if pos >= len(data) || m > 28 {
			return 0, pos, false
		}
		b := data[pos]
		pos++
		val += int(b&0x7f) << m
		if b&0x80 == 0 {
			return val, pos, true
		}
		m += 7
	}
}

func readHPACKString(data []byte, pos int) (string, int, bool) {
	if pos >= len(data) {
		return "", pos, false
	}
	huffman := data[pos]&0x80 != 0
	length, next, ok := readHPACKInt(data, pos, 7)
	if !ok || length < 0 || length > MaxHeaderFieldSize || next+length > len(data) {
		return "", pos, false
	}
	raw := data[next : next+length]
	next += length
	if huffman {
		// Avoid carrying a full Huffman decoder table; pseudo-headers in HTTP/2 requests
		// use static table indices, and skipping Huffman avoids any invalid decoding risk.
		return "", next, true
	}
	return string(raw), next, true
}
