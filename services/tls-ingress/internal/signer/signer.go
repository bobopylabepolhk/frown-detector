package signer

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// Internal edge header names matching .ctx/02-architecture-and-stack.md section 3.2.
const (
	HeaderEdgeTs       = "X-FD-Edge-Ts"
	HeaderEdgeSig      = "X-FD-Edge-Sig"
	HeaderJA4          = "X-FD-JA4"
	HeaderJA4H         = "X-FD-JA4H"
	HeaderH2           = "X-FD-H2"
	HeaderJA4T         = "X-FD-JA4T"
	HeaderTCPTTL       = "X-FD-TCP-TTL"
	HeaderTCPRTTUS     = "X-FD-TCP-RTT-US"
	HeaderTLSRTTUS     = "X-FD-TLS-RTT-US"
	HeaderIPHMAC       = "X-FD-IP-HMAC"
	HeaderIPSubnetHMAC = "X-FD-IP-SUBNET-HMAC"
	HeaderASN          = "X-FD-ASN"
	HeaderASNType      = "X-FD-ASN-TYPE"
	HeaderGeoCC                 = "X-FD-GEO-CC"
	HeaderGeoRegion             = "X-FD-GEO-REGION"
	HeaderVerifiedAgent         = "X-FD-Verified-Agent"
	HeaderVerifiedAgentCategory = "X-FD-Verified-Agent-Category"
	HeaderVerifiedAgentMethod   = "X-FD-Verified-Agent-Method"
	HeaderTransientIP           = "X-FD-Transient-IP"
)

// CanonicalHeaderKeys lists the exact sorted lowercase header keys covered by X-FD-Edge-Sig.
var CanonicalHeaderKeys = []string{
	"x-fd-asn",
	"x-fd-asn-type",
	"x-fd-edge-ts",
	"x-fd-geo-cc",
	"x-fd-geo-region",
	"x-fd-h2",
	"x-fd-ip-hmac",
	"x-fd-ip-subnet-hmac",
	"x-fd-ja4",
	"x-fd-ja4h",
	"x-fd-ja4t",
	"x-fd-tcp-rtt-us",
	"x-fd-tcp-ttl",
	"x-fd-tls-rtt-us",
	"x-fd-verified-agent",
	"x-fd-verified-agent-category",
	"x-fd-verified-agent-method",
}

// reservedExactHeaders are unconditionally stripped from untrusted client requests.
var reservedExactHeaders = map[string]struct{}{
	"x-fd-ja4":                     {},
	"x-fd-ja4h":                    {},
	"x-fd-h2":                      {},
	"x-fd-ja4t":                    {},
	"x-fd-tcp-ttl":                 {},
	"x-fd-tcp-rtt-us":              {},
	"x-fd-tls-rtt-us":              {},
	"x-fd-ip-hmac":                 {},
	"x-fd-ip-subnet-hmac":          {},
	"x-fd-asn":                     {},
	"x-fd-asn-type":                {},
	"x-fd-geo-cc":                  {},
	"x-fd-geo-region":              {},
	"x-fd-verified-agent":          {},
	"x-fd-verified-agent-category": {},
	"x-fd-verified-agent-method":   {},
	"x-fd-transient-ip":            {},
}

// Metadata contains ingress-captured transport signals to be signed and forwarded upstream.
type Metadata struct {
	ClientIP              net.IP
	JA4                   string
	JA4H                  string
	H2                    string
	JA4T                  string
	TCPTTL                uint8
	HasTCPTTL             bool
	TCPRTTUS              uint32
	HasTCPRTTUS           bool
	TLSRTTUS              uint32
	HasTLSRTTUS           bool
	ASN                   uint32
	ASNType               string
	GeoCC                 string
	GeoRegion             string
	VerifiedAgent         string
	VerifiedAgentCategory string
	VerifiedAgentMethod   string
	Timestamp             time.Time
}

// Signer strips spoofed client headers, computes privacy-preserving IP/subnet HMACs,
// and attaches HMAC-SHA256-authenticated X-FD-Edge-* headers.
type Signer struct {
	edgeHMACKey     []byte
	dailyIPSalt     []byte
	tenantPepper    []byte
	passTransientIP bool
}

// New constructs a Signer with the configured HMAC secrets.
func New(edgeHMACKey, dailyIPSalt, tenantPepper string, passTransientIP bool) *Signer {
	return &Signer{
		edgeHMACKey:     []byte(edgeHMACKey),
		dailyIPSalt:     []byte(dailyIPSalt),
		tenantPepper:    []byte(tenantPepper),
		passTransientIP: passTransientIP,
	}
}

// StripClientEdgeHeaders removes ALL client-supplied X-FD-Edge-* headers and any
// reserved internal ingress metadata headers so clients cannot spoof signals.
func StripClientEdgeHeaders(h http.Header) {
	for k := range h {
		lk := strings.ToLower(k)
		if strings.HasPrefix(lk, "x-fd-edge-") {
			delete(h, k)
			continue
		}
		if _, reserved := reservedExactHeaders[lk]; reserved {
			delete(h, k)
		}
	}
}

// ComputeIPHMAC returns unpadded base64url(HMAC-SHA256(dailySalt, canonicalIP)).
func (s *Signer) ComputeIPHMAC(ip net.IP) string {
	canon := CanonicalIP(ip)
	if canon == "" {
		return ""
	}
	return hmacB64URL(s.dailyIPSalt, canon)
}

// ComputeSubnetHMAC returns unpadded base64url(HMAC-SHA256(tenantPepper, subnetCIDR))
// using /24 for IPv4 and /48 for IPv6.
func (s *Signer) ComputeSubnetHMAC(ip net.IP) string {
	subnet := SubnetCIDR(ip)
	if subnet == "" {
		return ""
	}
	return hmacB64URL(s.tenantPepper, subnet)
}

// Apply strips spoofed headers, populates ingress metadata headers, computes the
// canonical string, and signs it with X-FD-Edge-Ts and X-FD-Edge-Sig.
func (s *Signer) Apply(h http.Header, m Metadata) {
	StripClientEdgeHeaders(h)

	ts := m.Timestamp
	if ts.IsZero() {
		ts = time.Now()
	}
	tsStr := strconv.FormatInt(ts.UnixMilli(), 10)

	ipHMAC := s.ComputeIPHMAC(m.ClientIP)
	subnetHMAC := s.ComputeSubnetHMAC(m.ClientIP)

	var ttlStr, tcpRTTStr, tlsRTTStr, asnStr string
	if m.HasTCPTTL && m.TCPTTL > 0 {
		ttlStr = strconv.Itoa(int(m.TCPTTL))
	}
	if m.HasTCPRTTUS {
		tcpRTTStr = strconv.FormatUint(uint64(m.TCPRTTUS), 10)
	}
	if m.HasTLSRTTUS {
		tlsRTTStr = strconv.FormatUint(uint64(m.TLSRTTUS), 10)
	}
	if m.ASN > 0 {
		asnStr = strconv.FormatUint(uint64(m.ASN), 10)
	}

	setIfNonEmpty := func(name, val string) {
		val = sanitizeHeaderValue(val)
		if val != "" {
			h.Set(name, val)
		}
	}

	h.Set(HeaderEdgeTs, tsStr)
	setIfNonEmpty(HeaderJA4, m.JA4)
	setIfNonEmpty(HeaderJA4H, m.JA4H)
	setIfNonEmpty(HeaderH2, m.H2)
	setIfNonEmpty(HeaderJA4T, m.JA4T)
	setIfNonEmpty(HeaderTCPTTL, ttlStr)
	setIfNonEmpty(HeaderTCPRTTUS, tcpRTTStr)
	setIfNonEmpty(HeaderTLSRTTUS, tlsRTTStr)
	setIfNonEmpty(HeaderIPHMAC, ipHMAC)
	setIfNonEmpty(HeaderIPSubnetHMAC, subnetHMAC)
	setIfNonEmpty(HeaderASN, asnStr)
	setIfNonEmpty(HeaderASNType, m.ASNType)
	setIfNonEmpty(HeaderGeoCC, m.GeoCC)
	setIfNonEmpty(HeaderGeoRegion, m.GeoRegion)
	setIfNonEmpty(HeaderVerifiedAgent, m.VerifiedAgent)
	setIfNonEmpty(HeaderVerifiedAgentCategory, m.VerifiedAgentCategory)
	setIfNonEmpty(HeaderVerifiedAgentMethod, m.VerifiedAgentMethod)

	canonical := BuildCanonicalString(h)
	h.Set(HeaderEdgeSig, s.signCanonical(canonical))

	// X-FD-Transient-IP is strictly RAM-only for SmartCaptcha /validate and never signed/logged.
	if s.passTransientIP {
		if canonIP := CanonicalIP(m.ClientIP); canonIP != "" {
			h.Set(HeaderTransientIP, canonIP)
		}
	}
}

// BuildCanonicalString constructs the deterministic sorted lowercase key:value string
// joined by "\n" (no trailing newline) across CanonicalHeaderKeys.
func BuildCanonicalString(h http.Header) string {
	var sb strings.Builder
	for i, key := range CanonicalHeaderKeys {
		if i > 0 {
			sb.WriteByte('\n')
		}
		sb.WriteString(key)
		sb.WriteByte(':')
		sb.WriteString(sanitizeHeaderValue(getHeaderCaseInsensitive(h, key)))
	}
	return sb.String()
}

// Verify checks X-FD-Edge-Ts skew and X-FD-Edge-Sig HMAC-SHA256 in constant time.
func (s *Signer) Verify(h http.Header, now time.Time, maxSkew time.Duration) error {
	for _, key := range CanonicalHeaderKeys {
		if countHeaderValuesCaseInsensitive(h, key) > 1 {
			return fmt.Errorf("signer: duplicate header values for %s", key)
		}
	}
	if countHeaderValuesCaseInsensitive(h, "x-fd-edge-sig") > 1 {
		return errors.New("signer: duplicate header values for x-fd-edge-sig")
	}

	tsRaw := strings.TrimSpace(getHeaderCaseInsensitive(h, "x-fd-edge-ts"))
	if tsRaw == "" {
		return errors.New("signer: missing X-FD-Edge-Ts")
	}
	tsMs, err := strconv.ParseInt(tsRaw, 10, 64)
	if err != nil {
		return errors.New("signer: invalid X-FD-Edge-Ts")
	}
	ts := time.UnixMilli(tsMs)
	diff := now.Sub(ts)
	if diff < 0 {
		diff = -diff
	}
	if maxSkew > 0 && diff > maxSkew {
		return fmt.Errorf("signer: timestamp skew %s exceeds max %s", diff, maxSkew)
	}

	gotHex := strings.ToLower(strings.TrimSpace(getHeaderCaseInsensitive(h, "x-fd-edge-sig")))
	if gotHex == "" {
		return errors.New("signer: missing X-FD-Edge-Sig")
	}
	gotBytes, err := hex.DecodeString(gotHex)
	if err != nil {
		return errors.New("signer: invalid X-FD-Edge-Sig hex")
	}

	expectedHex := s.signCanonical(BuildCanonicalString(h))
	expectedBytes, _ := hex.DecodeString(expectedHex)
	if !hmac.Equal(gotBytes, expectedBytes) {
		return errors.New("signer: signature mismatch")
	}
	return nil
}

// CanonicalIP returns the normalized IPv4 or IPv6 string (unwrapping IPv4-mapped IPv6).
func CanonicalIP(ip net.IP) string {
	if ip == nil {
		return ""
	}
	if ip4 := ip.To4(); ip4 != nil {
		return ip4.String()
	}
	ip16 := ip.To16()
	if ip16 == nil {
		return ""
	}
	return ip16.String()
}

// SubnetCIDR masks IPv4 addresses to /24 and IPv6 addresses to /48.
func SubnetCIDR(ip net.IP) string {
	if ip == nil {
		return ""
	}
	if ip4 := ip.To4(); ip4 != nil {
		masked := ip4.Mask(net.CIDRMask(24, 32))
		return masked.String() + "/24"
	}
	ip16 := ip.To16()
	if ip16 == nil {
		return ""
	}
	masked := ip16.Mask(net.CIDRMask(48, 128))
	return masked.String() + "/48"
}

func (s *Signer) signCanonical(canonical string) string {
	mac := hmac.New(sha256.New, s.edgeHMACKey)
	mac.Write([]byte(canonical))
	return hex.EncodeToString(mac.Sum(nil))
}

func hmacB64URL(key []byte, msg string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(msg))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func countHeaderValuesCaseInsensitive(h http.Header, lowerKey string) int {
	total := 0
	for k, vals := range h {
		if strings.ToLower(k) == lowerKey {
			total += len(vals)
		}
	}
	return total
}

func getHeaderCaseInsensitive(h http.Header, lowerKey string) string {
	var matched []string
	for k, vals := range h {
		if len(vals) > 0 && strings.ToLower(k) == lowerKey {
			matched = append(matched, k)
		}
	}
	if len(matched) == 0 {
		return ""
	}
	if len(matched) > 1 {
		sort.Strings(matched)
	}
	return h[matched[0]][0]
}

func sanitizeHeaderValue(v string) string {
	// Strip CR/LF and Unicode line-break controls (U+0085 NEL, U+2028 LS, U+2029 PS),
	// then trim Unicode whitespace plus U+FEFF (BOM) to match TS buildCanonicalEdgeSigningString byte-for-byte.
	v = strings.Map(func(r rune) rune {
		switch r {
		case '\r', '\n', '\u0085', '\u2028', '\u2029':
			return -1
		default:
			return r
		}
	}, v)
	return strings.TrimFunc(v, func(r rune) bool {
		return unicode.IsSpace(r) || r == '\ufeff'
	})
}
