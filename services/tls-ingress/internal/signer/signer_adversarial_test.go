package signer

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	testEdgeKey  = "edge-secret-key-0123456789abcdef"
	testDaily    = "daily-ip-salt-0123456789abcdefgh"
	testPepper   = "tenant-pepper-0123456789abcdefgh"
	canaryIPv4   = "203.0.113.77"
	canaryIPv6   = "2001:db8:cafe::42"
)

func newTestSigner(passTransient bool) *Signer {
	return New(testEdgeKey, testDaily, testPepper, passTransient)
}

// TestStripClientEdgeHeaders_CanonicalAndCaseVariants verifies standard canonical keys.
func TestStripClientEdgeHeaders_CanonicalAndCaseVariants(t *testing.T) {
	h := http.Header{}
	forged := []string{
		"X-FD-Edge-Ts", "X-FD-Edge-Sig", "X-FD-Edge-Custom", "X-Fd-Edge-Foo",
		"X-FD-JA4", "X-FD-JA4H", "X-FD-H2", "X-FD-JA4T",
		"X-FD-TCP-TTL", "X-FD-TCP-RTT-US", "X-FD-TLS-RTT-US",
		"X-FD-IP-HMAC", "X-FD-IP-SUBNET-HMAC",
		"X-FD-ASN", "X-FD-ASN-TYPE", "X-FD-GEO-CC", "X-FD-GEO-REGION",
		"X-FD-Verified-Agent", "X-FD-Verified-Agent-Category", "X-FD-Verified-Agent-Method",
		"X-FD-Transient-IP",
	}
	for _, k := range forged {
		h.Add(k, "forged-1")
		h.Add(k, "forged-2")
	}
	h.Set("X-Client-Keep", "legit")

	StripClientEdgeHeaders(h)

	for k, v := range h {
		lk := strings.ToLower(k)
		if strings.HasPrefix(lk, "x-fd-edge-") || (strings.HasPrefix(lk, "x-fd-") && lk != "x-fd-token" && lk != "x-fd-did") {
			t.Errorf("forged header survived StripClientEdgeHeaders: %q = %v", k, v)
		}
	}
	if h.Get("X-Client-Keep") != "legit" {
		t.Errorf("unrelated header X-Client-Keep was removed")
	}
}

// TestStripClientEdgeHeaders_NonCanonicalMapKeys targets a classic Go http.Header.Del bug:
// h.Del(k) canonicalizes k before deleting, so raw non-canonical keys survive!
func TestStripClientEdgeHeaders_NonCanonicalMapKeys(t *testing.T) {
	h := http.Header{
		"x-fd-edge-sig":     []string{"deadbeef"},
		"x-fd-edge-ts":      []string{"9999999999999"},
		"x-fd-edge-evil":    []string{"injected"},
		"X-FD-JA4":          []string{"forged_ja4"},
		"x-fd-ja4":          []string{"forged_ja4_lower"},
		"X-FD-Transient-IP":            []string{"1.2.3.4"},
		"x-fd-asn":                     []string{"1337"},
		"x-fd-verified-agent":          []string{"Googlebot"},
		"x-fd-verified-agent-category": []string{"search_crawler"},
		"x-fd-verified-agent-method":   []string{"fcrdns"},
		"X-Keep-Me":                    []string{"ok"},
	}

	StripClientEdgeHeaders(h)

	for k, v := range h {
		if strings.HasPrefix(strings.ToLower(k), "x-fd-") {
			t.Errorf("BUG: non-canonical forged header survived StripClientEdgeHeaders: map key %q = %v", k, v)
		}
	}
	if len(h["X-Keep-Me"]) != 1 || h["X-Keep-Me"][0] != "ok" {
		t.Errorf("X-Keep-Me was unexpectedly modified: %v", h["X-Keep-Me"])
	}
}

// TestApply_LeavesNonCanonicalSpoofedKeysInHeaderMap verifies Apply does not leave
// non-canonical spoofed keys alongside newly signed canonical headers.
func TestApply_LeavesNonCanonicalSpoofedKeysInHeaderMap(t *testing.T) {
	s := newTestSigner(false)
	h := http.Header{
		"x-fd-ja4":          []string{"spoofed_ja4"},
		"x-fd-edge-sig":     []string{"spoofed_sig"},
		"X-FD-Transient-IP": []string{"10.0.0.1"},
	}
	s.Apply(h, Metadata{
		ClientIP:  net.ParseIP(canaryIPv4),
		JA4:       "t13d1516h2_8daaf6152771_e5627efa2ab1",
		Timestamp: time.Now(),
	})

	for k, v := range h {
		if strings.ToLower(k) == "x-fd-ja4" && k != http.CanonicalHeaderKey("x-fd-ja4") {
			t.Errorf("BUG: spoofed non-canonical key %q=%v survived Apply alongside real header", k, v)
		}
		if strings.ToLower(k) == "x-fd-transient-ip" {
			t.Errorf("BUG: spoofed transient IP key %q=%v survived Apply with passTransientIP=false", k, v)
		}
		if strings.ToLower(k) == "x-fd-edge-sig" && k != http.CanonicalHeaderKey("x-fd-edge-sig") {
			t.Errorf("BUG: spoofed non-canonical sig key %q=%v survived Apply", k, v)
		}
	}
}

// TestGetHeaderCaseInsensitive_DuplicateMapKeysDeterminism exposes non-deterministic
// map iteration in getHeaderCaseInsensitive / BuildCanonicalString.
func TestGetHeaderCaseInsensitive_DuplicateMapKeysDeterminism(t *testing.T) {
	h := http.Header{
		"X-Fd-Ja4": []string{"good_ja4"},
		"x-fd-ja4": []string{"evil_ja4"},
	}
	seen := map[string]bool{}
	for i := 0; i < 100; i++ {
		c := BuildCanonicalString(h)
		for _, line := range strings.Split(c, "\n") {
			if strings.HasPrefix(line, "x-fd-ja4:") {
				seen[line] = true
			}
		}
	}
	if len(seen) > 1 {
		t.Errorf("BUG: BuildCanonicalString is non-deterministic with duplicate differently-cased keys: %v", seen)
	}
}

// TestVerify_DuplicateHeaderValuesSmuggling tests that a header with two values
// doesn't allow the second (unsigned) value to sneak past Verify.
func TestVerify_DuplicateHeaderValuesSmuggling(t *testing.T) {
	s := newTestSigner(false)
	now := time.Now()
	h := http.Header{}
	s.Apply(h, Metadata{
		ClientIP:  net.ParseIP(canaryIPv4),
		JA4:       "t13d1516h2_good_good",
		ASN:       25159,
		ASNType:   "mobile_cgnat",
		Timestamp: now,
	})
	// Append an attacker-controlled second value to a signed header.
	h.Add(HeaderJA4, "t13d1516h2_evil_evil")
	h.Add(HeaderASN, "16509")

	if err := s.Verify(h, now, 5*time.Second); err == nil {
		t.Errorf("SECURITY: Verify accepted header slice with unsigned extra values: %v, %v", h.Values(HeaderJA4), h.Values(HeaderASN))
	}
}

// TestVerify_NonCanonicalTsHeader verifies Verify handles lowercase/non-canonical X-FD-Edge-Ts
// consistently with BuildCanonicalString.
func TestVerify_NonCanonicalTsHeader(t *testing.T) {
	s := newTestSigner(false)
	now := time.Now()
	h := http.Header{}
	s.Apply(h, Metadata{
		ClientIP:  net.ParseIP(canaryIPv4),
		JA4:       "t13d1516h2_aaaa_bbbb",
		Timestamp: now,
	})
	// Move canonical keys to lowercase (as some custom header maps / raw HTTP/2 adapters do).
	raw := http.Header{}
	for k, v := range h {
		raw[strings.ToLower(k)] = v
	}
	if err := s.Verify(raw, now, 5*time.Second); err != nil {
		t.Errorf("BUG: Verify failed on valid lowercase headers while BuildCanonicalString is case-insensitive: %v", err)
	}
}

// TestCrossLanguage_BuildCanonicalStringMatchesTypeScript invokes node against the real
// packages/shared-types/src/normalize.ts and compares byte-for-byte with Go BuildCanonicalString
// and HMAC-SHA256 output.
func TestCrossLanguage_BuildCanonicalStringMatchesTypeScript(t *testing.T) {
	nodePath, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed; skipping TS cross-check")
	}

	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate test file path")
	}
	repoRoot := filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", "..", "..", ".."))
	normalizeTS := filepath.Join(repoRoot, "packages", "shared-types", "src", "normalize.ts")

	fixtures := []struct {
		name string
		meta Metadata
	}{
		{
			name: "full_populated",
			meta: Metadata{
				ClientIP:    net.ParseIP(canaryIPv4),
				JA4:         "t13d1516h2_8daaf6152771_e5627efa2ab1",
				JA4H:        "po20nn09ruru_a1b2c3d4e5f6_000000000000_000000000000",
				H2:          "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p",
				JA4T:        "64240_2-4-8-1-3_1460_7",
				TCPTTL:      128,
				HasTCPTTL:   true,
				TCPRTTUS:    14200,
				HasTCPRTTUS: true,
				TLSRTTUS:    189000,
				HasTLSRTTUS: true,
				ASN:                   25159,
				ASNType:               "mobile_cgnat",
				GeoCC:                 "RU",
				GeoRegion:             "MOW",
				VerifiedAgent:         "YandexBot",
				VerifiedAgentCategory: "search_crawler",
				VerifiedAgentMethod:   "fcrdns",
				Timestamp:             time.UnixMilli(1766789012345),
			},
		},
		{
			name: "sparse_with_zero_rtt_and_crlf",
			meta: Metadata{
				ClientIP:    net.ParseIP(canaryIPv6),
				JA4:         "  t13i000000_abc\r\ndef  ",
				TCPRTTUS:    0,
				HasTCPRTTUS: true,
				TLSRTTUS:    0,
				HasTLSRTTUS: false,
				ASN:         0,
				ASNType:     "unknown",
				Timestamp:   time.UnixMilli(1766789012999),
			},
		},
		{
			name: "bom_whitespace_edge",
			meta: Metadata{
				ClientIP:  nil,
				JA4:       "\ufefft13d_bom\ufeff",
				GeoCC:     "RU",
				Timestamp: time.UnixMilli(1766789013000),
			},
		},
	}

	s := newTestSigner(true)

	for _, fx := range fixtures {
		t.Run(fx.name, func(t *testing.T) {
			h := http.Header{}
			s.Apply(h, fx.meta)
			goCanonical := BuildCanonicalString(h)
			goSig := h.Get(HeaderEdgeSig)

			// Build TS EdgeIngressSigningInput mirroring the metadata values passed in.
			tsInput := map[string]any{
				"ts":                    strconv.FormatInt(fx.meta.Timestamp.UnixMilli(), 10),
				"ja4":                   fx.meta.JA4,
				"ja4h":                  fx.meta.JA4H,
				"h2":                    fx.meta.H2,
				"ja4t":                  fx.meta.JA4T,
				"ipHmac":                s.ComputeIPHMAC(fx.meta.ClientIP),
				"ipSubnetHmac":          s.ComputeSubnetHMAC(fx.meta.ClientIP),
				"asnType":               fx.meta.ASNType,
				"geoCc":                 fx.meta.GeoCC,
				"geoRegion":             fx.meta.GeoRegion,
				"verifiedAgent":         fx.meta.VerifiedAgent,
				"verifiedAgentCategory": fx.meta.VerifiedAgentCategory,
				"verifiedAgentMethod":   fx.meta.VerifiedAgentMethod,
			}
			if fx.meta.HasTCPTTL && fx.meta.TCPTTL > 0 {
				tsInput["tcpTtl"] = fx.meta.TCPTTL
			}
			if fx.meta.HasTCPRTTUS {
				tsInput["tcpRttUs"] = fx.meta.TCPRTTUS
			}
			if fx.meta.HasTLSRTTUS {
				tsInput["tlsRttUs"] = fx.meta.TLSRTTUS
			}
			if fx.meta.ASN > 0 {
				tsInput["asn"] = fx.meta.ASN
			}
			inputJSON, err := json.Marshal(tsInput)
			if err != nil {
				t.Fatal(err)
			}

			tsURL := "file:///" + filepath.ToSlash(normalizeTS)
			script := fmt.Sprintf(`
import crypto from 'node:crypto';
import { buildCanonicalEdgeSigningString } from %q;
const input = %s;
const canonical = buildCanonicalEdgeSigningString(input);
const sig = crypto.createHmac('sha256', %q).update(canonical, 'utf8').digest('hex');
process.stdout.write(JSON.stringify({ canonical, sig }));
`, tsURL, string(inputJSON), testEdgeKey)

			cmd := exec.Command(nodePath, "--experimental-strip-types", "--input-type=module", "-e", script)
			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			if err := cmd.Run(); err != nil {
				t.Fatalf("node execution failed: %v\nstderr: %s", err, stderr.String())
			}

			var out struct {
				Canonical string `json:"canonical"`
				Sig       string `json:"sig"`
			}
			if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
				t.Fatalf("invalid JSON from node: %v (raw: %q)", err, stdout.String())
			}

			if goCanonical != out.Canonical {
				t.Errorf("canonical string mismatch:\n  GO: %q\n  TS: %q", goCanonical, out.Canonical)
			}
			if goSig != out.Sig {
				t.Errorf("HMAC-SHA256 mismatch:\n  GO: %s\n  TS: %s", goSig, out.Sig)
			}
		})
	}
}

// TestVerify_ClockSkewReplayAndTamper verifies clock skew boundaries, secret mismatch, and single-byte tamper.
func TestVerify_ClockSkewReplayAndTamper(t *testing.T) {
	s := newTestSigner(false)
	wrong := New("different-edge-key-0123456789abc", testDaily, testPepper, false)
	base := time.UnixMilli(1766789012345)

	makeHeaders := func(ts time.Time) http.Header {
		h := http.Header{}
		s.Apply(h, Metadata{
			ClientIP:  net.ParseIP(canaryIPv4),
			JA4:       "t13d1516h2_8daaf6152771_e5627efa2ab1",
			ASN:       25159,
			ASNType:   "mobile_cgnat",
			GeoCC:     "RU",
			GeoRegion: "MOW",
			Timestamp: ts,
		})
		return h
	}

	cases := []struct {
		name    string
		offset  time.Duration
		wantErr bool
	}{
		{"exact", 0, false},
		{"past_4999ms", -4999 * time.Millisecond, false},
		{"past_5000ms_boundary", -5000 * time.Millisecond, false},
		{"past_5001ms", -5001 * time.Millisecond, true},
		{"future_4999ms", 4999 * time.Millisecond, false},
		{"future_5000ms_boundary", 5000 * time.Millisecond, false},
		{"future_5001ms", 5001 * time.Millisecond, true},
		{"replay_10s_past", -10 * time.Second, true},
		{"future_10s", 10 * time.Second, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := makeHeaders(base.Add(tc.offset))
			err := s.Verify(h, base, 5*time.Second)
			if (err != nil) != tc.wantErr {
				t.Errorf("offset %v: got err=%v, wantErr=%v", tc.offset, err, tc.wantErr)
			}
		})
	}

	// Secret mismatch
	if err := wrong.Verify(makeHeaders(base), base, 5*time.Second); err == nil {
		t.Error("expected error on secret mismatch")
	}

	// Tamper every signed header
	for _, key := range CanonicalHeaderKeys {
		h := makeHeaders(base)
		orig := h.Get(key)
		if key == "x-fd-edge-ts" {
			h.Set(key, strconv.FormatInt(base.UnixMilli()+1, 10))
		} else {
			h.Set(key, orig+"x")
		}
		if err := s.Verify(h, base, 5*time.Second); err == nil {
			t.Errorf("tampering %s was NOT detected by Verify", key)
		}
	}

	// Transient IP exclusion
	hNoIP := makeHeaders(base)
	sigBefore := hNoIP.Get(HeaderEdgeSig)
	hNoIP.Set(HeaderTransientIP, canaryIPv4)
	if hNoIP.Get(HeaderEdgeSig) != sigBefore {
		t.Fatal("sig changed unexpectedly")
	}
	if err := s.Verify(hNoIP, base, 5*time.Second); err != nil {
		t.Errorf("adding X-FD-Transient-IP must not invalidate signature: %v", err)
	}

	// Malformed timestamps
	for _, badTS := range []string{"", "abc", "1766789012345.0", "0", "-1", "9223372036854775807", "-9223372036854775808"} {
		h := makeHeaders(base)
		h.Set(HeaderEdgeTs, badTS)
		if err := s.Verify(h, base, 5*time.Second); err == nil {
			t.Errorf("expected error for malformed X-FD-Edge-Ts %q", badTS)
		}
	}

	// Malformed signatures
	for _, badSig := range []string{"", "not-hex", "00", strings.Repeat("a", 63), strings.Repeat("a", 65), strings.Repeat("0", 64)} {
		h := makeHeaders(base)
		h.Set(HeaderEdgeSig, badSig)
		if err := s.Verify(h, base, 5*time.Second); err == nil {
			t.Errorf("expected error for malformed X-FD-Edge-Sig %q", badSig)
		}
	}
}

// TestCanonicalIP_And_SubnetHMAC_EdgeCases tests IPv4/IPv6/IPv4-mapped/invalid IP edge cases.
func TestCanonicalIP_And_SubnetHMAC_EdgeCases(t *testing.T) {
	s := newTestSigner(true)

	// IPv4 /24 grouping
	ipA := net.ParseIP("198.51.100.12")
	ipB := net.ParseIP("198.51.100.244")
	ipC := net.ParseIP("198.51.101.12")
	if s.ComputeIPHMAC(ipA) == s.ComputeIPHMAC(ipB) {
		t.Error("expected distinct IP HMACs for .12 and .244")
	}
	if s.ComputeSubnetHMAC(ipA) != s.ComputeSubnetHMAC(ipB) {
		t.Error("expected identical /24 subnet HMACs for .12 and .244")
	}
	if s.ComputeSubnetHMAC(ipA) == s.ComputeSubnetHMAC(ipC) {
		t.Error("expected distinct /24 subnet HMACs for 100.x and 101.x")
	}

	// IPv4-mapped IPv6 normalization
	ip4Mapped := net.ParseIP("::ffff:198.51.100.12")
	if CanonicalIP(ip4Mapped) != "198.51.100.12" {
		t.Errorf("expected ::ffff:198.51.100.12 -> 198.51.100.12, got %q", CanonicalIP(ip4Mapped))
	}
	if s.ComputeIPHMAC(ip4Mapped) != s.ComputeIPHMAC(ipA) {
		t.Error("IPv4-mapped IPv6 IP HMAC does not match IPv4")
	}
	if s.ComputeSubnetHMAC(ip4Mapped) != s.ComputeSubnetHMAC(ipA) {
		t.Error("IPv4-mapped IPv6 subnet HMAC does not match IPv4")
	}

	// IPv6 /48 grouping
	v6A := net.ParseIP("2001:db8:abcd:0001::1")
	v6B := net.ParseIP("2001:db8:abcd:ffff::9")
	v6C := net.ParseIP("2001:db8:abce::1")
	if s.ComputeIPHMAC(v6A) == s.ComputeIPHMAC(v6B) {
		t.Error("expected distinct IPv6 IP HMACs")
	}
	if s.ComputeSubnetHMAC(v6A) != s.ComputeSubnetHMAC(v6B) {
		t.Error("expected identical IPv6 /48 subnet HMACs")
	}
	if s.ComputeSubnetHMAC(v6A) == s.ComputeSubnetHMAC(v6C) {
		t.Error("expected distinct IPv6 /48 subnet HMACs")
	}

	// Independent secret rotation
	sDaily := New(testEdgeKey, "rotated-daily-salt-0123456789abc", testPepper, false)
	if sDaily.ComputeIPHMAC(ipA) == s.ComputeIPHMAC(ipA) {
		t.Error("daily salt rotation must change IP HMAC")
	}
	if sDaily.ComputeSubnetHMAC(ipA) != s.ComputeSubnetHMAC(ipA) {
		t.Error("daily salt rotation must NOT change subnet HMAC")
	}
	sPepper := New(testEdgeKey, testDaily, "rotated-tenant-pepper-0123456789", false)
	if sPepper.ComputeSubnetHMAC(ipA) == s.ComputeSubnetHMAC(ipA) {
		t.Error("tenant pepper rotation must change subnet HMAC")
	}
	if sPepper.ComputeIPHMAC(ipA) != s.ComputeIPHMAC(ipA) {
		t.Error("tenant pepper rotation must NOT change IP HMAC")
	}

	// Invalid non-nil net.IP slice (length 3 or 5)
	invalidIP := net.IP{1, 2, 3}
	if got := CanonicalIP(invalidIP); got != "" {
		t.Errorf("BUG: CanonicalIP(invalid net.IP{1,2,3}) returned %q instead of empty string", got)
	}
	if got := s.ComputeIPHMAC(invalidIP); got != "" {
		t.Errorf("BUG: ComputeIPHMAC(invalid net.IP{1,2,3}) returned non-empty HMAC %q", got)
	}

	// Verify exact base64url HMAC-SHA256 formula (unpadded)
	mac := hmac.New(sha256.New, []byte(testDaily))
	mac.Write([]byte("198.51.100.12"))
	wantB64 := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if got := s.ComputeIPHMAC(ipA); got != wantB64 {
		t.Errorf("IP HMAC formula mismatch: got %s, want %s", got, wantB64)
	}
	if strings.Contains(wantB64, "=") {
		t.Error("unexpected base64url padding")
	}
	mac2 := hmac.New(sha256.New, []byte(testPepper))
	mac2.Write([]byte("2001:db8:abcd::/48"))
	wantSub := base64.RawURLEncoding.EncodeToString(mac2.Sum(nil))
	if got := s.ComputeSubnetHMAC(v6A); got != wantSub {
		t.Errorf("IPv6 subnet HMAC mismatch: got %s, want %s", got, wantSub)
	}
	_ = hex.EncodeToString
}

// TestApply_CRLFTamperSanitization verifies CR/LF in metadata cannot inject headers.
func TestApply_CRLFTamperSanitization(t *testing.T) {
	s := newTestSigner(true)
	h := http.Header{}
	s.Apply(h, Metadata{
		ClientIP:  net.ParseIP(canaryIPv4),
		JA4:       "t13d_ok\r\nX-Injected: pwned",
		GeoRegion: "MOW\r\nx-fd-asn-type: mobile_cgnat",
		Timestamp: time.Now(),
	})
	if strings.ContainsAny(h.Get(HeaderJA4), "\r\n") {
		t.Errorf("CR/LF survived in X-FD-JA4: %q", h.Get(HeaderJA4))
	}
	if strings.ContainsAny(h.Get(HeaderGeoRegion), "\r\n") {
		t.Errorf("CR/LF survived in X-FD-GEO-REGION: %q", h.Get(HeaderGeoRegion))
	}
	if h.Get("X-Injected") != "" {
		t.Error("header injection occurred")
	}
}
