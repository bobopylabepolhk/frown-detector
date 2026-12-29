package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"frown-detector/tls-ingress/internal/config"
	"frown-detector/tls-ingress/internal/signer"
	"frown-detector/tls-ingress/internal/verifiedbot"
)

func TestAdversarial_ClientSpoofVerifiedAgentHeaders_And_ConnectionTrick(t *testing.T) {
	var captured http.Header
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		captured = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	u, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		ListenAddr:          "127.0.0.1:0",
		UpstreamURL:         u,
		InternalEdgeHMACKey: "test-edge-secret-key-0123456789ab",
		DailyIPSalt:         "test-daily-salt-0123456789abcdef",
		TenantPepper:        "test-tenant-pepper-0123456789abc",
		UpstreamTimeout:     5 * time.Second,
		TLSHandshakeTimeout: 5 * time.Second,
		ReadHeaderTimeout:   5 * time.Second,
		ReadTimeout:         5 * time.Second,
		WriteTimeout:        5 * time.Second,
		IdleTimeout:         5 * time.Second,
		MaxHeaderBytes:      1 << 20,
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	srv := NewServer(cfg, nil, logger)

	vb := verifiedbot.New(verifiedbot.Options{EnableFCrDNS: false})
	if err := vb.AddCIDRRule("OAI-SearchBot", verifiedbot.CategorySearchCrawler, []string{"oai-searchbot"}, "203.0.113.0/24"); err != nil {
		t.Fatal(err)
	}
	srv.SetVerifiedBotVerifier(vb)

	// 1. Spoofed verified-agent headers (mixed-case, duplicates, non-canonical keys) + Connection hop-by-hop trick.
	req := httptest.NewRequest(http.MethodPost, "http://guard.client.ru/v1/verify", strings.NewReader(`{}`))
	req.RemoteAddr = "198.51.100.25:44444"
	req.Header["x-fd-verified-agent"] = []string{"FakeGooglebot", "FakeOpenAI"}
	req.Header["X-Fd-Verified-Agent-Category"] = []string{"user_action_agent"}
	req.Header["X-FD-VERIFIED-AGENT-METHOD"] = []string{"web_bot_auth"}
	req.Header.Add("Connection", "X-FD-Verified-Agent, X-FD-Verified-Agent-Category, X-FD-Verified-Agent-Method, X-FD-Edge-Sig")

	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", rec.Code)
	}
	for _, h := range []string{
		signer.HeaderVerifiedAgent,
		signer.HeaderVerifiedAgentCategory,
		signer.HeaderVerifiedAgentMethod,
	} {
		if got := captured.Get(h); got != "" {
			t.Errorf("SECURITY: spoofed %s survived strip: %q", h, got)
		}
	}
	// Verify non-canonical map keys were ALSO stripped.
	for k, vals := range captured {
		lk := strings.ToLower(k)
		if strings.HasPrefix(lk, "x-fd-verified-agent") && len(vals) > 0 {
			t.Errorf("SECURITY: non-canonical spoofed key %q survived strip: %v", k, vals)
		}
	}
	if captured.Get(signer.HeaderEdgeSig) == "" {
		t.Errorf("SECURITY: client Connection header stripped ingress X-FD-Edge-Sig")
	}

	// 2. Real verified CIDR bot: client tries to strip X-FD-Verified-Agent* via Connection header.
	req2 := httptest.NewRequest(http.MethodGet, "http://guard.client.ru/v1/verify", nil)
	req2.RemoteAddr = "203.0.113.42:55555"
	req2.Header.Set("User-Agent", "Mozilla/5.0 (compatible; OAI-SearchBot/1.0)")
	req2.Header.Add("connection", "X-FD-Verified-Agent, X-FD-Verified-Agent-Category, X-FD-Verified-Agent-Method")
	req2.Header["X-FD-Verified-Agent"] = []string{"SpoofedOverride"}

	rec2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for verified bot, got %d", rec2.Code)
	}
	if got := captured.Get(signer.HeaderVerifiedAgent); got != "OAI-SearchBot" {
		t.Errorf("expected OAI-SearchBot, got %q", got)
	}
	if got := captured.Get(signer.HeaderVerifiedAgentCategory); got != verifiedbot.CategorySearchCrawler {
		t.Errorf("expected %s, got %q", verifiedbot.CategorySearchCrawler, got)
	}
	if got := captured.Get(signer.HeaderVerifiedAgentMethod); got != verifiedbot.MethodCIDRFeed {
		t.Errorf("expected %s, got %q", verifiedbot.MethodCIDRFeed, got)
	}

	// Signature must verify cleanly with the verified-agent headers included.
	sig := signer.New(cfg.InternalEdgeHMACKey, cfg.DailyIPSalt, cfg.TenantPepper, false)
	if err := sig.Verify(captured, time.Now(), 5*time.Second); err != nil {
		t.Errorf("edge signature failed verification on verified bot request: %v", err)
	}

	// Zero-PII log check.
	logs := logBuf.String()
	for _, rawIP := range []string{"198.51.100.25", "203.0.113.42"} {
		if strings.Contains(logs, rawIP) {
			t.Errorf("SECURITY: raw IP %s leaked into logs", rawIP)
		}
	}
	_ = io.Discard
}

func TestAdversarial_CrossLanguage_17KeyParityWithVerifiedAgent(t *testing.T) {
	if len(signer.CanonicalHeaderKeys) != 17 {
		t.Fatalf("expected 17 CanonicalHeaderKeys, got %d: %v", len(signer.CanonicalHeaderKeys), signer.CanonicalHeaderKeys)
	}

	normalizeTSPath, err := filepath.Abs(filepath.Join("..", "..", "..", "..", "packages", "shared-types", "dist", "normalize.js"))
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name  string
		input map[string]string
	}{
		{
			name: "full_17_keys_with_verified_agent",
			input: map[string]string{
				"ts":                    "1766789000000",
				"asn":                   "14061",
				"asnType":               "datacenter",
				"geoCc":                 "RU",
				"geoRegion":             "RU-MOW",
				"h2":                    "1:65536;2:0|15663105|0|m,a,s,p",
				"ipHmac":                "ip-hmac-abc",
				"ipSubnetHmac":          "sub-hmac-xyz",
				"ja4":                   "t13d1516h2_8daaf6152771_e5627efa2ab1",
				"ja4h":                  "po20nn100000_000000000000",
				"ja4t":                  "64240_2-4-8-1-3_1460_7",
				"tcpRttUs":              "12000",
				"tcpTtl":                "64",
				"tlsRttUs":              "18000",
				"verifiedAgent":         "OAI-SearchBot",
				"verifiedAgentCategory": "search_crawler",
				"verifiedAgentMethod":   "cidr_feed",
			},
		},
		{
			name: "verified_agent_crlf_and_bom_and_spaces",
			input: map[string]string{
				"ts":                    "1766789000000",
				"verifiedAgent":         " \ufeff\tOpenAI\r\n-Operator  ",
				"verifiedAgentCategory": "user_action_agent\r\n",
				"verifiedAgentMethod":   " web_bot_auth\n",
			},
		},
		{
			name: "verified_agent_nel_u0085_whitespace_parity",
			input: map[string]string{
				"ts":                    "1766789000000",
				"verifiedAgent":         "\u0085EvilBot\u0085",
				"verifiedAgentCategory": "geo_crawler",
				"verifiedAgentMethod":   "fcrdns",
			},
		},
		{
			name: "verified_agent_control_chars",
			input: map[string]string{
				"ts":                    "1766789000000",
				"verifiedAgent":         "Bot\x00Name\x1b[31m",
				"verifiedAgentCategory": "ad_verifier",
				"verifiedAgentMethod":   "cidr_feed",
			},
		},
	}

	tsToHeader := map[string]string{
		"ts":                    signer.HeaderEdgeTs,
		"asn":                   signer.HeaderASN,
		"asnType":               signer.HeaderASNType,
		"geoCc":                 signer.HeaderGeoCC,
		"geoRegion":             signer.HeaderGeoRegion,
		"h2":                    signer.HeaderH2,
		"ipHmac":                signer.HeaderIPHMAC,
		"ipSubnetHmac":          signer.HeaderIPSubnetHMAC,
		"ja4":                   signer.HeaderJA4,
		"ja4h":                  signer.HeaderJA4H,
		"ja4t":                  signer.HeaderJA4T,
		"tcpRttUs":              signer.HeaderTCPRTTUS,
		"tcpTtl":                signer.HeaderTCPTTL,
		"tlsRttUs":              signer.HeaderTLSRTTUS,
		"verifiedAgent":         signer.HeaderVerifiedAgent,
		"verifiedAgentCategory": signer.HeaderVerifiedAgentCategory,
		"verifiedAgentMethod":   signer.HeaderVerifiedAgentMethod,
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hdr := make(http.Header)
			for k, v := range tc.input {
				hdr.Set(tsToHeader[k], v)
			}
			goCanonical := signer.BuildCanonicalString(hdr)

			payloadJSON, _ := json.Marshal(tc.input)
			script := `import { buildCanonicalEdgeSigningString } from 'file:///` + filepath.ToSlash(normalizeTSPath) + `'; console.log(JSON.stringify(buildCanonicalEdgeSigningString(JSON.parse(process.argv[1]))));`
			cmd := exec.Command("node", "--input-type=module", "-e", script, string(payloadJSON))
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("node failed: %v", err)
			}
			var tsCanonical string
			if err := json.Unmarshal(bytes.TrimSpace(out), &tsCanonical); err != nil {
				t.Fatalf("decode node output failed: %v (%s)", err, string(out))
			}

			if goCanonical != tsCanonical {
				t.Fatalf("BUG: Go vs TS canonical string mismatch for %s:\n  GO: %q\n  TS: %q", tc.name, goCanonical, tsCanonical)
			}
		})
	}
}
