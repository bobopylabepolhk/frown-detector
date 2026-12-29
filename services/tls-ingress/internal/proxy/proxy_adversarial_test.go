package proxy

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"frown-detector/tls-ingress/internal/asn"
	"frown-detector/tls-ingress/internal/config"
	"frown-detector/tls-ingress/internal/ja4"
	"frown-detector/tls-ingress/internal/signer"
	"frown-detector/tls-ingress/internal/verifiedbot"
)

const (
	proxyEdgeKey = "proxy-edge-hmac-key-0123456789ab"
	proxyDaily   = "proxy-daily-ip-salt-0123456789ab"
	proxyPepper  = "proxy-tenant-pepper-0123456789ab"
	canaryIP4    = "203.0.113.77"
	canaryIP6    = "2001:db8:cafe::42"
)

func mustSelfSignedCert(t testing.TB) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "fd.client.ru"},
		DNSNames:     []string{"fd.client.ru", "a.agency.ru", "*.agency.ru"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func makeTestConfig(t testing.TB, upstreamURL string, passTransient bool, allowedHosts map[string]struct{}) *config.Config {
	t.Helper()
	u, err := url.Parse(upstreamURL)
	if err != nil {
		t.Fatal(err)
	}
	return &config.Config{
		ListenAddr:          "127.0.0.1:0",
		UpstreamURL:         u,
		InternalEdgeHMACKey: proxyEdgeKey,
		DailyIPSalt:         proxyDaily,
		TenantPepper:        proxyPepper,
		AllowedCNAMEHosts:   allowedHosts,
		PassTransientIP:     passTransient,
		ReadHeaderTimeout:   5 * time.Second,
		ReadTimeout:         15 * time.Second,
		WriteTimeout:        15 * time.Second,
		IdleTimeout:         30 * time.Second,
		TLSHandshakeTimeout: 2 * time.Second,
		UpstreamTimeout:     5 * time.Second,
		ShutdownTimeout:     3 * time.Second,
		MaxHeaderBytes:      65536,
	}
}

func startTLSServer(t testing.TB, cfg *config.Config, logger *slog.Logger) (*Server, string, func()) {
	t.Helper()
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cert := mustSelfSignedCert(t)
	tlsCfg := ja4.NewNoECHTLSConfig([]tls.Certificate{cert})
	srv := NewServer(cfg, asn.NewLocalClassifier(nil), logger)
	ln := newTLSJA4Listener(rawLn, tlsCfg, srv)

	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()

	cleanup := func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		_ = ln.Close()
		<-done
	}
	return srv, rawLn.Addr().String(), cleanup
}

type capturedUpstreamReq struct {
	Host   string
	Proto  string
	Header http.Header
	Path   string
}

// TestEndToEndTLSProxy_SpoofingStrip_H2Emission_And_HostEnforcement runs a real TLS/HTTP2
// reverse proxy flow and validates all contract guarantees.
func TestEndToEndTLSProxy_SpoofingStrip_H2Emission_And_HostEnforcement(t *testing.T) {
	var mu sync.Mutex
	var last capturedUpstreamReq
	var upstreamHits atomic.Int32

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		mu.Lock()
		last = capturedUpstreamReq{
			Host:   r.Host,
			Proto:  r.Proto,
			Header: r.Header.Clone(),
			Path:   r.URL.Path,
		}
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	cfg := makeTestConfig(t, upstream.URL, false, map[string]struct{}{
		"fd.client.ru": {},
		"*.agency.ru":  {},
	})
	_, addr, cleanup := startTLSServer(t, cfg, logger)
	defer cleanup()

	// HTTP/2 client over TLS
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
			ServerName:         "fd.client.ru",
			NextProtos:         []string{"h2", "http/1.1"},
		},
		ForceAttemptHTTP2: true,
	}
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}

	// 1. Healthz does not hit upstream
	reqH, _ := http.NewRequest("GET", "https://"+addr+"/healthz", nil)
	reqH.Host = "evil.invalid"
	respH, err := client.Do(reqH)
	if err != nil {
		t.Fatalf("healthz failed: %v", err)
	}
	_ = respH.Body.Close()
	if respH.StatusCode != 200 || upstreamHits.Load() != 0 {
		t.Errorf("healthz status=%d hits=%d, want 200 and 0 hits", respH.StatusCode, upstreamHits.Load())
	}

	// 2. Spoofed X-FD-Edge-* and reserved headers over live HTTP/2
	req, _ := http.NewRequest("POST", "https://"+addr+"/v1/collect", strings.NewReader(`{}`))
	req.Host = "fd.client.ru:8443"
	for _, k := range []string{
		"X-FD-Edge-Ts", "X-FD-Edge-Sig", "X-FD-Edge-Custom", "X-Fd-Edge-Foo",
		"X-FD-JA4", "X-FD-JA4H", "X-FD-H2", "X-FD-JA4T",
		"X-FD-TCP-TTL", "X-FD-TCP-RTT-US", "X-FD-TLS-RTT-US",
		"X-FD-IP-HMAC", "X-FD-IP-SUBNET-HMAC", "X-FD-ASN", "X-FD-ASN-TYPE",
		"X-FD-GEO-CC", "X-FD-GEO-REGION",
		"X-FD-Verified-Agent", "X-FD-Verified-Agent-Category", "X-FD-Verified-Agent-Method",
		"X-FD-Transient-IP",
		"X-Forwarded-For", "X-Real-IP",
	} {
		req.Header.Set(k, "forged-value")
	}

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("proxied H2 request failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	if resp.ProtoMajor != 2 {
		t.Errorf("expected client-side HTTP/2 negotiation, got %s", resp.Proto)
	}

	mu.Lock()
	got := last
	mu.Unlock()

	if got.Host != "fd.client.ru:8443" {
		t.Errorf("expected original Host fd.client.ru:8443, got %q", got.Host)
	}
	if got.Header.Get("X-FD-Edge-Custom") != "" || got.Header.Get("X-FD-Edge-Foo") != "" {
		t.Errorf("spoofed custom X-FD-Edge-* header leaked upstream")
	}
	if got.Header.Get("X-FD-Transient-IP") != "" {
		t.Errorf("X-FD-Transient-IP leaked when PassTransientIP=false: %q", got.Header.Get("X-FD-Transient-IP"))
	}
	if got.Header.Get("X-Forwarded-For") != "" || got.Header.Get("X-Real-IP") != "" {
		t.Errorf("raw forwarding headers leaked upstream: xff=%q xri=%q", got.Header.Get("X-Forwarded-For"), got.Header.Get("X-Real-IP"))
	}
	if got.Header.Get(signer.HeaderVerifiedAgent) != "" ||
		got.Header.Get(signer.HeaderVerifiedAgentCategory) != "" ||
		got.Header.Get(signer.HeaderVerifiedAgentMethod) != "" {
		t.Errorf("spoofed X-FD-Verified-Agent* headers leaked upstream: %q %q %q",
			got.Header.Get(signer.HeaderVerifiedAgent),
			got.Header.Get(signer.HeaderVerifiedAgentCategory),
			got.Header.Get(signer.HeaderVerifiedAgentMethod),
		)
	}
	if got.Header.Get(signer.HeaderJA4) == "" || strings.Contains(got.Header.Get(signer.HeaderJA4), "forged") {
		t.Errorf("expected real X-FD-JA4, got %q", got.Header.Get(signer.HeaderJA4))
	}
	if got.Header.Get(signer.HeaderJA4H) == "" || strings.Contains(got.Header.Get(signer.HeaderJA4H), "forged") {
		t.Errorf("expected real X-FD-JA4H, got %q", got.Header.Get(signer.HeaderJA4H))
	}

	// Verify signature
	ver := signer.New(proxyEdgeKey, proxyDaily, proxyPepper, false)
	if err := ver.Verify(got.Header, time.Now(), 5*time.Second); err != nil {
		t.Errorf("upstream HMAC verification failed: %v", err)
	}

	// CRITICAL SPEC CHECK: Live HTTP/2 request MUST emit X-FD-H2 (Akamai fingerprint)!
	if got.Header.Get(signer.HeaderH2) == "" {
		t.Errorf("BUG/SPEC-GAP: live HTTP/2 (client proto %s) request did NOT emit X-FD-H2 header to upstream!", resp.Proto)
	}

	// 3. Disallowed host & wildcard spoofing check
	for _, badHost := range []string{"evil.example", "evilagency.ru", "agency.ru", "*.agency.ru"} {
		rBad, _ := http.NewRequest("GET", "https://"+addr+"/v1/collect", nil)
		rBad.Host = badHost
		resBad, err := client.Do(rBad)
		if err != nil {
			t.Fatalf("request for bad host %q errored: %v", badHost, err)
		}
		_ = resBad.Body.Close()
		if resBad.StatusCode != http.StatusMisdirectedRequest {
			t.Errorf("SECURITY: host %q returned %d, want 421 Misdirected Request", badHost, resBad.StatusCode)
		}
	}
}

// TestConnectionHeaderHopByHopSmuggling tests whether a client sending
// `Connection: X-FD-Edge-Sig, X-FD-JA4, X-FD-IP-HMAC` causes ReverseProxy to strip
// the ingress-signed headers after Signer.Apply sets them!
func TestConnectionHeaderHopByHopSmuggling(t *testing.T) {
	var gotHeader http.Header
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeader = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	cfg := makeTestConfig(t, upstream.URL, false, nil)
	srv := NewServer(cfg, asn.NewLocalClassifier(nil), slog.New(slog.NewJSONHandler(io.Discard, nil)))
	req := httptest.NewRequest("POST", "https://fd.client.ru/v1/collect", nil)
	req.RemoteAddr = canaryIP4 + ":54321"
	req.Header.Set("Connection", "X-FD-Edge-Sig, X-FD-Edge-Ts, X-FD-JA4H, X-FD-IP-HMAC")

	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if gotHeader.Get(signer.HeaderEdgeSig) == "" {
		t.Errorf("SECURITY: client Connection header stripped X-FD-Edge-Sig before reaching upstream!")
	}
	if gotHeader.Get(signer.HeaderEdgeTs) == "" {
		t.Errorf("SECURITY: client Connection header stripped X-FD-Edge-Ts before reaching upstream!")
	}
	if gotHeader.Get(signer.HeaderJA4H) == "" {
		t.Errorf("SECURITY: client Connection header stripped X-FD-JA4H before reaching upstream!")
	}
	if gotHeader.Get(signer.HeaderIPHMAC) == "" {
		t.Errorf("SECURITY: client Connection header stripped X-FD-IP-HMAC before reaching upstream!")
	}
}

// TestZeroRawIPLogAudit captures slog JSON output AND standard log/stderr output
// across normal 200, 421, 502 upstream failure, bad TLS handshake, and raw-IP Host header.
func TestZeroRawIPLogAudit(t *testing.T) {
	var slogBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&slogBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	// Capture Go default log output (where http.Server with ErrorLog: nil writes TLS/panic errors!)
	var stdLogBuf bytes.Buffer
	origLogOut := log.Writer()
	log.SetOutput(&stdLogBuf)
	defer log.SetOutput(origLogOut)

	// Upstream returns 200 normally; closed upstream triggers 502.
	deadUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := deadUpstream.URL
	deadUpstream.Close()

	liveUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer liveUpstream.Close()

	// Helper to invoke Handler directly with canary IPv4 and IPv6 RemoteAddrs.
	for _, passTransient := range []bool{false, true} {
		for _, tc := range []struct {
			name     string
			upstream string
			remote   string
			host     string
			allowed  map[string]struct{}
		}{
			{"ok_v4", liveUpstream.URL, canaryIP4 + ":12345", "fd.client.ru", map[string]struct{}{"fd.client.ru": {}}},
			{"ok_v6", liveUpstream.URL, "[" + canaryIP6 + "]:12345", "fd.client.ru", map[string]struct{}{"fd.client.ru": {}}},
			{"421_v4", liveUpstream.URL, canaryIP4 + ":12345", "evil.invalid", map[string]struct{}{"fd.client.ru": {}}},
			{"502_v4", deadURL, canaryIP4 + ":12345", "fd.client.ru", map[string]struct{}{"fd.client.ru": {}}},
			{"502_v6", deadURL, "[" + canaryIP6 + "]:12345", "fd.client.ru", map[string]struct{}{"fd.client.ru": {}}},
			{"raw_ip_host_when_allowlist_empty", liveUpstream.URL, canaryIP4 + ":12345", canaryIP4 + ":8443", nil},
		} {
			cfg := makeTestConfig(t, tc.upstream, passTransient, tc.allowed)
			srv := NewServer(cfg, asn.NewLocalClassifier(nil), logger)
			req := httptest.NewRequest("POST", "https://"+tc.host+"/v1/collect", nil)
			req.Host = tc.host
			req.RemoteAddr = tc.remote
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
		}
	}

	// Trigger a real panic/error on http.Server itself (with ErrorLog: nil) to check stdlib log leakage.
	panicSrv := NewServer(makeTestConfig(t, liveUpstream.URL, false, nil), asn.NewLocalClassifier(nil), logger)
	panicSrv.httpServer.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic("simulated handler panic")
	})
	pLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err == nil {
		go func() { _ = panicSrv.Serve(pLn) }()
		pCli, dErr := net.DialTimeout("tcp", pLn.Addr().String(), 2*time.Second)
		if dErr == nil {
			_, _ = pCli.Write([]byte("GET / HTTP/1.1\r\nHost: fd.client.ru\r\n\r\n"))
			buf := make([]byte, 128)
			_, _ = pCli.Read(buf)
			_ = pCli.Close()
		}
		time.Sleep(50 * time.Millisecond)
		_ = panicSrv.Shutdown(context.Background())
		_ = pLn.Close()
	}

	// Trigger a real TLS handshake failure against tlsJA4Listener and check stdLogBuf!
	cfgTLS := makeTestConfig(t, liveUpstream.URL, true, nil)
	_, addr, cleanup := startTLSServer(t, cfgTLS, logger)
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err == nil {
		// Send garbage plaintext HTTP instead of TLS ClientHello
		_, _ = conn.Write([]byte("GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"))
		_ = conn.Close()
	}
	time.Sleep(100 * time.Millisecond)
	cleanup()

	// Trigger a panic inside upstream ErrorHandler? Instead verify slog JSON lines are valid and inspect all outputs.
	allLogs := slogBuf.String()
	for _, needle := range []string{canaryIP4, canaryIP6, proxyEdgeKey, proxyDaily, proxyPepper} {
		if strings.Contains(allLogs, needle) {
			t.Errorf("SECURITY (Zero-Raw-IP / Secret Audit): slog output leaked %q!\nlogs:\n%s", needle, allLogs)
		}
	}

	// Check Go stdlib log output from http.Server.ErrorLog==nil
	stdOut := stdLogBuf.String()
	if strings.Contains(stdOut, "127.0.0.1") {
		t.Errorf("SECURITY (Zero-Raw-IP Audit): http.Server default ErrorLog (nil) leaked raw client IP to stdlib log/stderr:\n%s", stdOut)
	}

	// Also verify at least one structured JSON line parsed cleanly with ip_hmac_prefix.
	lines := strings.Split(strings.TrimSpace(allLogs), "\n")
	if len(lines) == 0 {
		t.Fatal("expected structured slog output")
	}
	var sample map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &sample); err != nil {
		t.Errorf("slog line is not valid JSON: %v (%q)", err, lines[0])
	}
	_ = os.Stderr
}

// TestExtractIP_EdgeCases checks IPv6 zone IDs and malformed RemoteAddr values.
func TestExtractIP_EdgeCases(t *testing.T) {
	if ip := extractIP("[::ffff:198.51.100.12]:443"); ip == nil || ip.To4().String() != "198.51.100.12" {
		t.Errorf("expected 198.51.100.12, got %v", ip)
	}
	if ip := extractIP("[fe80::1%eth0]:8443"); ip == nil {
		t.Errorf("SPEC-GAP: extractIP dropped IPv6 link-local address with zone ID '[fe80::1%%eth0]:8443' -> nil")
	}
	if ip := extractIP("not-an-ip"); ip != nil {
		t.Errorf("expected nil for invalid remoteAddr, got %v", ip)
	}
	if ip := extractIP(""); ip != nil {
		t.Errorf("expected nil for empty remoteAddr, got %v", ip)
	}
}

// TestConcurrentBurst_SlowClientShedding_And_HandshakeLatency stress-tests the TLS
// proxy under concurrent requests + stalled partial ClientHellos + Shutdown drain.
func TestConcurrentBurst_SlowClientShedding_And_HandshakeLatency(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()

	cfg := makeTestConfig(t, upstream.URL, false, nil)
	cfg.TLSHandshakeTimeout = 500 * time.Millisecond
	srv, addr, cleanup := startTLSServer(t, cfg, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	defer cleanup()

	// Spawn 30 slow/partial ClientHello clients that stall mid-record.
	var slowWG sync.WaitGroup
	for i := 0; i < 30; i++ {
		slowWG.Add(1)
		go func() {
			defer slowWG.Done()
			c, err := net.DialTimeout("tcp", addr, 2*time.Second)
			if err != nil {
				return
			}
			defer c.Close()
			_, _ = c.Write([]byte{0x16, 0x03, 0x01, 0x00, 0x80, 0x01, 0x00})
			time.Sleep(700 * time.Millisecond)
		}()
	}

	// Concurrent burst of 50 honest TLS clients issuing 200 total requests.
	var burstWG sync.WaitGroup
	var okCount, errCount atomic.Int32
	latCh := make(chan time.Duration, 50)

	for i := 0; i < 50; i++ {
		burstWG.Add(1)
		go func() {
			defer burstWG.Done()
			tr := &http.Transport{
				TLSClientConfig:   &tls.Config{InsecureSkipVerify: true, ServerName: "fd.client.ru"},
				ForceAttemptHTTP2: true,
			}
			defer tr.CloseIdleConnections()
			cli := &http.Client{Transport: tr, Timeout: 5 * time.Second}

			t0 := time.Now()
			for j := 0; j < 4; j++ {
				resp, err := cli.Get(fmt.Sprintf("https://%s/v1/collect?i=%d", addr, j))
				if err != nil {
					errCount.Add(1)
					continue
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode == 200 {
					okCount.Add(1)
				} else {
					errCount.Add(1)
				}
				if j == 0 {
					latCh <- time.Since(t0)
				}
			}
		}()
	}

	burstWG.Wait()
	slowWG.Wait()
	close(latCh)

	if okCount.Load() != 200 || errCount.Load() != 0 {
		t.Errorf("concurrent burst: ok=%d err=%d, want ok=200 err=0", okCount.Load(), errCount.Load())
	}

	var sum time.Duration
	var count int
	for d := range latCh {
		sum += d
		count++
	}
	if count > 0 {
		t.Logf("concurrent first-request (TCP+JA4peek+TLS+H2) avg=%v across %d conns", sum/time.Duration(count), count)
	}

	// Ensure cleanup drains metaByConn cleanly.
	_ = srv
}

// TestVerifiedAgentHeaders_SignedAndClientSpoofStripped verifies proxy signs Layer 0
// verified agent headers from verifiedbot and unconditionally strips spoofed client values.
func TestVerifiedAgentHeaders_SignedAndClientSpoofStripped(t *testing.T) {
	var gotHeader http.Header
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeader = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	cfg := makeTestConfig(t, upstream.URL, false, nil)
	srv := NewServer(cfg, asn.NewLocalClassifier(nil), slog.New(slog.NewJSONHandler(io.Discard, nil)))
	vb := verifiedbot.New(verifiedbot.Options{EnableFCrDNS: false, CacheHMACKey: []byte(proxyDaily)})
	if err := vb.AddCIDRRule("OAI-SearchBot", verifiedbot.CategorySearchCrawler, []string{"oai-searchbot"}, "198.51.100.0/24"); err != nil {
		t.Fatal(err)
	}
	srv.SetVerifiedBotVerifier(vb)

	// Positive CIDR + UA match overrides any forged headers and is covered by HMAC signature.
	req := httptest.NewRequest("GET", "https://fd.client.ru/robots.txt", nil)
	req.RemoteAddr = "198.51.100.12:44321"
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; OAI-SearchBot/1.0)")
	req.Header.Set(signer.HeaderVerifiedAgent, "FakeSpoofBot")
	req.Header.Set(signer.HeaderVerifiedAgentCategory, "ad_verifier")
	req.Header.Set(signer.HeaderVerifiedAgentMethod, "web_bot_auth")

	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if gotHeader.Get(signer.HeaderVerifiedAgent) != "OAI-SearchBot" ||
		gotHeader.Get(signer.HeaderVerifiedAgentCategory) != verifiedbot.CategorySearchCrawler ||
		gotHeader.Get(signer.HeaderVerifiedAgentMethod) != verifiedbot.MethodCIDRFeed {
		t.Errorf("unexpected verified agent headers: agent=%q cat=%q method=%q",
			gotHeader.Get(signer.HeaderVerifiedAgent),
			gotHeader.Get(signer.HeaderVerifiedAgentCategory),
			gotHeader.Get(signer.HeaderVerifiedAgentMethod),
		)
	}
	ver := signer.New(proxyEdgeKey, proxyDaily, proxyPepper, false)
	if err := ver.Verify(gotHeader, time.Now(), 5*time.Second); err != nil {
		t.Errorf("HMAC verification failed on signed verified-agent headers: %v", err)
	}

	// Negative case: forged headers with non-matching IP are stripped completely.
	req2 := httptest.NewRequest("GET", "https://fd.client.ru/", nil)
	req2.RemoteAddr = "203.0.113.55:12345"
	req2.Header.Set("User-Agent", "Mozilla/5.0 (compatible; OAI-SearchBot/1.0)")
	req2.Header.Set(signer.HeaderVerifiedAgent, "OAI-SearchBot")
	req2.Header.Set(signer.HeaderVerifiedAgentCategory, "search_crawler")
	req2.Header.Set(signer.HeaderVerifiedAgentMethod, "cidr_feed")

	rec2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec2, req2)

	if gotHeader.Get(signer.HeaderVerifiedAgent) != "" ||
		gotHeader.Get(signer.HeaderVerifiedAgentCategory) != "" ||
		gotHeader.Get(signer.HeaderVerifiedAgentMethod) != "" {
		t.Errorf("unverified client headers leaked upstream: %q %q %q",
			gotHeader.Get(signer.HeaderVerifiedAgent),
			gotHeader.Get(signer.HeaderVerifiedAgentCategory),
			gotHeader.Get(signer.HeaderVerifiedAgentMethod),
		)
	}
	if err := ver.Verify(gotHeader, time.Now(), 5*time.Second); err != nil {
		t.Errorf("HMAC verification failed after stripping spoofed headers: %v", err)
	}
}

// BenchmarkTLSHandshakeAndJA4Peek measures per-handshake overhead.
func BenchmarkTLSHandshakeAndJA4Peek(b *testing.B) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	cfg := makeTestConfig(b, upstream.URL, false, nil)
	_, addr, cleanup := startTLSServer(b, cfg, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	defer cleanup()

	tlsCfg := &tls.Config{InsecureSkipVerify: true, ServerName: "fd.client.ru", NextProtos: []string{"h2", "http/1.1"}}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c, err := tls.Dial("tcp", addr, tlsCfg)
		if err != nil {
			b.Fatal(err)
		}
		_ = c.Close()
	}
}
