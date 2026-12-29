package verifiedbot

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeResolver struct {
	mu          sync.Mutex
	ptrByIP     map[string][]string
	ipByHost    map[string][]net.IPAddr
	ptrErr      error
	fwdErr      error
	delay       time.Duration
	addrCalls   atomic.Int32
	lookupCalls atomic.Int32
}

func (f *fakeResolver) LookupAddr(ctx context.Context, addr string) ([]string, error) {
	f.addrCalls.Add(1)
	if f.delay > 0 {
		select {
		case <-time.After(f.delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.ptrErr != nil {
		return nil, f.ptrErr
	}
	hosts, ok := f.ptrByIP[addr]
	if !ok {
		return nil, errors.New("nxdomain")
	}
	return append([]string(nil), hosts...), nil
}

func (f *fakeResolver) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	f.lookupCalls.Add(1)
	if f.delay > 0 {
		select {
		case <-time.After(f.delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fwdErr != nil {
		return nil, f.fwdErr
	}
	ips, ok := f.ipByHost[strings.ToLower(strings.TrimSuffix(host, "."))]
	if !ok {
		return nil, errors.New("nxdomain")
	}
	return append([]net.IPAddr(nil), ips...), nil
}

func TestFCrDNS_YandexAndGoogleBots(t *testing.T) {
	res := &fakeResolver{
		ptrByIP: map[string][]string{
			"198.51.100.10": {"spider-198-51-100-10.search.yandex.net."},
			"198.51.100.11": {"direct-check.yandex.ru."},
			"198.51.100.12": {"adnet.yandex.com."},
			"198.51.100.20": {"crawl-198-51-100-20.googlebot.com."},
			"198.51.100.21": {"ratelimit-198-51-100-21.google.com."},
			"198.51.100.30": {"spoof.evilyandex.ru."},
			"198.51.100.31": {"yandex.ru."},
			"198.51.100.32": {"spider-mismatch.yandex.ru."},
			"2001:db8::10":  {"spider-v6.search.yandex.net."},
		},
		ipByHost: map[string][]net.IPAddr{
			"spider-198-51-100-10.search.yandex.net": {{IP: net.ParseIP("198.51.100.10")}},
			"direct-check.yandex.ru":                 {{IP: net.ParseIP("198.51.100.11")}},
			"adnet.yandex.com":                       {{IP: net.ParseIP("198.51.100.12")}},
			"crawl-198-51-100-20.googlebot.com":      {{IP: net.ParseIP("198.51.100.20")}},
			"ratelimit-198-51-100-21.google.com":     {{IP: net.ParseIP("198.51.100.21")}},
			"spoof.evilyandex.ru":                    {{IP: net.ParseIP("198.51.100.30")}},
			"yandex.ru":                              {{IP: net.ParseIP("198.51.100.31")}},
			"spider-mismatch.yandex.ru":              {{IP: net.ParseIP("198.51.100.99")}},
			"spider-v6.search.yandex.net":            {{IP: net.ParseIP("2001:db8::10")}},
		},
	}

	v := New(Options{
		EnableFCrDNS: true,
		Resolver:     res,
		CacheHMACKey: []byte("unit-test-hmac-key-0123456789abc"),
	})

	cases := []struct {
		name     string
		ip       string
		ua       string
		wantOK   bool
		wantName string
		wantCat  string
	}{
		{"yandex_bot", "198.51.100.10", "Mozilla/5.0 (compatible; YandexBot/3.0; +http://yandex.com/bots)", true, "YandexBot", CategorySearchCrawler},
		{"yandex_render", "198.51.100.10", "Mozilla/5.0 (compatible; YandexRenderResourcesBot/1.0)", true, "YandexRenderResourcesBot", CategorySearchCrawler},
		{"yandex_direct", "198.51.100.11", "Mozilla/5.0 (compatible; YandexDirect/3.0)", true, "YandexDirect", CategoryAdVerifier},
		{"yandex_adnet", "198.51.100.12", "Mozilla/5.0 (compatible; YandexAdNet/1.0)", true, "YandexAdNet", CategoryAdVerifier},
		{"yandex_adnet_precedes_bot", "198.51.100.12", "YandexBot/3.0; YandexAdNet/1.0", true, "YandexAdNet", CategoryAdVerifier},
		{"yandex_ipv6", "2001:db8::10", "YandexBot/3.0", true, "YandexBot", CategorySearchCrawler},
		{"yandex_ipv4_mapped_v6", "::ffff:198.51.100.10", "YandexBot/3.0", true, "YandexBot", CategorySearchCrawler},
		{"googlebot_com", "198.51.100.20", "Mozilla/5.0 (compatible; Googlebot/2.1)", true, "Googlebot", CategorySearchCrawler},
		{"google_com", "198.51.100.21", "Googlebot-Image/1.0", true, "Googlebot", CategorySearchCrawler},
		{"spoofed_suffix_evilyandex", "198.51.100.30", "YandexBot/3.0", false, "", ""},
		{"bare_apex_rejected", "198.51.100.31", "YandexBot/3.0", false, "", ""},
		{"forward_mismatch_rejected", "198.51.100.32", "YandexBot/3.0", false, "", ""},
		{"cross_family_yandex_claiming_google", "198.51.100.10", "Googlebot/2.1", false, "", ""},
		{"regular_browser_no_match", "198.51.100.10", "Mozilla/5.0 Chrome/131.0", false, "", ""},
		{"nxdomain_rejected", "203.0.113.55", "YandexBot/3.0", false, "", ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := v.Verify(context.Background(), net.ParseIP(tc.ip), tc.ua)
			if got.Verified != tc.wantOK {
				t.Fatalf("Verified = %v, want %v (got %+v)", got.Verified, tc.wantOK, got)
			}
			if tc.wantOK {
				if got.Name != tc.wantName || got.Category != tc.wantCat || got.Method != MethodFCrDNS {
					t.Errorf("got %+v, want Name=%q Category=%q Method=%q", got, tc.wantName, tc.wantCat, MethodFCrDNS)
				}
			} else if got.Name != "" || got.Category != "" || got.Method != "" {
				t.Errorf("expected empty Result on failure, got %+v", got)
			}
		})
	}
}

func TestFCrDNS_CacheUsesHMACNoRawIP_TTL_AndBoundedLRU(t *testing.T) {
	now := time.Unix(1766789000, 0)
	res := &fakeResolver{
		ptrByIP: map[string][]string{
			"198.51.100.1": {"spider-1.yandex.ru."},
			"198.51.100.2": {"spider-2.yandex.ru."},
			"198.51.100.3": {"spider-3.yandex.ru."},
		},
		ipByHost: map[string][]net.IPAddr{
			"spider-1.yandex.ru": {{IP: net.ParseIP("198.51.100.1")}},
			"spider-2.yandex.ru": {{IP: net.ParseIP("198.51.100.2")}},
			"spider-3.yandex.ru": {{IP: net.ParseIP("198.51.100.3")}},
		},
	}

	v := New(Options{
		EnableFCrDNS:    true,
		Resolver:        res,
		CacheHMACKey:    []byte("secret-cache-key-0123456789abcde"),
		CacheMaxEntries: 2,
		PositiveTTL:     10 * time.Minute,
		NegativeTTL:     2 * time.Minute,
		Now:             func() time.Time { return now },
	})

	// Cache hit avoids repeat DNS lookup.
	got1 := v.Verify(context.Background(), net.ParseIP("198.51.100.1"), "YandexBot/3.0")
	got2 := v.Verify(context.Background(), net.ParseIP("198.51.100.1"), "YandexBot/3.0")
	if !got1.Verified || !got2.Verified {
		t.Fatalf("expected verified cache hit: %+v %+v", got1, got2)
	}
	if res.addrCalls.Load() != 1 {
		t.Errorf("expected 1 PTR lookup due to cache hit, got %d", res.addrCalls.Load())
	}

	// Ensure cache keys never contain raw IP strings.
	v.cache.mu.Lock()
	for k := range v.cache.items {
		if strings.Contains(k, "198.51.100") {
			t.Errorf("SECURITY: raw IP found in FCrDNS cache key %q", k)
		}
		if len(k) != 64 {
			t.Errorf("expected 64-char hex HMAC-SHA256 cache key, got len=%d", len(k))
		}
	}
	v.cache.mu.Unlock()

	// Bounded LRU eviction when exceeding max size 2.
	_ = v.Verify(context.Background(), net.ParseIP("198.51.100.2"), "YandexBot/3.0")
	// Touch .1 so .2 becomes least-recently-used.
	_ = v.Verify(context.Background(), net.ParseIP("198.51.100.1"), "YandexBot/3.0")
	_ = v.Verify(context.Background(), net.ParseIP("198.51.100.3"), "YandexBot/3.0")
	if v.CacheLen() != 2 {
		t.Errorf("expected bounded cache len 2, got %d", v.CacheLen())
	}

	// .1 should still be cached; .2 should have been evicted.
	beforeCalls := res.addrCalls.Load()
	_ = v.Verify(context.Background(), net.ParseIP("198.51.100.1"), "YandexBot/3.0")
	if res.addrCalls.Load() != beforeCalls {
		t.Errorf("expected .1 to remain cached after LRU touch")
	}
	_ = v.Verify(context.Background(), net.ParseIP("198.51.100.2"), "YandexBot/3.0")
	if res.addrCalls.Load() != beforeCalls+1 {
		t.Errorf("expected evicted .2 to trigger fresh PTR lookup")
	}

	// TTL expiry forces fresh lookup.
	now = now.Add(11 * time.Minute)
	beforeExpiry := res.addrCalls.Load()
	_ = v.Verify(context.Background(), net.ParseIP("198.51.100.2"), "YandexBot/3.0")
	if res.addrCalls.Load() != beforeExpiry+1 {
		t.Errorf("expected expired entry to trigger fresh PTR lookup")
	}
}

func TestFCrDNS_TimeoutNotCached(t *testing.T) {
	res := &fakeResolver{
		delay: 150 * time.Millisecond,
		ptrByIP: map[string][]string{
			"198.51.100.77": {"spider.yandex.ru."},
		},
		ipByHost: map[string][]net.IPAddr{
			"spider.yandex.ru": {{IP: net.ParseIP("198.51.100.77")}},
		},
	}

	v := New(Options{
		EnableFCrDNS:  true,
		FCrDNSTimeout: 25 * time.Millisecond,
		Resolver:      res,
	})

	got := v.Verify(context.Background(), net.ParseIP("198.51.100.77"), "YandexBot/3.0")
	if got.Verified {
		t.Fatalf("expected timeout to fail closed as unverified, got %+v", got)
	}
	if v.CacheLen() != 0 {
		t.Errorf("transient DNS timeout must not poison cache, got len=%d", v.CacheLen())
	}
}

func TestFCrDNS_DisabledDoesNotLookup(t *testing.T) {
	res := &fakeResolver{}
	v := New(Options{EnableFCrDNS: false, Resolver: res})
	got := v.Verify(context.Background(), net.ParseIP("198.51.100.1"), "YandexBot/3.0")
	if got.Verified || res.addrCalls.Load() != 0 {
		t.Errorf("disabled FCrDNS must not verify or call resolver: got=%+v calls=%d", got, res.addrCalls.Load())
	}
}

func TestCIDRRegistry_MatchRequiresBothUAAndIP_AndJSONLoader(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "verified-bots.json")
	raw := `{
		"entries": [
			{"name": "OAI-SearchBot", "cidrs": ["198.51.100.0/26"]},
			{"name": "ChatGPT-User", "cidrs": ["198.51.100.64/26"]},
			{"name": "OAI-AdsBot", "cidrs": ["198.51.100.128/26"]},
			{"name": "Claude-SearchBot", "cidrs": ["203.0.113.0/26"]},
			{"name": "Claude-User", "cidrs": ["203.0.113.64/26"]},
			{"name": "PerplexityBot", "cidrs": ["2001:db8:10::/48"]},
			{"name": "Perplexity-User", "cidrs": ["2001:db8:20::/48"]},
			{"name": "CustomAgent", "category": "user_action_agent", "ua_tokens": ["CustomAgent/1"], "cidrs": ["192.0.2.0/24"]}
		]
	}`
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}

	v := New(Options{EnableFCrDNS: false})
	if err := v.LoadCIDRFile(cfgPath); err != nil {
		t.Fatalf("LoadCIDRFile failed: %v", err)
	}
	if v.CIDRPrefixCount() != 8 {
		t.Errorf("expected 8 prefixes, got %d", v.CIDRPrefixCount())
	}

	cases := []struct {
		name     string
		ip       string
		ua       string
		wantOK   bool
		wantName string
		wantCat  string
	}{
		{"oai_searchbot", "198.51.100.5", "Mozilla/5.0 (compatible; OAI-SearchBot/1.0)", true, "OAI-SearchBot", CategorySearchCrawler},
		{"chatgpt_user", "198.51.100.70", "Mozilla/5.0 ChatGPT-User/1.0", true, "ChatGPT-User", CategoryUserFetcher},
		{"oai_adsbot", "198.51.100.130", "OAI-AdsBot/1.0", true, "OAI-AdsBot", CategoryAdVerifier},
		{"claude_searchbot", "203.0.113.10", "Claude-SearchBot/1.0", true, "Claude-SearchBot", CategorySearchCrawler},
		{"claude_user", "203.0.113.70", "Claude-User/1.0", true, "Claude-User", CategoryUserFetcher},
		{"perplexity_bot_v6", "2001:db8:10::42", "PerplexityBot/1.0", true, "PerplexityBot", CategorySearchCrawler},
		{"perplexity_user_v6", "2001:db8:20::9", "Perplexity-User/1.0", true, "Perplexity-User", CategoryUserFetcher},
		{"custom_action_agent", "192.0.2.55", "MyApp CustomAgent/1.2", true, "CustomAgent", CategoryUserActionAgent},
		{"ipv4_mapped_v6_matches_v4", "::ffff:198.51.100.5", "OAI-SearchBot/1.0", true, "OAI-SearchBot", CategorySearchCrawler},
		// Negative guards:
		{"matching_ip_wrong_ua_rejected", "198.51.100.5", "Mozilla/5.0 Chrome/131.0", false, "", ""},
		{"matching_ua_wrong_ip_rejected", "203.0.113.200", "OAI-SearchBot/1.0", false, "", ""},
		{"matching_ip_wrong_bot_ua_rejected", "198.51.100.5", "ChatGPT-User/1.0", false, "", ""},
		{"empty_ua_rejected", "198.51.100.5", "", false, "", ""},
		{"nil_ip_rejected", "", "OAI-SearchBot/1.0", false, "", ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var ip net.IP
			if tc.ip != "" {
				ip = net.ParseIP(tc.ip)
			}
			got := v.Verify(context.Background(), ip, tc.ua)
			if got.Verified != tc.wantOK {
				t.Fatalf("Verified = %v, want %v (got %+v)", got.Verified, tc.wantOK, got)
			}
			if tc.wantOK && (got.Name != tc.wantName || got.Category != tc.wantCat || got.Method != MethodCIDRFeed) {
				t.Errorf("got %+v, want Name=%q Category=%q Method=%q", got, tc.wantName, tc.wantCat, MethodCIDRFeed)
			}
		})
	}
}

func TestCIDRLoader_ValidationErrorsAreAtomic(t *testing.T) {
	v := New(Options{EnableFCrDNS: false})
	if err := v.AddCIDRRule("OAI-SearchBot", CategorySearchCrawler, []string{"oai-searchbot"}, "198.51.100.0/24"); err != nil {
		t.Fatal(err)
	}

	badPayloads := []struct {
		name string
		json string
	}{
		{"invalid_json", `{not-json`},
		{"missing_name", `{"entries":[{"cidrs":["198.51.100.0/24"]}]}`},
		{"invalid_cidr", `{"entries":[{"name":"OAI-SearchBot","cidrs":["not-a-cidr"]}]}`},
		{"invalid_category", `{"entries":[{"name":"NewBot","category":"bogus","ua_tokens":["NewBot"],"cidrs":["198.51.100.0/24"]}]}`},
		{"missing_tokens_for_custom", `{"entries":[{"name":"NewBot","category":"geo_crawler","cidrs":["198.51.100.0/24"]}]}`},
	}

	for _, tc := range badPayloads {
		t.Run(tc.name, func(t *testing.T) {
			if err := v.LoadCIDRJSON([]byte(tc.json)); err == nil {
				t.Errorf("expected error for %s", tc.name)
			}
		})
	}

	// Original valid rule must remain intact after failed loads.
	got := v.Verify(context.Background(), net.ParseIP("198.51.100.9"), "OAI-SearchBot/1.0")
	if !got.Verified || got.Name != "OAI-SearchBot" {
		t.Errorf("existing rule was corrupted after rejected LoadCIDRJSON: %+v", got)
	}
}

func TestConcurrentVerify_NoRaces(t *testing.T) {
	res := &fakeResolver{
		ptrByIP: map[string][]string{
			"198.51.100.1": {"spider.yandex.ru."},
		},
		ipByHost: map[string][]net.IPAddr{
			"spider.yandex.ru": {{IP: net.ParseIP("198.51.100.1")}},
		},
	}
	v := New(Options{
		EnableFCrDNS:    true,
		Resolver:        res,
		CacheMaxEntries: 16,
	})
	_ = v.AddCIDRRule("OAI-SearchBot", CategorySearchCrawler, []string{"oai-searchbot"}, "203.0.113.0/24")

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				ip := net.ParseIP(fmt.Sprintf("198.51.100.%d", (id+j)%5+1))
				_ = v.Verify(context.Background(), ip, "YandexBot/3.0")
				_ = v.Verify(context.Background(), net.ParseIP("203.0.113.5"), "OAI-SearchBot/1.0")
			}
		}(i)
	}
	wg.Wait()
}
