package verifiedbot

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestAdversarial_FCrDNS_SuffixAndBoundaryBypasses(t *testing.T) {
	res := &fakeResolver{
		ptrByIP: map[string][]string{
			"198.51.100.40": {"crawl.evilyandex.ru."},
			"198.51.100.41": {"yandex.ru.evil.com."},
			"198.51.100.42": {"yandex.ru."},
			"198.51.100.43": {".yandex.ru."},
			"198.51.100.44": {"crawl..yandex.ru."},
			"198.51.100.45": {"CRAWL.YANDEX.RU."},
			"198.51.100.46": {"crawl.yandex.ru"}, // no trailing dot
			"198.51.100.47": {"crawl.yandex.ru."},
		},
		ipByHost: map[string][]net.IPAddr{
			"crawl.evilyandex.ru": {{IP: net.ParseIP("198.51.100.40")}},
			"yandex.ru.evil.com":  {{IP: net.ParseIP("198.51.100.41")}},
			"yandex.ru":           {{IP: net.ParseIP("198.51.100.42")}},
			"crawl.yandex.ru":     {{IP: net.ParseIP("198.51.100.45")}, {IP: net.ParseIP("198.51.100.46")}},
		},
	}

	v := New(Options{
		EnableFCrDNS: true,
		Resolver:     res,
		CacheHMACKey: []byte("adv-test-key-0123456789abcdef"),
	})

	cases := []struct {
		name   string
		ip     string
		wantOK bool
	}{
		{"evilyandex_suffix_blocked", "198.51.100.40", false},
		{"yandex_ru_evil_com_blocked", "198.51.100.41", false},
		{"apex_yandex_ru_blocked", "198.51.100.42", false},
		{"leading_dot_blocked", "198.51.100.43", false},
		{"double_dot_blocked", "198.51.100.44", false},
		{"uppercase_valid_ptr_allowed", "198.51.100.45", true},
		{"no_trailing_dot_valid_ptr_allowed", "198.51.100.46", true},
		{"forward_dns_different_ip_blocked", "198.51.100.47", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := v.Verify(context.Background(), net.ParseIP(tc.ip), "YandexBot/3.0")
			if got.Verified != tc.wantOK {
				t.Fatalf("ip=%s Verified=%v want=%v (got=%+v)", tc.ip, got.Verified, tc.wantOK, got)
			}
		})
	}
}

func TestAdversarial_FCrDNS_RejectsNonGlobalSplitHorizonIPs(t *testing.T) {
	// SECURITY: Split-horizon/local DNS returning .yandex.ru for loopback, RFC1918, or CGNAT
	// must NEVER verify an internal or carrier-shared IP as YandexBot.
	res := &fakeResolver{
		ptrByIP: map[string][]string{
			"127.0.0.1":  {"fake.yandex.ru."},
			"10.0.0.1":   {"fake.yandex.ru."},
			"100.64.0.1": {"fake.yandex.ru."},
		},
		ipByHost: map[string][]net.IPAddr{
			"fake.yandex.ru": {
				{IP: net.ParseIP("127.0.0.1")},
				{IP: net.ParseIP("10.0.0.1")},
				{IP: net.ParseIP("100.64.0.1")},
			},
		},
	}

	v := New(Options{EnableFCrDNS: true, Resolver: res})
	for _, ip := range []string{"127.0.0.1", "10.0.0.1", "100.64.0.1"} {
		t.Run(ip, func(t *testing.T) {
			got := v.Verify(context.Background(), net.ParseIP(ip), "YandexBot/3.0")
			if got.Verified {
				t.Fatalf("SECURITY: non-global IP %s was verified via FCrDNS: %+v", ip, got)
			}
		})
	}
}

func TestAdversarial_FCrDNS_NetDNSErrorTimeoutNotPoisonedIntoCache(t *testing.T) {
	// BUG: *net.DNSError{IsTimeout: true} does not wrap context.DeadlineExceeded,
	// so checkFCrDNS treats it as a permanent negative result and caches it for NegativeTTL (5m).
	dnsTimeout := &net.DNSError{Err: "i/o timeout", Name: "198.51.100.88", IsTimeout: true}
	res := &fakeResolver{
		ptrErr: dnsTimeout,
	}

	v := New(Options{
		EnableFCrDNS: true,
		Resolver:     res,
		NegativeTTL:  5 * time.Minute,
	})

	got := v.Verify(context.Background(), net.ParseIP("198.51.100.88"), "YandexBot/3.0")
	if got.Verified {
		t.Fatalf("expected unverified on DNS timeout, got %+v", got)
	}
	if v.CacheLen() != 0 {
		t.Fatalf("BUG: *net.DNSError{IsTimeout:true} poisoned negative cache (cache len=%d)", v.CacheLen())
	}
}

func TestAdversarial_FCrDNS_ForwardTimeoutNotPoisonedIntoCache(t *testing.T) {
	res := &fakeResolver{
		ptrByIP: map[string][]string{
			"198.51.100.89": {"spider.yandex.ru."},
		},
		fwdErr: &net.DNSError{Err: "i/o timeout", Name: "spider.yandex.ru", IsTimeout: true},
	}

	v := New(Options{
		EnableFCrDNS: true,
		Resolver:     res,
		NegativeTTL:  5 * time.Minute,
	})

	got := v.Verify(context.Background(), net.ParseIP("198.51.100.89"), "YandexBot/3.0")
	if got.Verified {
		t.Fatalf("expected unverified on forward DNS timeout, got %+v", got)
	}
	if v.CacheLen() != 0 {
		t.Fatalf("BUG: forward *net.DNSError{IsTimeout:true} poisoned negative cache (cache len=%d)", v.CacheLen())
	}
}

func TestAdversarial_FCrDNS_ZeroPIIAndIPv4MappedCacheKeyParity(t *testing.T) {
	res := &fakeResolver{
		ptrByIP: map[string][]string{
			"198.51.100.55": {"spider.yandex.ru."},
			"2001:db8::55":  {"spider-v6.yandex.ru."},
		},
		ipByHost: map[string][]net.IPAddr{
			"spider.yandex.ru":    {{IP: net.ParseIP("198.51.100.55")}},
			"spider-v6.yandex.ru": {{IP: net.ParseIP("2001:db8::55")}},
		},
	}

	v := New(Options{
		EnableFCrDNS: true,
		Resolver:     res,
		CacheHMACKey: []byte("zero-pii-test-key-0123456789abcd"),
	})

	// IPv4 and IPv4-mapped IPv6 MUST share the same cache entry (only 1 PTR lookup).
	_ = v.Verify(context.Background(), net.ParseIP("198.51.100.55"), "YandexBot/3.0")
	_ = v.Verify(context.Background(), net.ParseIP("::ffff:198.51.100.55"), "YandexBot/3.0")
	_ = v.Verify(context.Background(), net.ParseIP("2001:db8::55"), "YandexBot/3.0")

	if res.addrCalls.Load() != 2 {
		t.Errorf("expected 2 PTR lookups (shared key for IPv4 & ::ffff:IPv4), got %d", res.addrCalls.Load())
	}

	// Verify NO raw IP substrings appear in cache keys.
	v.cache.mu.Lock()
	defer v.cache.mu.Unlock()
	for k := range v.cache.items {
		for _, forbidden := range []string{"198.51.100.55", "198.51", "2001:db8", "ffff"} {
			if strings.Contains(strings.ToLower(k), forbidden) {
				t.Errorf("SECURITY: cache key %q leaked raw IP fragment %q", k, forbidden)
			}
		}
	}
}

func TestAdversarial_CIDR_IPv4MappedIPv6PrefixMatchesIPv4(t *testing.T) {
	// BUG: normalizeIP unmaps client IP ::ffff:192.0.2.5 -> 192.0.2.5,
	// but LoadCIDRJSON / AddCIDRRule do NOT unmap ::ffff:192.0.2.0/120 prefixes.
	v := New(Options{EnableFCrDNS: false})
	if err := v.AddCIDRRule("OAI-SearchBot", CategorySearchCrawler, []string{"oai-searchbot"}, "::ffff:192.0.2.0/120"); err != nil {
		t.Fatalf("AddCIDRRule failed: %v", err)
	}
	got := v.Verify(context.Background(), net.ParseIP("192.0.2.5"), "OAI-SearchBot/1.0")
	if !got.Verified {
		t.Fatalf("BUG: IPv4-mapped CIDR prefix ::ffff:192.0.2.0/120 failed to match IPv4 192.0.2.5: %+v", got)
	}
}

func TestAdversarial_CIDR_DuplicateEntriesInJSONMustNotCreateOrphanGhostRule(t *testing.T) {
	// SECURITY: LoadCIDRJSON updates v.cidrByName only AFTER looping cfg.Entries.
	// Duplicate custom names append BOTH entries; later revocation updates only the second,
	// leaving the revoked CIDR prefix permanently active in the orphaned first entry!
	v := New(Options{EnableFCrDNS: false})
	dup := `{
		"entries": [
			{"name": "GhostBot", "category": "user_action_agent", "ua_tokens": ["GhostBot"], "cidrs": ["192.0.2.0/24"]},
			{"name": "ghostbot", "category": "user_action_agent", "ua_tokens": ["GhostBot"], "cidrs": ["198.51.100.0/24"]}
		]
	}`
	if err := v.LoadCIDRJSON([]byte(dup)); err != nil {
		t.Fatalf("initial LoadCIDRJSON failed: %v", err)
	}

	// Revoke all prefixes for GhostBot.
	revoke := `{"entries": [{"name": "GhostBot", "cidrs": []}]}`
	if err := v.LoadCIDRJSON([]byte(revoke)); err != nil {
		t.Fatalf("revoke LoadCIDRJSON failed: %v", err)
	}

	got := v.Verify(context.Background(), net.ParseIP("192.0.2.10"), "GhostBot/1.0")
	if got.Verified {
		t.Fatalf("SECURITY: revoked duplicate-entry CIDR 192.0.2.0/24 stayed active as orphan ghost rule: %+v", got)
	}
}

func TestAdversarial_CIDR_OversizedJSONRejected(t *testing.T) {
	// SPEC-GAP: LoadCIDRJSON accepts arbitrarily huge payloads / prefix counts with no cap.
	type entry struct {
		Name     string   `json:"name"`
		Category string   `json:"category"`
		UATokens []string `json:"ua_tokens"`
		CIDRs    []string `json:"cidrs"`
	}
	var payload struct {
		Entries []entry `json:"entries"`
	}
	// Build 10,001 distinct CIDR entries (> reasonable feed cap).
	for i := 0; i < 10001; i++ {
		payload.Entries = append(payload.Entries, entry{
			Name:     fmt.Sprintf("SpamBot%d", i),
			Category: CategoryGeoCrawler,
			UATokens: []string{fmt.Sprintf("spambot%d", i)},
			CIDRs:    []string{"192.0.2.1/32"},
		})
	}
	data, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	v := New(Options{EnableFCrDNS: false})
	if err := v.LoadCIDRJSON(data); err == nil {
		t.Fatalf("SPEC-GAP: LoadCIDRJSON accepted %d entries (%d bytes) with no size/entry limit", len(payload.Entries), len(data))
	}
}

func TestAdversarial_CIDR_ConcurrentVerifyAndReload(t *testing.T) {
	res := &fakeResolver{
		ptrByIP:  map[string][]string{"198.51.100.1": {"spider.yandex.ru."}},
		ipByHost: map[string][]net.IPAddr{"spider.yandex.ru": {{IP: net.ParseIP("198.51.100.1")}}},
	}
	v := New(Options{
		EnableFCrDNS:    true,
		Resolver:        res,
		CacheMaxEntries: 32,
	})
	_ = v.AddCIDRRule("OAI-SearchBot", CategorySearchCrawler, []string{"oai-searchbot"}, "203.0.113.0/24")

	var wg sync.WaitGroup
	for g := 0; g < 32; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 40; i++ {
				ip := net.ParseIP(fmt.Sprintf("198.51.100.%d", (id+i)%8+1))
				_ = v.Verify(context.Background(), ip, "YandexBot/3.0")
				_ = v.Verify(context.Background(), net.ParseIP("203.0.113.7"), "OAI-SearchBot/1.0")
				if i%10 == 0 && id%4 == 0 {
					_ = v.LoadCIDRJSON([]byte(`{"entries":[{"name":"OAI-SearchBot","cidrs":["203.0.113.0/24"]}]}`))
				}
			}
		}(g)
	}
	wg.Wait()
}
