package verifiedbot

import (
	"container/list"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"
)

// Canonical agent categories matching @frown-detector/shared-types VERIFIED_AGENT_CATEGORIES.
const (
	CategorySearchCrawler   = "search_crawler"
	CategoryGeoCrawler      = "geo_crawler"
	CategoryUserFetcher     = "user_fetcher"
	CategoryUserActionAgent = "user_action_agent"
	CategoryAdVerifier      = "ad_verifier"
)

// Canonical verification methods matching @frown-detector/shared-types VERIFIED_AGENT_METHODS.
const (
	MethodFCrDNS   = "fcrdns"
	MethodCIDRFeed = "cidr_feed"
)

var validCategories = map[string]struct{}{
	CategorySearchCrawler:   {},
	CategoryGeoCrawler:      {},
	CategoryUserFetcher:     {},
	CategoryUserActionAgent: {},
	CategoryAdVerifier:      {},
}

const (
	defaultFCrDNSTimeout = 500 * time.Millisecond
	defaultPositiveTTL   = 30 * time.Minute
	defaultNegativeTTL   = 5 * time.Minute
	defaultCacheMaxSize  = 10000
	maxPTRChecks         = 4
	maxCIDRJSONBytes     = 2 << 20 // 2 MiB maximum JSON CIDR feed size
	maxCIDREntries       = 1024    // maximum distinct bot entries per CIDR feed
	maxCIDRPrefixes      = 16384   // maximum total CIDR prefixes per JSON feed
)

// cgnatPrefix matches RFC 6598 shared carrier-grade NAT space (100.64.0.0/10).
var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

// Result holds the outcome of Layer 0 verified bot/agent matching.
type Result struct {
	Verified bool
	Name     string
	Category string
	Method   string
}

// Resolver abstracts DNS lookups for deterministic unit testing.
// *net.Resolver satisfies this interface directly.
type Resolver interface {
	LookupAddr(ctx context.Context, addr string) ([]string, error)
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

// Options configures a Verifier instance.
type Options struct {
	// EnableFCrDNS toggles Forward-Confirmed Reverse DNS checks for Yandex/Google bots.
	EnableFCrDNS bool
	// FCrDNSTimeout caps each DNS verification lookup (default 500ms).
	FCrDNSTimeout time.Duration
	// Resolver provides DNS lookups; defaults to net.DefaultResolver.
	Resolver Resolver
	// CacheHMACKey keys the in-memory FCrDNS cache so raw IPs are never stored.
	// If empty, an ephemeral CSPRNG key is generated per Verifier instance.
	CacheHMACKey []byte
	// CacheMaxEntries bounds in-memory FCrDNS cache entries (default 10000).
	CacheMaxEntries int
	// PositiveTTL controls how long positive FCrDNS results are cached (default 30m).
	PositiveTTL time.Duration
	// NegativeTTL controls how long negative FCrDNS results are cached (default 5m).
	NegativeTTL time.Duration
	// Now returns current time for deterministic cache TTL tests; defaults to time.Now.
	Now func() time.Time
}

// CIDRConfigFile is the JSON schema accepted by LoadCIDRFile / LoadCIDRJSON.
type CIDRConfigFile struct {
	Entries []CIDRConfigEntry `json:"entries"`
}

// CIDRConfigEntry configures a single CIDR-verified bot/agent entry.
// If Name matches a built-in rule (e.g. "OAI-SearchBot"), Category and UATokens
// may be omitted to inherit the defaults.
type CIDRConfigEntry struct {
	Name     string   `json:"name"`
	Category string   `json:"category,omitempty"`
	UATokens []string `json:"ua_tokens,omitempty"`
	CIDRs    []string `json:"cidrs"`
}

type compiledCIDRRule struct {
	name     string
	category string
	uaTokens []string
	prefixes []netip.Prefix
}

// Verifier performs Layer 0 bot/agent verification via FCrDNS and CIDR feeds.
// Strict Zero-PII: raw client IPs are never cached or included in errors.
type Verifier struct {
	enableFCrDNS  bool
	fcrdnsTimeout time.Duration
	resolver      Resolver
	cacheHMACKey  []byte
	now           func() time.Time

	fcrdnsRules []FCrDNSRule
	cache       *hmacTTLCache

	mu         sync.RWMutex
	cidrRules  []compiledCIDRRule
	cidrByName map[string]int
}

// New constructs a Verifier preloaded with default FCrDNS and CIDR rule definitions.
func New(opts Options) *Verifier {
	timeout := opts.FCrDNSTimeout
	if timeout <= 0 {
		timeout = defaultFCrDNSTimeout
	}
	res := opts.Resolver
	if res == nil {
		res = net.DefaultResolver
	}
	posTTL := opts.PositiveTTL
	if posTTL <= 0 {
		posTTL = defaultPositiveTTL
	}
	negTTL := opts.NegativeTTL
	if negTTL <= 0 {
		negTTL = defaultNegativeTTL
	}
	maxSize := opts.CacheMaxEntries
	if maxSize <= 0 {
		maxSize = defaultCacheMaxSize
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	hmacKey := make([]byte, len(opts.CacheHMACKey))
	if len(opts.CacheHMACKey) > 0 {
		copy(hmacKey, opts.CacheHMACKey)
	} else {
		hmacKey = make([]byte, 32)
		_, _ = rand.Read(hmacKey)
	}

	v := &Verifier{
		enableFCrDNS:  opts.EnableFCrDNS,
		fcrdnsTimeout: timeout,
		resolver:      res,
		cacheHMACKey:  hmacKey,
		now:           nowFn,
		fcrdnsRules:   defaultFCrDNSRules(),
		cache:         newHMACTTLCache(maxSize, posTTL, negTTL, nowFn),
		cidrByName:    make(map[string]int),
	}

	for _, rule := range defaultCIDRRules() {
		prefixes := make([]netip.Prefix, 0, len(rule.DefaultCIDRs))
		for _, raw := range rule.DefaultCIDRs {
			if p, err := netip.ParsePrefix(strings.TrimSpace(raw)); err == nil {
				prefixes = append(prefixes, normalizePrefix(p))
			}
		}
		v.cidrByName[strings.ToLower(rule.Name)] = len(v.cidrRules)
		v.cidrRules = append(v.cidrRules, compiledCIDRRule{
			name:     rule.Name,
			category: rule.Category,
			uaTokens: normalizeTokens(rule.UATokens),
			prefixes: prefixes,
		})
	}

	return v
}

// CIDRRuleCount returns the total number of configured CIDR prefixes across all rules.
func (v *Verifier) CIDRPrefixCount() int {
	v.mu.RLock()
	defer v.mu.RUnlock()
	total := 0
	for _, r := range v.cidrRules {
		total += len(r.prefixes)
	}
	return total
}

// LoadCIDRFile reads and applies a JSON CIDR configuration file with bounded size.
func (v *Verifier) LoadCIDRFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("verifiedbot: read CIDR config: %w", err)
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxCIDRJSONBytes+1))
	if err != nil {
		return fmt.Errorf("verifiedbot: read CIDR config: %w", err)
	}
	if len(data) > maxCIDRJSONBytes {
		return fmt.Errorf("verifiedbot: CIDR config exceeds maximum size (%d bytes)", maxCIDRJSONBytes)
	}
	return v.LoadCIDRJSON(data)
}

// LoadCIDRJSON parses and validates a JSON CIDR configuration, replacing prefixes for
// matching built-in bot names and appending any custom bot entries.
// Duplicate case-insensitive names within a single payload are coalesced so no orphan
// ghost rules survive subsequent revocations.
func (v *Verifier) LoadCIDRJSON(data []byte) error {
	if len(data) > maxCIDRJSONBytes {
		return fmt.Errorf("verifiedbot: CIDR config JSON exceeds maximum size (%d bytes)", maxCIDRJSONBytes)
	}

	var cfg CIDRConfigFile
	if err := json.Unmarshal(data, &cfg); err != nil {
		return fmt.Errorf("verifiedbot: parse CIDR config JSON: %w", err)
	}
	if len(cfg.Entries) > maxCIDREntries {
		return fmt.Errorf("verifiedbot: CIDR config entry count %d exceeds maximum %d", len(cfg.Entries), maxCIDREntries)
	}

	type validatedEntry struct {
		idx      int
		exists   bool
		compiled compiledCIDRRule
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	staged := make([]validatedEntry, 0, len(cfg.Entries))
	stagedByKey := make(map[string]int, len(cfg.Entries))
	totalPrefixes := 0

	for i, entry := range cfg.Entries {
		name := strings.TrimSpace(entry.Name)
		if name == "" {
			return fmt.Errorf("verifiedbot: entry %d missing name", i)
		}
		key := strings.ToLower(name)
		existingIdx, exists := v.cidrByName[key]
		stagedIdx, seenInPayload := stagedByKey[key]

		category := strings.TrimSpace(entry.Category)
		if category == "" {
			if seenInPayload {
				category = staged[stagedIdx].compiled.category
			} else if exists {
				category = v.cidrRules[existingIdx].category
			}
		}
		if _, ok := validCategories[category]; !ok {
			return fmt.Errorf("verifiedbot: entry %q has invalid category %q", name, category)
		}

		tokens := normalizeTokens(entry.UATokens)
		if len(tokens) == 0 {
			if seenInPayload {
				tokens = append([]string(nil), staged[stagedIdx].compiled.uaTokens...)
			} else if exists {
				tokens = append([]string(nil), v.cidrRules[existingIdx].uaTokens...)
			}
		}
		if len(tokens) == 0 {
			return fmt.Errorf("verifiedbot: entry %q requires at least one ua_token", name)
		}

		prefixes := make([]netip.Prefix, 0, len(entry.CIDRs))
		for _, raw := range entry.CIDRs {
			raw = strings.TrimSpace(raw)
			if raw == "" {
				continue
			}
			totalPrefixes++
			if totalPrefixes > maxCIDRPrefixes {
				return fmt.Errorf("verifiedbot: CIDR prefix count exceeds maximum %d", maxCIDRPrefixes)
			}
			p, err := netip.ParsePrefix(raw)
			if err != nil {
				return fmt.Errorf("verifiedbot: entry %q has invalid CIDR %q: %w", name, raw, err)
			}
			prefixes = append(prefixes, normalizePrefix(p))
		}

		canonicalName := name
		if seenInPayload {
			canonicalName = staged[stagedIdx].compiled.name
		} else if exists {
			canonicalName = v.cidrRules[existingIdx].name
		}

		compiled := compiledCIDRRule{
			name:     canonicalName,
			category: category,
			uaTokens: tokens,
			prefixes: prefixes,
		}
		if seenInPayload {
			staged[stagedIdx].compiled = compiled
		} else {
			stagedByKey[key] = len(staged)
			staged = append(staged, validatedEntry{
				idx:      existingIdx,
				exists:   exists,
				compiled: compiled,
			})
		}
	}

	for _, s := range staged {
		if s.exists {
			v.cidrRules[s.idx] = s.compiled
		} else {
			v.cidrByName[strings.ToLower(s.compiled.name)] = len(v.cidrRules)
			v.cidrRules = append(v.cidrRules, s.compiled)
		}
	}
	return nil
}

// AddCIDRRule appends a CIDR prefix to an existing or new bot rule.
func (v *Verifier) AddCIDRRule(name, category string, uaTokens []string, cidr string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return errors.New("verifiedbot: rule name is required")
	}
	p, err := netip.ParsePrefix(strings.TrimSpace(cidr))
	if err != nil {
		return fmt.Errorf("verifiedbot: invalid CIDR %q: %w", cidr, err)
	}
	p = normalizePrefix(p)

	v.mu.Lock()
	defer v.mu.Unlock()

	key := strings.ToLower(name)
	if idx, exists := v.cidrByName[key]; exists {
		v.cidrRules[idx].prefixes = append(v.cidrRules[idx].prefixes, p)
		return nil
	}

	if _, ok := validCategories[category]; !ok {
		return fmt.Errorf("verifiedbot: invalid category %q", category)
	}
	tokens := normalizeTokens(uaTokens)
	if len(tokens) == 0 {
		return fmt.Errorf("verifiedbot: rule %q requires at least one ua_token", name)
	}
	v.cidrByName[key] = len(v.cidrRules)
	v.cidrRules = append(v.cidrRules, compiledCIDRRule{
		name:     name,
		category: category,
		uaTokens: tokens,
		prefixes: []netip.Prefix{p},
	})
	return nil
}

// Verify checks whether the given client IP and User-Agent correspond to a verified
// Layer 0 bot/agent via CIDR feed or FCrDNS. Never returns raw IP data.
func (v *Verifier) Verify(ctx context.Context, ip net.IP, userAgent string) Result {
	if v == nil || userAgent == "" {
		return Result{}
	}
	addr, ok := normalizeIP(ip)
	if !ok {
		return Result{}
	}

	lowerUA := strings.ToLower(userAgent)

	// 1. Check CIDR registry first (pure in-memory, requires BOTH UA token AND CIDR match).
	if res, matched := v.matchCIDR(addr, lowerUA); matched {
		return res
	}

	// 2. Check FCrDNS rules if enabled and UA matches a known FCrDNS bot token.
	// Never run FCrDNS verification on non-global/internal/CGNAT addresses.
	if !v.enableFCrDNS || isNonGlobalIP(addr) {
		return Result{}
	}
	rule, matched := v.matchFCrDNSRule(lowerUA)
	if !matched {
		return Result{}
	}

	cacheKey := v.computeCacheKey(rule.Family, addr)
	if verified, hit := v.cache.get(cacheKey); hit {
		if verified {
			return Result{
				Verified: true,
				Name:     rule.Name,
				Category: rule.Category,
				Method:   MethodFCrDNS,
			}
		}
		return Result{}
	}

	verified, cacheable := v.checkFCrDNS(ctx, addr, rule.Suffixes)
	if cacheable {
		v.cache.set(cacheKey, verified)
	}
	if verified {
		return Result{
			Verified: true,
			Name:     rule.Name,
			Category: rule.Category,
			Method:   MethodFCrDNS,
		}
	}
	return Result{}
}

// CacheLen returns the current number of HMAC-keyed FCrDNS entries in cache.
func (v *Verifier) CacheLen() int {
	if v == nil || v.cache == nil {
		return 0
	}
	return v.cache.len()
}

func (v *Verifier) matchCIDR(addr netip.Addr, lowerUA string) (Result, bool) {
	v.mu.RLock()
	defer v.mu.RUnlock()

	for _, rule := range v.cidrRules {
		if len(rule.prefixes) == 0 {
			continue
		}
		if !containsAnyToken(lowerUA, rule.uaTokens) {
			continue
		}
		for _, prefix := range rule.prefixes {
			if prefix.Contains(addr) {
				return Result{
					Verified: true,
					Name:     rule.name,
					Category: rule.category,
					Method:   MethodCIDRFeed,
				}, true
			}
		}
	}
	return Result{}, false
}

func (v *Verifier) matchFCrDNSRule(lowerUA string) (FCrDNSRule, bool) {
	for _, rule := range v.fcrdnsRules {
		if strings.Contains(lowerUA, rule.UAToken) {
			return rule, true
		}
	}
	return FCrDNSRule{}, false
}

func (v *Verifier) checkFCrDNS(parentCtx context.Context, addr netip.Addr, suffixes []string) (verified bool, cacheable bool) {
	if isNonGlobalIP(addr) {
		return false, false
	}
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	if parentCtx.Err() != nil {
		return false, false
	}

	ptrCtx, ptrCancel := context.WithTimeout(parentCtx, v.fcrdnsTimeout)
	ptrs, err := v.resolver.LookupAddr(ptrCtx, addr.String())
	ptrCancel()
	if err != nil {
		if isTransientContextErr(parentCtx, err) {
			return false, false
		}
		return false, true
	}

	checked := 0
	sawTransient := false
	for _, rawPTR := range ptrs {
		if checked >= maxPTRChecks {
			break
		}
		host := normalizeHostname(rawPTR)
		if host == "" || !matchesAnySuffix(host, suffixes) {
			continue
		}
		checked++

		fwdCtx, fwdCancel := context.WithTimeout(parentCtx, v.fcrdnsTimeout)
		ips, fwdErr := v.resolver.LookupIPAddr(fwdCtx, host)
		fwdCancel()
		if fwdErr != nil {
			if isTransientContextErr(parentCtx, fwdErr) {
				sawTransient = true
			}
			continue
		}
		for _, candidate := range ips {
			if candAddr, ok := normalizeIP(candidate.IP); ok && candAddr == addr {
				return true, true
			}
		}
	}

	if sawTransient {
		return false, false
	}
	return false, true
}

func (v *Verifier) computeCacheKey(family string, addr netip.Addr) string {
	mac := hmac.New(sha256.New, v.cacheHMACKey)
	mac.Write([]byte(family))
	mac.Write([]byte{':'})
	mac.Write([]byte(addr.String()))
	return hex.EncodeToString(mac.Sum(nil))
}

func normalizeIP(ip net.IP) (netip.Addr, bool) {
	if len(ip) == 0 {
		return netip.Addr{}, false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func normalizePrefix(p netip.Prefix) netip.Prefix {
	p = p.Masked()
	addr := p.Addr()
	if addr.Is4In6() && p.Bits() >= 96 {
		return netip.PrefixFrom(addr.Unmap(), p.Bits()-96).Masked()
	}
	return p
}

func isNonGlobalIP(addr netip.Addr) bool {
	a := addr.Unmap()
	if !a.IsValid() ||
		!a.IsGlobalUnicast() ||
		a.IsPrivate() ||
		a.IsLoopback() ||
		a.IsLinkLocalUnicast() ||
		a.IsLinkLocalMulticast() ||
		a.IsMulticast() ||
		a.IsUnspecified() {
		return true
	}
	if a.Is4() && cgnatPrefix.Contains(a) {
		return true
	}
	return false
}

func normalizeTokens(tokens []string) []string {
	out := make([]string, 0, len(tokens))
	for _, t := range tokens {
		lt := strings.ToLower(strings.TrimSpace(t))
		if lt != "" {
			out = append(out, lt)
		}
	}
	return out
}

func containsAnyToken(lowerUA string, tokens []string) bool {
	for _, t := range tokens {
		if strings.Contains(lowerUA, t) {
			return true
		}
	}
	return false
}

func normalizeHostname(raw string) string {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	if h == "" || len(h) > 253 {
		return ""
	}
	if strings.HasPrefix(h, ".") || strings.Contains(h, "..") {
		return ""
	}
	for _, lbl := range strings.Split(h, ".") {
		if len(lbl) == 0 || len(lbl) > 63 || strings.HasPrefix(lbl, "-") || strings.HasSuffix(lbl, "-") {
			return ""
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return ""
			}
		}
	}
	return h
}

func matchesAnySuffix(host string, suffixes []string) bool {
	for _, s := range suffixes {
		ls := strings.ToLower(s)
		if strings.HasSuffix(host, ls) && len(host) > len(ls) {
			return true
		}
	}
	return false
}

func isTransientContextErr(parentCtx context.Context, err error) bool {
	if parentCtx != nil && parentCtx.Err() != nil {
		return true
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return true
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && (dnsErr.IsTimeout || dnsErr.IsTemporary) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	return false
}

type cacheEntry struct {
	key       string
	verified  bool
	expiresAt time.Time
}

type hmacTTLCache struct {
	mu      sync.Mutex
	maxSize int
	posTTL  time.Duration
	negTTL  time.Duration
	now     func() time.Time
	items   map[string]*list.Element
	order   *list.List // front = most recently used, back = least recently used
}

func newHMACTTLCache(maxSize int, posTTL, negTTL time.Duration, now func() time.Time) *hmacTTLCache {
	return &hmacTTLCache{
		maxSize: maxSize,
		posTTL:  posTTL,
		negTTL:  negTTL,
		now:     now,
		items:   make(map[string]*list.Element),
		order:   list.New(),
	}
}

func (c *hmacTTLCache) get(key string) (verified bool, hit bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	elem, ok := c.items[key]
	if !ok {
		return false, false
	}
	entry := elem.Value.(*cacheEntry)
	if !c.now().Before(entry.expiresAt) {
		c.order.Remove(elem)
		delete(c.items, key)
		return false, false
	}
	c.order.MoveToFront(elem)
	return entry.verified, true
}

func (c *hmacTTLCache) set(key string, verified bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	ttl := c.negTTL
	if verified {
		ttl = c.posTTL
	}
	expiresAt := c.now().Add(ttl)

	if elem, ok := c.items[key]; ok {
		entry := elem.Value.(*cacheEntry)
		entry.verified = verified
		entry.expiresAt = expiresAt
		c.order.MoveToFront(elem)
		return
	}

	// Evict least-recently-used entry when bounded capacity is reached.
	for c.order.Len() >= c.maxSize {
		oldest := c.order.Back()
		if oldest == nil {
			break
		}
		c.order.Remove(oldest)
		delete(c.items, oldest.Value.(*cacheEntry).key)
	}

	entry := &cacheEntry{
		key:       key,
		verified:  verified,
		expiresAt: expiresAt,
	}
	elem := c.order.PushFront(entry)
	c.items[key] = elem
}

func (c *hmacTTLCache) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.items)
}
