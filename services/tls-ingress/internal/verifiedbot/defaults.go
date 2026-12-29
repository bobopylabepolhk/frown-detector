package verifiedbot

// FCrDNSRule defines a Forward-Confirmed Reverse DNS verification rule for a crawler/verifier.
type FCrDNSRule struct {
	Name     string
	Family   string
	UAToken  string
	Category string
	Suffixes []string
}

// CIDRRule defines a CIDR-feed verification rule. Both a UA token match and a CIDR match
// are required so ordinary traffic sharing cloud NAT is never misclassified.
type CIDRRule struct {
	Name     string
	UATokens []string
	Category string
	// DefaultCIDRs holds conservative bundled CIDR prefixes. Left empty where providers
	// publish dynamic JSON feeds so stale static ranges never trigger false positives;
	// supply live snapshots via VERIFIED_BOT_CIDRS_PATH.
	// Official vendor feeds:
	//   - OAI-SearchBot:    https://openai.com/searchbot.json
	//   - ChatGPT-User:     https://openai.com/chatgpt-user.json
	//   - OAI-AdsBot:       https://openai.com/adsbot.json
	//   - Claude-SearchBot: https://claude.com/crawling/bots.json
	//   - Claude-User:      https://claude.com/crawling/bots.json
	//   - PerplexityBot:    https://www.perplexity.ai/perplexitybot.json
	//   - Perplexity-User:  https://www.perplexity.ai/perplexity-user.json
	DefaultCIDRs []string
}

var (
	yandexSuffixes = []string{".yandex.ru", ".yandex.net", ".yandex.com"}
	googleSuffixes = []string{".googlebot.com", ".google.com"}
)

// defaultFCrDNSRules lists built-in FCrDNS-verified bots ordered most-specific first so
// ad/render tokens match before the generic YandexBot token when multiple appear in one UA.
func defaultFCrDNSRules() []FCrDNSRule {
	return []FCrDNSRule{
		{
			Name:     "YandexRenderResourcesBot",
			Family:   "yandex",
			UAToken:  "yandexrenderresourcesbot",
			Category: CategorySearchCrawler,
			Suffixes: yandexSuffixes,
		},
		{
			Name:     "YandexAdNet",
			Family:   "yandex",
			UAToken:  "yandexadnet",
			Category: CategoryAdVerifier,
			Suffixes: yandexSuffixes,
		},
		{
			Name:     "YandexDirect",
			Family:   "yandex",
			UAToken:  "yandexdirect",
			Category: CategoryAdVerifier,
			Suffixes: yandexSuffixes,
		},
		{
			Name:     "YandexBot",
			Family:   "yandex",
			UAToken:  "yandexbot",
			Category: CategorySearchCrawler,
			Suffixes: yandexSuffixes,
		},
		{
			Name:     "Googlebot",
			Family:   "google",
			UAToken:  "googlebot",
			Category: CategorySearchCrawler,
			Suffixes: googleSuffixes,
		},
	}
}

// defaultCIDRRules lists the built-in Layer 0 CIDR-feed bot definitions for verified crawlers and AI agents.
// Ranges are loaded from VERIFIED_BOT_CIDRS_PATH (or AddCIDRRule / LoadCIDRJSON).
func defaultCIDRRules() []CIDRRule {
	return []CIDRRule{
		{
			Name:     "OAI-SearchBot",
			UATokens: []string{"oai-searchbot"},
			Category: CategorySearchCrawler,
		},
		{
			Name:     "ChatGPT-User",
			UATokens: []string{"chatgpt-user"},
			Category: CategoryUserFetcher,
		},
		{
			Name:     "OAI-AdsBot",
			UATokens: []string{"oai-adsbot"},
			Category: CategoryAdVerifier,
		},
		{
			Name:     "Claude-SearchBot",
			UATokens: []string{"claude-searchbot"},
			Category: CategorySearchCrawler,
		},
		{
			Name:     "Claude-User",
			UATokens: []string{"claude-user"},
			Category: CategoryUserFetcher,
		},
		{
			Name:     "PerplexityBot",
			UATokens: []string{"perplexitybot"},
			Category: CategorySearchCrawler,
		},
		{
			Name:     "Perplexity-User",
			UATokens: []string{"perplexity-user"},
			Category: CategoryUserFetcher,
		},
	}
}
