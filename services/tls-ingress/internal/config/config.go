package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config holds validated runtime configuration for the tls-ingress sidecar.
type Config struct {
	ListenAddr         string
	UpstreamURL        *url.URL
	InternalEdgeHMACKey string
	DailyIPSalt        string
	TenantPepper       string
	TLSCertFile        string
	TLSKeyFile         string
	AllowedCNAMEHosts  map[string]struct{}

	// Optional operational toggles.
	PassTransientIP     bool
	AllowInsecureNoTLS  bool
	ReadHeaderTimeout   time.Duration
	ReadTimeout         time.Duration
	WriteTimeout        time.Duration
	IdleTimeout         time.Duration
	TLSHandshakeTimeout time.Duration
	UpstreamTimeout     time.Duration
	ShutdownTimeout     time.Duration
	MaxHeaderBytes          int
	GeoMMDBPath             string
	VerifiedBotCIDRsPath    string
	VerifiedBotEnableFCrDNS bool
	VerifiedBotFCrDNSTimeout time.Duration
}

// LoadFromEnv parses and validates configuration from environment variables.
func LoadFromEnv() (*Config, error) {
	return Load(os.LookupEnv)
}

// Load parses and validates configuration using the provided lookup function.
func Load(lookup func(string) (string, bool)) (*Config, error) {
	get := func(key, def string) string {
		if v, ok := lookup(key); ok {
			v = strings.TrimSpace(v)
			if v != "" {
				return v
			}
		}
		return def
	}

	var errs []error

	listenAddr := get("LISTEN_ADDR", ":8443")

	rawUpstream := get("UPSTREAM_URL", "")
	if rawUpstream == "" {
		errs = append(errs, errors.New("UPSTREAM_URL is required"))
	}
	var upstreamURL *url.URL
	if rawUpstream != "" {
		u, err := url.Parse(rawUpstream)
		if err != nil {
			errs = append(errs, fmt.Errorf("invalid UPSTREAM_URL: %w", err))
		} else if u.Scheme != "http" && u.Scheme != "https" {
			errs = append(errs, fmt.Errorf("UPSTREAM_URL scheme must be http or https, got %q", u.Scheme))
		} else if u.Host == "" {
			errs = append(errs, errors.New("UPSTREAM_URL must include host"))
		} else {
			upstreamURL = u
		}
	}

	edgeHMACKey := get("INTERNAL_EDGE_HMAC_KEY", "")
	if len(edgeHMACKey) < 16 {
		errs = append(errs, errors.New("INTERNAL_EDGE_HMAC_KEY is required and must be at least 16 bytes"))
	}

	dailyIPSalt := get("DAILY_IP_SALT", "")
	if len(dailyIPSalt) < 16 {
		errs = append(errs, errors.New("DAILY_IP_SALT is required and must be at least 16 bytes"))
	}

	tenantPepper := get("TENANT_PEPPER", "")
	if len(tenantPepper) < 16 {
		errs = append(errs, errors.New("TENANT_PEPPER is required and must be at least 16 bytes"))
	}

	certFile := get("TLS_CERT_FILE", "")
	keyFile := get("TLS_KEY_FILE", "")
	allowInsecureNoTLS := parseBool(get("ALLOW_INSECURE_NO_TLS", "false"))
	if !allowInsecureNoTLS {
		if certFile == "" || keyFile == "" {
			errs = append(errs, errors.New("TLS_CERT_FILE and TLS_KEY_FILE are required unless ALLOW_INSECURE_NO_TLS=true"))
		}
	} else if (certFile == "") != (keyFile == "") {
		errs = append(errs, errors.New("TLS_CERT_FILE and TLS_KEY_FILE must both be set or both empty"))
	}

	allowedHosts := parseHostSet(get("ALLOWED_CNAME_HOSTS", ""))

	cfg := &Config{
		ListenAddr:          listenAddr,
		UpstreamURL:         upstreamURL,
		InternalEdgeHMACKey: edgeHMACKey,
		DailyIPSalt:         dailyIPSalt,
		TenantPepper:        tenantPepper,
		TLSCertFile:         certFile,
		TLSKeyFile:          keyFile,
		AllowedCNAMEHosts:   allowedHosts,
		PassTransientIP:     parseBool(get("PASS_TRANSIENT_IP", "false")),
		AllowInsecureNoTLS:  allowInsecureNoTLS,
		ReadHeaderTimeout:   parseDuration(get("READ_HEADER_TIMEOUT", "5s"), 5*time.Second, &errs, "READ_HEADER_TIMEOUT"),
		ReadTimeout:         parseDuration(get("READ_TIMEOUT", "15s"), 15*time.Second, &errs, "READ_TIMEOUT"),
		WriteTimeout:        parseDuration(get("WRITE_TIMEOUT", "30s"), 30*time.Second, &errs, "WRITE_TIMEOUT"),
		IdleTimeout:         parseDuration(get("IDLE_TIMEOUT", "60s"), 60*time.Second, &errs, "IDLE_TIMEOUT"),
		TLSHandshakeTimeout: parseDuration(get("TLS_HANDSHAKE_TIMEOUT", "5s"), 5*time.Second, &errs, "TLS_HANDSHAKE_TIMEOUT"),
		UpstreamTimeout:     parseDuration(get("UPSTREAM_TIMEOUT", "15s"), 15*time.Second, &errs, "UPSTREAM_TIMEOUT"),
		ShutdownTimeout:     parseDuration(get("SHUTDOWN_TIMEOUT", "10s"), 10*time.Second, &errs, "SHUTDOWN_TIMEOUT"),
		MaxHeaderBytes:           parseInt(get("MAX_HEADER_BYTES", "65536"), 65536, &errs, "MAX_HEADER_BYTES"),
		GeoMMDBPath:              get("GEO_MMDB_PATH", ""),
		VerifiedBotCIDRsPath:     get("VERIFIED_BOT_CIDRS_PATH", ""),
		VerifiedBotEnableFCrDNS:  parseBool(get("VERIFIED_BOT_ENABLE_FCRDNS", "true")),
		VerifiedBotFCrDNSTimeout: parseDuration(get("VERIFIED_BOT_FCRDNS_TIMEOUT", "500ms"), 500*time.Millisecond, &errs, "VERIFIED_BOT_FCRDNS_TIMEOUT"),
	}

	if cfg.MaxHeaderBytes < 4096 || cfg.MaxHeaderBytes > 1048576 {
		errs = append(errs, fmt.Errorf("MAX_HEADER_BYTES must be between 4096 and 1048576, got %d", cfg.MaxHeaderBytes))
	}

	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return cfg, nil
}

// IsAllowedHost checks whether the request Host (with optional port) is allowed.
// If AllowedCNAMEHosts is empty, all hosts are allowed (useful for local/dev setups).
func (c *Config) IsAllowedHost(host string) bool {
	if len(c.AllowedCNAMEHosts) == 0 {
		return true
	}
	normalized := NormalizeHost(host)
	if normalized == "" {
		return false
	}
	if _, ok := c.AllowedCNAMEHosts[normalized]; ok {
		return true
	}
	// Support RFC 6125 single-label wildcard entries such as "*.client.ru".
	for pattern := range c.AllowedCNAMEHosts {
		if strings.HasPrefix(pattern, "*.") {
			suffix := pattern[1:] // ".client.ru"
			if strings.HasSuffix(normalized, suffix) && len(normalized) > len(suffix) {
				prefix := normalized[:len(normalized)-len(suffix)]
				if !strings.ContainsRune(prefix, '.') {
					return true
				}
			}
		}
	}
	return false
}

// NormalizeHost lowercases a Host header value, validates syntax, and strips port / trailing dot.
func NormalizeHost(host string) string {
	h := strings.TrimSpace(strings.ToLower(host))
	if h == "" {
		return ""
	}
	if strings.ContainsAny(h, " \t\r\n@/\\?#*") {
		return ""
	}
	// Handle bracketed IPv6 literal "[::1]:8443".
	if strings.HasPrefix(h, "[") {
		idx := strings.IndexByte(h, ']')
		if idx == -1 {
			return ""
		}
		rest := h[idx+1:]
		if rest != "" {
			if !strings.HasPrefix(rest, ":") || !isValidPort(rest[1:]) {
				return ""
			}
		}
		inner := h[1:idx]
		if net.ParseIP(inner) == nil {
			return ""
		}
		return inner
	}
	if colon := strings.IndexByte(h, ':'); colon != -1 {
		// Unbracketed IPv6 literal (e.g., "::1" in allowlist config).
		if net.ParseIP(h) != nil {
			return h
		}
		// Must be host:port with a single colon and valid numeric port.
		if strings.LastIndexByte(h, ':') != colon {
			return ""
		}
		if !isValidPort(h[colon+1:]) {
			return ""
		}
		h = h[:colon]
	}
	h = strings.TrimSuffix(h, ".")
	if h == "" {
		return ""
	}
	if net.ParseIP(h) != nil {
		return h
	}
	if !isValidHostname(h) {
		return ""
	}
	return h
}

func isValidPort(p string) bool {
	if p == "" || len(p) > 5 {
		return false
	}
	n := 0
	for i := 0; i < len(p); i++ {
		c := p[i]
		if c < '0' || c > '9' {
			return false
		}
		n = n*10 + int(c-'0')
	}
	return n >= 1 && n <= 65535
}

func isValidHostname(h string) bool {
	if len(h) > 253 {
		return false
	}
	labels := strings.Split(h, ".")
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return false
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
	}
	return true
}

func parseHostSet(raw string) map[string]struct{} {
	out := make(map[string]struct{})
	if raw == "" {
		return out
	}
	for _, part := range strings.Split(raw, ",") {
		p := strings.TrimSpace(strings.ToLower(part))
		if strings.HasPrefix(p, "*.") {
			suffix := NormalizeHost(p[2:])
			if suffix != "" {
				out["*."+suffix] = struct{}{}
			}
			continue
		}
		h := NormalizeHost(p)
		if h != "" {
			out[h] = struct{}{}
		}
	}
	return out
}

func parseBool(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func parseDuration(raw string, def time.Duration, errs *[]error, name string) time.Duration {
	if raw == "" {
		return def
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		*errs = append(*errs, fmt.Errorf("invalid %s duration %q", name, raw))
		return def
	}
	return d
}

func parseInt(raw string, def int, errs *[]error, name string) int {
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		*errs = append(*errs, fmt.Errorf("invalid %s integer %q", name, raw))
		return def
	}
	return n
}
