package config

import "testing"

func TestIsAllowedHost_WildcardAndSpoofingBypasses(t *testing.T) {
	cfg := &Config{
		AllowedCNAMEHosts: parseHostSet("fd.client.ru, *.agency.ru, ::1"),
	}

	cases := []struct {
		host string
		want bool
		note string
	}{
		{"fd.client.ru", true, "exact match"},
		{"fd.client.ru:8443", true, "exact match with port"},
		{"FD.CLIENT.RU.:443", true, "uppercase with trailing dot and port"},
		{"a.agency.ru", true, "single-label wildcard"},
		{"a.agency.ru:8443", true, "single-label wildcard with port"},
		{"evilagency.ru", false, "suffix spoofing without dot"},
		{"agency.ru", false, "bare apex should not match *.agency.ru"},
		{".agency.ru", false, "leading dot"},
		{"evil.example", false, "unrelated domain"},
		{"[::1]:8443", true, "bracketed IPv6"},
		// Adversarial cases:
		{"*.agency.ru", false, "literal wildcard string in Host header"},
		{"[::1]evil.example", false, "trailing garbage after bracketed IPv6"},
		{"evil@a.agency.ru", false, "userinfo-like @ char in Host header"},
		{"a..agency.ru", false, "empty DNS label double dot"},
		{"a.agency.ru/evil", false, "path slash in Host header"},
		{"a.b.c.agency.ru", false, "multi-level subdomain matching *.agency.ru (RFC 6125 violation)"},
		{"fd.client.ru:8443:9999", false, "malformed double-colon port"},
	}

	for _, tc := range cases {
		t.Run(tc.note, func(t *testing.T) {
			got := cfg.IsAllowedHost(tc.host)
			if got != tc.want {
				t.Errorf("IsAllowedHost(%q) = %v, want %v (%s)", tc.host, got, tc.want, tc.note)
			}
		})
	}
}

func TestConfigLoad_ValidationAndSecrets(t *testing.T) {
	baseEnv := map[string]string{
		"UPSTREAM_URL":           "http://127.0.0.1:3000",
		"INTERNAL_EDGE_HMAC_KEY": "0123456789abcdef",
		"DAILY_IP_SALT":          "0123456789abcdef",
		"TENANT_PEPPER":          "0123456789abcdef",
		"ALLOW_INSECURE_NO_TLS":  "true",
	}
	lookup := func(m map[string]string) func(string) (string, bool) {
		return func(k string) (string, bool) {
			v, ok := m[k]
			return v, ok
		}
	}

	if _, err := Load(lookup(baseEnv)); err != nil {
		t.Fatalf("expected valid dev config, got error: %v", err)
	}

	// Whitespace-padded short secret rejected
	bad := cloneMap(baseEnv)
	bad["INTERNAL_EDGE_HMAC_KEY"] = "   short   "
	if _, err := Load(lookup(bad)); err == nil {
		t.Error("expected error for short secret")
	}

	// Non-http/https upstream scheme rejected
	bad = cloneMap(baseEnv)
	bad["UPSTREAM_URL"] = "file:///etc/passwd"
	if _, err := Load(lookup(bad)); err == nil {
		t.Error("expected error for file:// upstream URL")
	}

	// Cert/key mismatch rejected even in insecure dev mode
	bad = cloneMap(baseEnv)
	bad["TLS_CERT_FILE"] = "cert.pem"
	if _, err := Load(lookup(bad)); err == nil {
		t.Error("expected error when only TLS_CERT_FILE is set")
	}

	// MaxHeaderBytes bounds
	bad = cloneMap(baseEnv)
	bad["MAX_HEADER_BYTES"] = "1024"
	if _, err := Load(lookup(bad)); err == nil {
		t.Error("expected error for MAX_HEADER_BYTES < 4096")
	}

	// Empty ALLOWED_CNAME_HOSTS silently allows ANY Host header
	cfg, _ := Load(lookup(baseEnv))
	if cfg.IsAllowedHost("attacker.invalid") {
		t.Log("NOTE: empty ALLOWED_CNAME_HOSTS permits arbitrary Host headers (documented dev fallback, risky if unset in prod)")
	}
}

func cloneMap(src map[string]string) map[string]string {
	dst := make(map[string]string, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}
