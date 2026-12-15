package ui

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/geodro/lerd/internal/config"
)

// withTrustedOrigins writes the test's ui.trusted_origins through the real YAML
// key, so the documented name and the struct tag are checked together.
func withTrustedOrigins(t *testing.T, origins ...string) *config.GlobalConfig {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	cfgDir := config.ConfigDir()
	if err := os.MkdirAll(cfgDir, 0755); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	if len(origins) > 0 {
		b.WriteString("ui:\n  trusted_origins:\n")
		for _, origin := range origins {
			fmt.Fprintf(&b, "    - %q\n", origin)
		}
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "config.yaml"), []byte(b.String()), 0644); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadGlobal()
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.UI.TrustedOrigins) != len(origins) {
		t.Fatalf("ui.trusted_origins loaded %v, want %v", cfg.UI.TrustedOrigins, origins)
	}
	return cfg
}

func TestNormalizeOrigin(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"https://lerd.dev.example.com", "https://lerd.dev.example.com"},
		{"https://lerd.dev.example.com/", "https://lerd.dev.example.com"},
		{"HTTPS://Lerd.Dev.Example.com:443", "https://lerd.dev.example.com"},
		{"http://localhost:80", "http://localhost"},
		{"http://localhost:7073", "http://localhost:7073"},
		{"http://[::1]:7073", "http://[::1]:7073"},
		{"lerd.dev.example.com", ""},
		{"https://*.example.com", ""},
		{"https://lerd.dev.example.com/app", ""},
		{"https://lerd.dev.example.com/?a=1", ""},
		{"https://user@lerd.dev.example.com", ""},
		{"ftp://lerd.dev.example.com", ""},
		{"null", ""},
		{"", ""},
	}
	for _, c := range cases {
		if got, ok := normalizeOrigin(c.in); got != c.want || ok != (c.want != "") {
			t.Errorf("normalizeOrigin(%q) = %q, %v; want %q", c.in, got, ok, c.want)
		}
	}
}

// Only an origin the user listed is trusted, as written or in another case, and
// lerd's own origins stay trusted beside it.
func TestOriginTrusted_listedOrigins(t *testing.T) {
	withTrustedOrigins(t, "https://lerd.dev.example.com", "https://other.example:8443/")
	cases := []struct {
		origin string
		want   bool
	}{
		{"https://lerd.dev.example.com", true},
		{"https://Other.Example:8443", true},
		{"http://lerd.dev.example.com", false},
		{"https://sub.lerd.dev.example.com", false},
		{"https://evil.example", false},
		{"http://lerd.localhost", true},
		{"", false},
	}
	for _, c := range cases {
		if got := originTrusted(c.origin); got != c.want {
			t.Errorf("originTrusted(%q) = %v, want %v", c.origin, got, c.want)
		}
	}
}

// An entry that is not an exact origin grants nothing, so a wildcard or a bare
// hostname cannot widen the allowlist by mistake.
func TestOriginTrusted_ignoresWhatIsNotAnOrigin(t *testing.T) {
	withTrustedOrigins(t, "https://*.example.com", "lerd.dev.example.com", "https://lerd.dev.example.com/app")
	for _, origin := range []string{"https://anything.example.com", "https://lerd.dev.example.com"} {
		if originTrusted(origin) {
			t.Errorf("originTrusted(%q) = true behind entries that are not origins", origin)
		}
	}
}

// A listed origin gets the CORS headers lerd's own origins get, and no other.
func TestWithCORS_trustedOrigin(t *testing.T) {
	withTrustedOrigins(t, "https://lerd.dev.example.com")
	handler := withCORS(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	cases := []struct {
		origin string
		want   string
	}{
		{"https://lerd.dev.example.com", "https://lerd.dev.example.com"},
		{"https://evil.example", ""},
	}
	for _, c := range cases {
		req := httptest.NewRequest(http.MethodOptions, "/api/sites", nil)
		req.Header.Set("Origin", c.origin)
		rec := httptest.NewRecorder()
		handler(rec, req)
		if got := rec.Header().Get("Access-Control-Allow-Origin"); got != c.want {
			t.Errorf("Allow-Origin for %q = %q, want %q", c.origin, got, c.want)
		}
	}
}

// A cross-site request passes CSRF from a listed origin, as from lerd's own,
// and from nowhere else.
func TestPassesCSRF_crossSiteTrustedOrigin(t *testing.T) {
	withTrustedOrigins(t, "https://lerd.dev.example.com")
	cases := []struct {
		origin string
		want   bool
	}{
		{"https://lerd.dev.example.com", true},
		{"https://evil.example", false},
	}
	for _, c := range cases {
		req := httptest.NewRequest(http.MethodPost, "/api/sites", nil)
		req.Header.Set("Sec-Fetch-Site", "cross-site")
		req.Header.Set("Origin", c.origin)
		if got := passesCSRF(req); got != c.want {
			t.Errorf("passesCSRF(cross-site, origin %q) = %v, want %v", c.origin, got, c.want)
		}
	}
}
