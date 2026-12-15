package ui

import (
	"net"
	"net/url"
	"strings"

	"github.com/geodro/lerd/internal/config"
)

// originTrusted reports whether an Origin is one of lerd's own dashboard origins
// or one the user listed under ui.trusted_origins, for a dashboard served through
// a reverse proxy on another hostname. A malformed entry is ignored.
func originTrusted(origin string) bool {
	if allowedCORSOrigins[origin] {
		return true
	}
	want, ok := normalizeOrigin(origin)
	if !ok {
		return false
	}
	cfg, err := config.LoadGlobal()
	if err != nil {
		return false
	}
	for _, entry := range cfg.UI.TrustedOrigins {
		if got, ok := normalizeOrigin(entry); ok && got == want {
			return true
		}
	}
	return false
}

// normalizeOrigin reduces an origin to scheme://host[:port], in lower case and
// without its default port, or reports false for anything else: a wildcard, a
// path, a query, a userinfo or a missing scheme.
func normalizeOrigin(origin string) (string, bool) {
	u, err := url.Parse(origin)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return "", false
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", false
	}
	host, port := strings.ToLower(u.Hostname()), u.Port()
	if host == "" || strings.Contains(host, "*") {
		return "", false
	}
	if (u.Scheme == "https" && port == "443") || (u.Scheme == "http" && port == "80") {
		port = ""
	}
	if port != "" {
		host = net.JoinHostPort(host, port)
	}
	return u.Scheme + "://" + host, true
}
