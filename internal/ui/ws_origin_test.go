package ui

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestWSOriginAllowed(t *testing.T) {
	// An empty config, so a developer's own ui.trusted_origins answers for no case.
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	cases := []struct {
		name   string
		host   string
		origin string
		want   bool
	}{
		{"no origin (non-browser client)", "localhost:7073", "", true},
		{"allowlisted localhost", "localhost:7073", "http://localhost:7073", true},
		{"allowlisted lerd.localhost", "lerd.localhost", "http://lerd.localhost", true},
		{"same-origin custom domain", "myapp.test", "http://myapp.test", true},
		{"same-origin LAN ip", "192.168.1.10:7073", "http://192.168.1.10:7073", true},
		{"same-origin with host casing divergence", "MyApp.test", "http://myapp.test", true},
		{"cross-site hijack attempt", "localhost:7073", "http://evil.example", false},
		{"foreign origin same path", "myapp.test", "https://attacker.test", false},
		{"malformed origin", "localhost:7073", "::::not a url", false},
		// DNS rebinding: a public domain rebound to a local address sends
		// matching Origin and Host, so a bare same-origin test would accept it.
		// The local-host requirement rejects it because the domain is neither an
		// IP literal nor under a reserved local TLD.
		{"rebinding public domain", "evil.example", "http://evil.example", false},
		{"rebinding public domain with port", "attacker.com:7073", "http://attacker.com:7073", false},
		{"mdns .local same-origin", "my-mac.local:7073", "http://my-mac.local:7073", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := http.NewRequest("GET", "http://"+tc.host+"/api/lsp/php", nil)
			r.Host = tc.host
			if tc.origin != "" {
				r.Header.Set("Origin", tc.origin)
			}
			if got := wsOriginAllowed(r); got != tc.want {
				t.Fatalf("wsOriginAllowed(host=%q, origin=%q) = %v, want %v", tc.host, tc.origin, got, tc.want)
			}
		})
	}
}

// A dashboard served by a reverse proxy on another hostname is same-origin
// there, yet its name is neither local nor under a reserved TLD, so only an
// origin the user listed under ui.trusted_origins opens the socket (#3065).
func TestWSOriginAllowed_trustedOrigin(t *testing.T) {
	withTrustedOrigins(t, "https://lerd.dev.example.com")
	cases := []struct {
		name   string
		host   string
		origin string
		want   bool
	}{
		{"listed origin, proxy passes Host through", "lerd.dev.example.com", "https://lerd.dev.example.com", true},
		{"listed origin, proxy rewrote Host", "127.0.0.1:7073", "https://lerd.dev.example.com", true},
		{"same host over the other scheme", "lerd.dev.example.com", "http://lerd.dev.example.com", false},
		{"subdomain of the listed host", "sub.lerd.dev.example.com", "https://sub.lerd.dev.example.com", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := http.NewRequest("GET", "https://"+tc.host+"/api/ws", nil)
			r.Host = tc.host
			r.Header.Set("Origin", tc.origin)
			if got := wsOriginAllowed(r); got != tc.want {
				t.Fatalf("wsOriginAllowed(host=%q, origin=%q) = %v, want %v", tc.host, tc.origin, got, tc.want)
			}
		})
	}
}

// handshake asks for /api/ws the way a browser behind the reporter's proxy does
// and returns what lerd-ui answered before any upgrade.
func handshake(t *testing.T, srv *httptest.Server, host, origin string) (*http.Response, string) {
	t.Helper()
	conn, err := net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(conn, "GET /api/ws HTTP/1.1\r\nHost: "+host+"\r\nOrigin: "+origin+
		"\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"+
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	return res, string(body)
}

// The handshake over a real socket: refused, naming the setting, until the
// origin is listed, then upgraded.
func TestWSUpgrade_trustedOriginHandshake(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := wsUpgrade(w, r); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	withTrustedOrigins(t)
	res, body := handshake(t, srv, "lerd.dev.example.com", "https://lerd.dev.example.com")
	if res.StatusCode != http.StatusBadRequest || !strings.Contains(body, "ui.trusted_origins") {
		t.Fatalf("unlisted origin answered %d %q, want 400 naming ui.trusted_origins", res.StatusCode, body)
	}

	withTrustedOrigins(t, "https://lerd.dev.example.com")
	res, _ = handshake(t, srv, "lerd.dev.example.com", "https://lerd.dev.example.com")
	if res.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("listed origin answered %d, want 101", res.StatusCode)
	}
}
