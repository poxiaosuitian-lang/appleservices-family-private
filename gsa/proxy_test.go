package gsa

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestParseProxyURL(t *testing.T) {
	cases := []struct {
		name     string
		input    string
		wantOK   bool
		scheme   string
		host     string
		user     string
		password string
	}{
		{
			name:     "1024proxy four-part format",
			input:    "us.1024proxy.io:3000:user-region-US-sid-abc:secret123",
			wantOK:   true,
			scheme:   "socks5",
			host:     "us.1024proxy.io:3000",
			user:     "user-region-US-sid-abc",
			password: "secret123",
		},
		{
			name:     "socks5 URL with credentials",
			input:    "socks5://alice:p%40ss@proxy.example.com:1080",
			wantOK:   true,
			scheme:   "socks5",
			host:     "proxy.example.com:1080",
			user:     "alice",
			password: "p@ss",
		},
		{
			name:   "socks5h URL without credentials",
			input:  "socks5h://127.0.0.1:7890",
			wantOK: true,
			scheme: "socks5h",
			host:   "127.0.0.1:7890",
		},
		{
			name:     "http proxy URL",
			input:    "http://u1:p1@10.0.0.1:8080",
			wantOK:   true,
			scheme:   "http",
			host:     "10.0.0.1:8080",
			user:     "u1",
			password: "p1",
		},
		{
			name:   "host port shorthand defaults to socks5",
			input:  "127.0.0.1:1080",
			wantOK: true,
			scheme: "socks5",
			host:   "127.0.0.1:1080",
		},
		{
			name:   "whitespace inside rejected",
			input:  "us.1024proxy.io:3000 extra",
			wantOK: false,
		},
		{
			name:   "unsupported scheme rejected",
			input:  "ftp://proxy.example.com:21",
			wantOK: false,
		},
		{
			name:   "missing port rejected",
			input:  "socks5://proxy.example.com",
			wantOK: false,
		},
	}

	if u, err := ParseProxyURL("   "); err != nil || u != nil {
		t.Fatalf("ParseProxyURL(whitespace) = (%v, %v), want (nil, nil)", u, err)
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parsed, err := ParseProxyURL(tc.input)
			if tc.wantOK {
				if err != nil {
					t.Fatalf("ParseProxyURL(%q) unexpected error: %v", tc.input, err)
				}
				if parsed.Scheme != tc.scheme || parsed.Host != tc.host {
					t.Fatalf("got %s://%s, want %s://%s", parsed.Scheme, parsed.Host, tc.scheme, tc.host)
				}
				if tc.user != "" {
					if parsed.User == nil {
						t.Fatalf("expected user info, got nil")
					}
					pass, _ := parsed.User.Password()
					if parsed.User.Username() != tc.user || pass != tc.password {
						t.Fatalf("got user %q/%q, want %q/%q", parsed.User.Username(), pass, tc.user, tc.password)
					}
				}
			} else if err == nil {
				t.Fatalf("ParseProxyURL(%q) expected error, got %v", tc.input, parsed)
			}
		})
	}
}

func TestApplyGlobalProxyDynamicToggle(t *testing.T) {
	transport := &http.Transport{}
	ApplyGlobalProxy(transport)

	req, _ := http.NewRequest("GET", "https://gsa.apple.com/", nil)

	t.Setenv("APPLESERVICES_SOCKS_PROXY", "http://u1:p1@127.0.0.1:8888")
	got, err := transport.Proxy(req)
	if err != nil {
		t.Fatalf("transport.Proxy error: %v", err)
	}
	if got == nil || got.Host != "127.0.0.1:8888" {
		t.Fatalf("expected HTTP proxy 127.0.0.1:8888, got %v", got)
	}

	// SOCKS5 is handled via DialContext, so Proxy() should return nil.
	t.Setenv("APPLESERVICES_SOCKS_PROXY", "us.1024proxy.io:3000:user1:pass1")
	got, err = transport.Proxy(req)
	if err != nil {
		t.Fatalf("transport.Proxy error for socks5: %v", err)
	}
	if got != nil {
		t.Fatalf("expected nil Proxy URL for socks5 (handled by DialContext), got %v", got)
	}

	// Clearing the application proxy restores the system environment proxy.
	t.Setenv("APPLESERVICES_SOCKS_PROXY", "")
	got, err = transport.Proxy(req)
	if err != nil {
		t.Fatalf("transport.Proxy error when cleared: %v", err)
	}
	want, err := http.ProxyFromEnvironment(req)
	if err != nil {
		t.Fatal(err)
	}
	if (got == nil) != (want == nil) || (got != nil && got.String() != want.String()) {
		t.Fatal("clearing the application proxy did not restore environment routing")
	}
}

func TestInvalidGlobalProxyDoesNotConnectDirectly(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	for _, invalid := range []string{"ftp://127.0.0.1:1080", "socks5://missing-port", "http://127.0.0.1:99999"} {
		t.Run(invalid, func(t *testing.T) {
			t.Setenv("APPLESERVICES_SOCKS_PROXY", invalid)
			transport := &http.Transport{}
			ApplyGlobalProxy(transport)
			defer transport.CloseIdleConnections()
			client := &http.Client{Transport: transport, Timeout: time.Second}
			response, err := client.Get(server.URL)
			if response != nil {
				response.Body.Close()
			}
			if err == nil {
				t.Error("invalid proxy silently allowed a direct HTTP request")
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			conn, err := transport.DialContext(ctx, "tcp", server.Listener.Addr().String())
			if conn != nil {
				conn.Close()
			}
			if err == nil {
				t.Error("invalid proxy silently allowed a direct TCP connection")
			}
		})
	}
}

func TestWithProxyURLOverridesProcessEnvPerRequest(t *testing.T) {
	t.Setenv("APPLESERVICES_SOCKS_PROXY", "http://envuser:envpass@127.0.0.1:7777")
	transport := &http.Transport{}
	ApplyGlobalProxy(transport)
	defer transport.CloseIdleConnections()

	ctx := WithProxyURL(context.Background(), "http://ctxuser:ctxpass@127.0.0.1:8888")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://setup.icloud.com/", nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := transport.Proxy(req)
	if err != nil {
		t.Fatalf("transport.Proxy with context proxy: %v", err)
	}
	if got == nil || got.String() != "http://ctxuser:ctxpass@127.0.0.1:8888" {
		t.Fatalf("got proxy %v, want context override", got)
	}

	plainReq, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://setup.icloud.com/", nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err = transport.Proxy(plainReq)
	if err != nil {
		t.Fatalf("transport.Proxy without context proxy: %v", err)
	}
	if got == nil || got.String() != "http://envuser:envpass@127.0.0.1:7777" {
		t.Fatalf("got proxy %v, want process env fallback", got)
	}
}
