package icloud

import (
	"bytes"
	"context"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Laky-64/appleservices/internal/srp"
)

// Compute proofs from the server's verifier and private ephemeral, independently
// of the production client/key helper. Only synthetic credentials are used.
func webServerProofs(protocol string, a *big.Int) (salt, bPublic, m1, m2 []byte) {
	hash := func(parts ...[]byte) []byte {
		h := sha256.New()
		for _, p := range parts {
			h.Write(p)
		}
		return h.Sum(nil)
	}
	p := srp.NewParams()
	pad := func(n *big.Int) []byte { return n.FillBytes(make([]byte, 256)) }
	salt = []byte("synthetic-salt")
	input := hash([]byte("synthetic-password"))
	if protocol == "s2k_fo" {
		input = []byte(hex.EncodeToString(input))
	}
	key, _ := pbkdf2.Key(sha256.New, string(input), salt, 1000, 32)
	x := new(big.Int).SetBytes(hash(salt, hash([]byte(":"), key)))
	v := new(big.Int).Exp(p.G, x, p.N)
	k := new(big.Int).SetBytes(hash(pad(p.N), pad(p.G)))
	b := big.NewInt(11731)
	B := new(big.Int).Mod(new(big.Int).Add(new(big.Int).Mul(k, v), new(big.Int).Exp(p.G, b, p.N)), p.N)
	u := new(big.Int).SetBytes(hash(pad(a), pad(B)))
	S := new(big.Int).Exp(new(big.Int).Mul(a, new(big.Int).Exp(v, u, p.N)), b, p.N)
	K := hash(S.Bytes())
	xor := hash(pad(p.N))
	hg := hash(pad(p.G))
	for i := range xor {
		xor[i] ^= hg[i]
	}
	m1 = hash(xor, hash([]byte("owner@example.test")), salt, a.Bytes(), B.Bytes(), K)
	m2 = hash(a.Bytes(), m1, K)
	return salt, B.Bytes(), m1, m2
}

func TestWebAuthenticationNegotiatesProtocolAndKeepsRequestContext(t *testing.T) {
	for _, protocol := range []string{"s2k", "s2k_fo", "unsupported"} {
		t.Run(protocol, func(t *testing.T) {
			var frame, fingerprint, origin string
			var wantM1, wantM2 []byte
			completes := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.URL.Path == "/auth/authorize/signin" {
					frame = r.URL.Query().Get("state")
					if frame == "" || frame != r.URL.Query().Get("frame_id") || frame != r.URL.Query().Get("iframeId") {
						t.Error("authorize frame mismatch")
					}
					w.Header().Set("scnt", "synthetic-context")
					w.Write([]byte(`{}`))
					return
				}
				if r.Header.Get("Origin") != origin || r.Header.Get("X-Apple-OAuth-State") != frame || r.Header.Get("X-Apple-Frame-Id") != frame || r.Header.Get("scnt") != "synthetic-context" {
					t.Error("authentication context changed")
				}
				fd := r.Header.Get("X-Apple-I-FD-Client-Info")
				if fingerprint == "" {
					fingerprint = fd
				}
				if fd == "" || fd != fingerprint {
					t.Error("fingerprint changed within handshake")
				}
				switch r.URL.Path {
				case "/auth/federate":
					w.Write([]byte(`{}`))
				case "/auth/signin/init":
					var req struct{ A string }
					if json.NewDecoder(r.Body).Decode(&req) != nil {
						t.Error("invalid init")
						http.Error(w, "", 400)
						return
					}
					A, e := base64.StdEncoding.DecodeString(req.A)
					if e != nil || len(A) == 0 {
						t.Error("invalid public key")
						http.Error(w, "", 400)
						return
					}
					salt, B, m1, m2 := webServerProofs(protocol, new(big.Int).SetBytes(A))
					wantM1, wantM2 = m1, m2
					json.NewEncoder(w).Encode(map[string]any{"iteration": 1000, "salt": base64.StdEncoding.EncodeToString(salt), "b": base64.StdEncoding.EncodeToString(B), "c": "synthetic-challenge", "protocol": protocol})
				case "/auth/signin/complete":
					completes++
					var req struct{ M1, M2, C string }
					if json.NewDecoder(r.Body).Decode(&req) != nil {
						t.Error("invalid complete")
					}
					m1, _ := base64.StdEncoding.DecodeString(req.M1)
					m2, _ := base64.StdEncoding.DecodeString(req.M2)
					if !bytes.Equal(m1, wantM1) || !bytes.Equal(m2, wantM2) || req.C != "synthetic-challenge" {
						t.Error("client proof does not match independent server")
					}
					// End after proof validation; no real account session or OTP.
					w.WriteHeader(401)
					w.Write([]byte(`{"serviceErrors":[{"code":"-20101"}],"private":"must-not-leak"}`))
				default:
					t.Error("unexpected authentication continuation")
					http.Error(w, "", 500)
				}
			}))
			defer server.Close()
			origin = server.URL
			c := &HideMyEmailClient{appleID: "owner@example.test", serviceName: "mccgateway", authBase: server.URL + "/auth", sessionPath: filepath.Join(t.TempDir(), "session.json")}
			err := c.Authenticate(context.Background(), "synthetic-password", nil)
			if err == nil || strings.Contains(err.Error(), "must-not-leak") {
				t.Fatal("invalid or unsafe authentication result")
			}
			if protocol == "unsupported" {
				if completes != 0 {
					t.Fatal("unknown protocol submitted a proof")
				}
			} else if completes != 1 {
				t.Fatal("proof not submitted exactly once")
			}
		})
	}
}

func TestWebAuthRetriesPreCredentialInitTransportDropAndNeverReplaysComplete(t *testing.T) {
	t.Run("transient-init-drop-recovers-and-submits-proof-once", func(t *testing.T) {
		inits, completes := 0, 0
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/auth/authorize/signin":
				w.Header().Set("scnt", "synthetic-context")
				w.Write([]byte(`{}`))
			case "/auth/federate":
				w.Write([]byte(`{}`))
			case "/auth/signin/init":
				inits++
				if inits == 1 {
					if hj, ok := w.(http.Hijacker); ok {
						if conn, _, err := hj.Hijack(); err == nil {
							conn.Close()
							return
						}
					}
					t.Fatal("hijack unavailable")
				}
				var req struct{ A string }
				if json.NewDecoder(r.Body).Decode(&req) != nil {
					http.Error(w, "", 400)
					return
				}
				A, _ := base64.StdEncoding.DecodeString(req.A)
				salt, B, _, _ := webServerProofs("s2k", new(big.Int).SetBytes(A))
				json.NewEncoder(w).Encode(map[string]any{"iteration": 1000, "salt": base64.StdEncoding.EncodeToString(salt), "b": base64.StdEncoding.EncodeToString(B), "c": "synthetic-challenge", "protocol": "s2k"})
			case "/auth/signin/complete":
				completes++
				w.WriteHeader(401)
				w.Write([]byte(`{"serviceErrors":[{"code":"-20101"}]}`))
			default:
				http.Error(w, "", 500)
			}
		}))
		defer server.Close()
		c := &HideMyEmailClient{appleID: "owner@example.test", serviceName: "mccgateway", authBase: server.URL + "/auth", sessionPath: filepath.Join(t.TempDir(), "session.json")}
		err := c.Authenticate(context.Background(), "synthetic-password", nil)
		if err == nil {
			t.Fatal("expected controlled 401 stop after proof validation")
		}
		if inits != 2 {
			t.Fatalf("expected 1 retry on pre-credential /signin/init transport drop, got %d attempts", inits)
		}
		if completes != 1 {
			t.Fatalf("expected exactly 1 /signin/complete proof submission, got %d", completes)
		}
	})

	t.Run("persistent-init-drop-surfaces-safe-kind", func(t *testing.T) {
		inits := 0
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/auth/authorize/signin", "/auth/federate":
				w.Header().Set("Content-Type", "application/json")
				w.Write([]byte(`{}`))
			case "/auth/signin/init":
				inits++
				if hj, ok := w.(http.Hijacker); ok {
					if conn, _, err := hj.Hijack(); err == nil {
						conn.Close()
						return
					}
				}
				t.Fatal("hijack unavailable")
			default:
				http.Error(w, "", 500)
			}
		}))
		defer server.Close()
		c := &HideMyEmailClient{appleID: "owner@example.test", serviceName: "mccgateway", authBase: server.URL + "/auth", sessionPath: filepath.Join(t.TempDir(), "session.json")}
		err := c.Authenticate(context.Background(), "synthetic-password", nil)
		if err == nil || !strings.Contains(err.Error(), "Apple web SRP challenge failed (") || strings.Contains(err.Error(), server.URL) {
			t.Fatalf("unexpected SRP init transport error: %v", err)
		}
		if inits != 2 {
			t.Fatalf("expected at most 2 /signin/init attempts, got %d", inits)
		}
	})

	t.Run("complete-transport-drop-is-never-replayed", func(t *testing.T) {
		completes := 0
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/auth/authorize/signin", "/auth/federate":
				w.Write([]byte(`{}`))
			case "/auth/signin/init":
				var req struct{ A string }
				_ = json.NewDecoder(r.Body).Decode(&req)
				A, _ := base64.StdEncoding.DecodeString(req.A)
				salt, B, _, _ := webServerProofs("s2k", new(big.Int).SetBytes(A))
				json.NewEncoder(w).Encode(map[string]any{"iteration": 1000, "salt": base64.StdEncoding.EncodeToString(salt), "b": base64.StdEncoding.EncodeToString(B), "c": "synthetic-challenge", "protocol": "s2k"})
			case "/auth/signin/complete":
				completes++
				if hj, ok := w.(http.Hijacker); ok {
					if conn, _, err := hj.Hijack(); err == nil {
						conn.Close()
						return
					}
				}
				t.Fatal("hijack unavailable")
			}
		}))
		defer server.Close()
		c := &HideMyEmailClient{appleID: "owner@example.test", serviceName: "mccgateway", authBase: server.URL + "/auth", sessionPath: filepath.Join(t.TempDir(), "session.json")}
		err := c.Authenticate(context.Background(), "synthetic-password", nil)
		if err == nil || !strings.Contains(err.Error(), io.EOF.Error()) && !strings.Contains(strings.ToLower(err.Error()), "connection") {
			t.Fatalf("expected transport error from dropped /signin/complete, got %v", err)
		}
		if completes != 1 {
			t.Fatalf("/signin/complete was replayed on transport drop: %d attempts", completes)
		}
	})
}

func TestWebAuthPost2FARecoversFromIdleDropTrustAndSetupTransportDrops(t *testing.T) {
	oldDelay := hmeEntitlementRetryDelay
	hmeEntitlementRetryDelay = 5 * time.Millisecond
	defer func() { hmeEntitlementRetryDelay = oldDelay }()

	var trustCalls, accountLoginCalls, codePosts, listCalls, reserveCalls int
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/auth/authorize/signin":
			w.Header().Set("scnt", "synthetic-context")
			w.Write([]byte(`{}`))
		case "/auth/federate":
			w.Write([]byte(`{}`))
		case "/auth/signin/init":
			var req struct{ A string }
			_ = json.NewDecoder(r.Body).Decode(&req)
			A, _ := base64.StdEncoding.DecodeString(req.A)
			salt, B, _, _ := webServerProofs("s2k", new(big.Int).SetBytes(A))
			json.NewEncoder(w).Encode(map[string]any{"iteration": 1000, "salt": base64.StdEncoding.EncodeToString(salt), "b": base64.StdEncoding.EncodeToString(B), "c": "synthetic-challenge", "protocol": "s2k"})
		case "/auth/signin/complete":
			w.WriteHeader(http.StatusConflict)
			w.Write([]byte(`{"authType":"hsa2"}`))
		case "/auth/verify/trusteddevice/securitycode":
			if r.Method == http.MethodPut {
				w.WriteHeader(http.StatusAccepted)
				w.Write([]byte(`{}`))
				return
			}
			codePosts++
			w.Header().Set("X-Apple-Session-Token", "synthetic-session-token")
			w.Header().Set("X-Apple-ID-Account-Country", "USA")
			w.Write([]byte(`{"valid":true}`))
		case "/auth/2sv/trust":
			trustCalls++
			if trustCalls == 1 {
				if hj, ok := w.(http.Hijacker); ok {
					if conn, _, err := hj.Hijack(); err == nil {
						conn.Close()
						return
					}
				}
				t.Fatal("hijack unavailable")
			}
			w.Header().Set("X-Apple-TwoSV-Trust-Token", "synthetic-trust-token")
			w.WriteHeader(http.StatusNoContent)
		case "/setup/accountLogin":
			accountLoginCalls++
			if accountLoginCalls == 1 {
				if hj, ok := w.(http.Hijacker); ok {
					if conn, _, err := hj.Hijack(); err == nil {
						conn.Close()
						return
					}
				}
				t.Fatal("hijack unavailable")
			}
			http.SetCookie(w, &http.Cookie{Name: "X-APPLE-WEBAUTH-TOKEN", Value: "web-token", Path: "/"})
			http.SetCookie(w, &http.Cookie{Name: "X-APPLE-WEBAUTH-USER", Value: "web-user", Path: "/"})
			if accountLoginCalls == 2 {
				// Simulate brief family-entitlement propagation lag on first response.
				json.NewEncoder(w).Encode(map[string]any{
					"dsInfo":      map[string]any{"dsid": "123", "languageCode": "en-us"},
					"webservices": map[string]any{},
				})
				return
			}
			json.NewEncoder(w).Encode(map[string]any{
				"dsInfo":      map[string]any{"dsid": "123", "languageCode": "en-us"},
				"webservices": map[string]any{"premiummailsettings": map[string]any{"url": server.URL}},
			})
		case "/v2/hme/list":
			listCalls++
			if listCalls == 1 {
				if hj, ok := w.(http.Hijacker); ok {
					if conn, _, err := hj.Hijack(); err == nil {
						conn.Close()
						return
					}
				}
				t.Fatal("hijack unavailable")
			}
			json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result": map[string]any{
					"forwardToEmails": []string{"owner@icloud.com"},
					"hmeEmails":       []any{},
				},
			})
		case "/v1/hme/reserve":
			reserveCalls++
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, err := hj.Hijack(); err == nil {
					conn.Close()
					return
				}
			}
			t.Fatal("hijack unavailable")
		default:
			http.Error(w, "", 404)
		}
	}))
	defer server.Close()

	client := &HideMyEmailClient{
		appleID:     "owner@example.test",
		authBase:    server.URL + "/auth",
		setupBase:   server.URL + "/setup",
		sessionPath: filepath.Join(t.TempDir(), "hme-session.json"),
	}
	err := client.Authenticate(context.Background(), "synthetic-password", func(context.Context) (string, error) {
		// Simulate server/proxy closing the idle connection while waiting for the next TOTP window.
		server.CloseClientConnections()
		return "123456", nil
	})
	if err != nil {
		t.Fatalf("Authenticate() failed to recover from post-2FA drops: %v", err)
	}
	if codePosts != 1 || trustCalls != 2 || accountLoginCalls != 3 {
		t.Fatalf("unexpected call counts: codePosts=%d trustCalls=%d accountLoginCalls=%d", codePosts, trustCalls, accountLoginCalls)
	}
	// Replace jar/http with server-compatible cookie jar only if needed (resetHTTP already set cookies).
	info, err := client.List(context.Background())
	if err != nil || info == nil || len(info.ForwardToEmails) != 1 || listCalls != 2 {
		t.Fatalf("List() did not recover from single GET transport drop: info=%#v err=%v calls=%d", info, err, listCalls)
	}
	// Mutating POST must never be retried on a transport drop.
	if err := client.Reserve(context.Background(), "alias@icloud.com", "shop", ""); err == nil || reserveCalls != 1 || strings.Contains(err.Error(), server.URL) {
		t.Fatalf("Reserve() replayed POST or leaked URL: err=%v calls=%d", err, reserveCalls)
	}
}

func TestWebAuthRetriesTransientSRPInit900007Once(t *testing.T) {
	oldDelay := webSRPInitRetryDelay
	webSRPInitRetryDelay = 5 * time.Millisecond
	defer func() { webSRPInitRetryDelay = oldDelay }()

	t.Run("retries-900007-once-before-password-proof", func(t *testing.T) {
		var authorizes, federates, inits, completes int
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/auth/authorize/signin":
				authorizes++
				w.Header().Set("scnt", "ctx-"+strings.Repeat("a", authorizes))
				w.Write([]byte(`{}`))
			case "/auth/federate":
				federates++
				w.Write([]byte(`{}`))
			case "/auth/signin/init":
				inits++
				if inits == 1 {
					w.WriteHeader(http.StatusBadRequest)
					w.Write([]byte(`{"serviceErrors":[{"code":"-900007","message":"Temporary error"}]}`))
					return
				}
				var req struct{ A string }
				_ = json.NewDecoder(r.Body).Decode(&req)
				A, _ := base64.StdEncoding.DecodeString(req.A)
				salt, B, _, _ := webServerProofs("s2k", new(big.Int).SetBytes(A))
				json.NewEncoder(w).Encode(map[string]any{"iteration": 1000, "salt": base64.StdEncoding.EncodeToString(salt), "b": base64.StdEncoding.EncodeToString(B), "c": "synthetic-challenge", "protocol": "s2k"})
			case "/auth/signin/complete":
				completes++
				http.Error(w, `{"serviceErrors":[{"code":"-20101"}]}`, http.StatusUnauthorized)
			default:
				http.Error(w, "", 404)
			}
		}))
		defer server.Close()

		c := &HideMyEmailClient{appleID: "owner@example.test", serviceName: "mccgateway", authBase: server.URL + "/auth", sessionPath: filepath.Join(t.TempDir(), "session.json")}
		err := c.Authenticate(context.Background(), "synthetic-password", nil)
		if err == nil {
			t.Fatal("expected controlled 401 stop on /signin/complete")
		}
		if authorizes != 2 || federates != 2 || inits != 2 || completes != 1 {
			t.Fatalf("unexpected counts: authorizes=%d federates=%d inits=%d completes=%d", authorizes, federates, inits, completes)
		}
	})

	t.Run("does-not-retry-other-400-codes", func(t *testing.T) {
		var inits int
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/auth/authorize/signin", "/auth/federate":
				w.Write([]byte(`{}`))
			case "/auth/signin/init":
				inits++
				w.WriteHeader(http.StatusBadRequest)
				w.Write([]byte(`{"serviceErrors":[{"code":"-20101"}]}`))
			default:
				http.Error(w, "", 404)
			}
		}))
		defer server.Close()

		c := &HideMyEmailClient{appleID: "owner@example.test", serviceName: "mccgateway", authBase: server.URL + "/auth", sessionPath: filepath.Join(t.TempDir(), "session.json")}
		err := c.Authenticate(context.Background(), "synthetic-password", nil)
		if err == nil || !strings.Contains(err.Error(), "代码 -20101") {
			t.Fatalf("unexpected error: %v", err)
		}
		if inits != 1 {
			t.Fatalf("non-900007 400 retried: %d attempts", inits)
		}
	})
}

func TestWebAuthRetriesPerRequestTimeoutOnSetupAndNeverReplaysComplete(t *testing.T) {
	oldTimeout := hmeHTTPTimeout
	hmeHTTPTimeout = 120 * time.Millisecond
	defer func() { hmeHTTPTimeout = oldTimeout }()

	t.Run("accountLogin-client-timeout-retries-once-while-ctx-alive", func(t *testing.T) {
		var accountLoginCalls, trustCalls, codePosts int
		var server *httptest.Server
		server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/auth/authorize/signin":
				w.Header().Set("scnt", "synthetic-context")
				w.Write([]byte(`{}`))
			case "/auth/federate":
				w.Write([]byte(`{}`))
			case "/auth/signin/init":
				var req struct{ A string }
				_ = json.NewDecoder(r.Body).Decode(&req)
				A, _ := base64.StdEncoding.DecodeString(req.A)
				salt, B, _, _ := webServerProofs("s2k", new(big.Int).SetBytes(A))
				json.NewEncoder(w).Encode(map[string]any{"iteration": 1000, "salt": base64.StdEncoding.EncodeToString(salt), "b": base64.StdEncoding.EncodeToString(B), "c": "synthetic-challenge", "protocol": "s2k"})
			case "/auth/signin/complete":
				w.WriteHeader(http.StatusConflict)
				w.Write([]byte(`{"authType":"hsa2"}`))
			case "/auth/verify/trusteddevice/securitycode":
				if r.Method == http.MethodPut {
					w.WriteHeader(http.StatusAccepted)
					w.Write([]byte(`{}`))
					return
				}
				codePosts++
				w.Header().Set("X-Apple-Session-Token", "synthetic-session-token")
				w.Header().Set("X-Apple-ID-Account-Country", "USA")
				w.Write([]byte(`{"valid":true}`))
			case "/auth/2sv/trust":
				trustCalls++
				if trustCalls == 1 {
					select {
					case <-r.Context().Done():
					case <-time.After(300 * time.Millisecond):
					}
					return
				}
				w.Header().Set("X-Apple-TwoSV-Trust-Token", "synthetic-trust-token")
				w.WriteHeader(http.StatusNoContent)
			case "/setup/accountLogin":
				accountLoginCalls++
				if accountLoginCalls == 1 {
					select {
					case <-r.Context().Done():
					case <-time.After(300 * time.Millisecond):
					}
					return
				}
				http.SetCookie(w, &http.Cookie{Name: "X-APPLE-WEBAUTH-TOKEN", Value: "web-token", Path: "/"})
				http.SetCookie(w, &http.Cookie{Name: "X-APPLE-WEBAUTH-USER", Value: "web-user", Path: "/"})
				json.NewEncoder(w).Encode(map[string]any{
					"dsInfo":      map[string]any{"dsid": "123", "languageCode": "en-us"},
					"webservices": map[string]any{"premiummailsettings": map[string]any{"url": server.URL}},
				})
			default:
				http.Error(w, "", 404)
			}
		}))
		defer server.Close()

		c := &HideMyEmailClient{
			appleID:     "owner@example.test",
			authBase:    server.URL + "/auth",
			setupBase:   server.URL + "/setup",
			sessionPath: filepath.Join(t.TempDir(), "hme-session.json"),
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := c.Authenticate(ctx, "synthetic-password", func(context.Context) (string, error) {
			return "123456", nil
		}); err != nil {
			t.Fatalf("Authenticate() failed to recover from per-request timeout: %v", err)
		}
		if codePosts != 1 || trustCalls != 2 || accountLoginCalls != 2 {
			t.Fatalf("unexpected call counts: codePosts=%d trustCalls=%d accountLoginCalls=%d", codePosts, trustCalls, accountLoginCalls)
		}
	})

	t.Run("accountLogin-503-retries-once", func(t *testing.T) {
		var accountLoginCalls int
		var server *httptest.Server
		server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/accountLogin" {
				http.Error(w, "", 404)
				return
			}
			accountLoginCalls++
			if accountLoginCalls == 1 {
				http.Error(w, "busy", http.StatusServiceUnavailable)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "X-APPLE-WEBAUTH-TOKEN", Value: "web-token", Path: "/"})
			http.SetCookie(w, &http.Cookie{Name: "X-APPLE-WEBAUTH-USER", Value: "web-user", Path: "/"})
			json.NewEncoder(w).Encode(map[string]any{
				"dsInfo":      map[string]any{"dsid": "123", "languageCode": "en-us"},
				"webservices": map[string]any{"premiummailsettings": map[string]any{"url": server.URL}},
			})
		}))
		defer server.Close()

		c := &HideMyEmailClient{
			appleID:     "owner@example.test",
			setupBase:   server.URL,
			sessionPath: filepath.Join(t.TempDir(), "hme-session.json"),
		}
		c.resetHTTP()
		if err := c.accountLogin(context.Background(), &hmeAuthState{sessionToken: "sess", accountCountry: "USA", trustToken: "trust"}, false); err != nil {
			t.Fatalf("accountLogin() failed to recover from transient 503: %v", err)
		}
		if accountLoginCalls != 2 {
			t.Fatalf("expected 2 accountLogin calls, got %d", accountLoginCalls)
		}
	})

	t.Run("caller-ctx-deadline-does-not-retry", func(t *testing.T) {
		var accountLoginCalls int
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			accountLoginCalls++
			select {
			case <-r.Context().Done():
			case <-time.After(300 * time.Millisecond):
			}
		}))
		defer server.Close()

		c := &HideMyEmailClient{
			appleID:     "owner@example.test",
			setupBase:   server.URL,
			sessionPath: filepath.Join(t.TempDir(), "hme-session.json"),
		}
		c.resetHTTP()
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		err := c.accountLogin(ctx, &hmeAuthState{sessionToken: "sess", accountCountry: "USA", trustToken: "trust"}, false)
		if err == nil || !strings.Contains(err.Error(), "timeout") {
			t.Fatalf("expected timeout error on caller ctx expiry, got %v", err)
		}
		if accountLoginCalls != 1 {
			t.Fatalf("caller ctx timeout retried: got %d calls", accountLoginCalls)
		}
	})

	t.Run("complete-timeout-is-never-replayed", func(t *testing.T) {
		var completes int
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/auth/authorize/signin", "/auth/federate":
				w.Write([]byte(`{}`))
			case "/auth/signin/init":
				var req struct{ A string }
				_ = json.NewDecoder(r.Body).Decode(&req)
				A, _ := base64.StdEncoding.DecodeString(req.A)
				salt, B, _, _ := webServerProofs("s2k", new(big.Int).SetBytes(A))
				json.NewEncoder(w).Encode(map[string]any{"iteration": 1000, "salt": base64.StdEncoding.EncodeToString(salt), "b": base64.StdEncoding.EncodeToString(B), "c": "synthetic-challenge", "protocol": "s2k"})
			case "/auth/signin/complete":
				completes++
				select {
				case <-r.Context().Done():
				case <-time.After(300 * time.Millisecond):
				}
			}
		}))
		defer server.Close()

		c := &HideMyEmailClient{appleID: "owner@example.test", serviceName: "mccgateway", authBase: server.URL + "/auth", sessionPath: filepath.Join(t.TempDir(), "session.json")}
		err := c.Authenticate(context.Background(), "synthetic-password", nil)
		if err == nil {
			t.Fatal("expected timeout error from /signin/complete")
		}
		if completes != 1 {
			t.Fatalf("/signin/complete was replayed on timeout: %d attempts", completes)
		}
	})
}
