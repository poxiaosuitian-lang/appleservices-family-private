//go:build windows

package dashboard

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGlobalProxySettingsLifecycle(t *testing.T) {
	dir := t.TempDir()
	srv, err := New(Config{Dir: dir, Port: 0})
	if err != nil {
		t.Fatalf("New server: %v", err)
	}
	defer srv.listener.Close()

	doReq := func(method, path string, body any) *httptest.ResponseRecorder {
		var reader *bytes.Reader
		if body != nil {
			raw, _ := json.Marshal(body)
			reader = bytes.NewReader(raw)
		} else {
			reader = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, srv.URL()+path, reader)
		req.Host = srv.listener.Addr().String()
		req.Header.Set("X-App-Token", srv.token)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}

	// 1. Initially disabled and unconfigured.
	rec := doReq("GET", "/api/proxy", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/proxy status=%d body=%s", rec.Code, rec.Body.String())
	}
	var pub globalProxyPublic
	if err := json.Unmarshal(rec.Body.Bytes(), &pub); err != nil {
		t.Fatalf("decode GET /api/proxy: %v", err)
	}
	if pub.Enabled || pub.Configured {
		t.Fatalf("expected initial unconfigured/disabled, got %+v", pub)
	}
	if srv.effectiveGlobalProxy() != "" {
		t.Fatalf("expected empty effectiveGlobalProxy initially")
	}

	// 2. Save 1024proxy format and enable.
	enabled := true
	secretPass := "superSecretProxyPass99"
	rec = doReq("POST", "/api/proxy", map[string]any{
		"enabled": enabled,
		"proxy":   "us.1024proxy.io:3000:user-us-ca:" + secretPass,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/proxy enable status=%d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), secretPass) {
		t.Fatalf("POST /api/proxy leaked proxy password in response")
	}
	if got := srv.effectiveGlobalProxy(); got != "socks5://user-us-ca:"+secretPass+"@us.1024proxy.io:3000" {
		t.Fatalf("effectiveGlobalProxy = %q", got)
	}
	// Verify file on disk is DPAPI encrypted and does not contain plaintext password.
	onDisk, err := os.ReadFile(filepath.Join(dir, globalProxyFileName))
	if err != nil {
		t.Fatalf("read DPAPI file: %v", err)
	}
	if bytes.Contains(onDisk, []byte(secretPass)) {
		t.Fatalf("DPAPI file on disk contains plaintext password")
	}

	// 3. GET /api/proxy returns host/user without password.
	rec = doReq("GET", "/api/proxy", nil)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), secretPass) {
		t.Fatalf("GET /api/proxy failed or leaked password: %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &pub); err != nil {
		t.Fatalf("decode GET: %v", err)
	}
	if !pub.Enabled || !pub.Configured || !pub.PasswordSaved || pub.Host != "us.1024proxy.io:3000" {
		t.Fatalf("unexpected public proxy state: %+v", pub)
	}

	// 4. Verify scoping: existing account dir without marker does NOT use proxy;
	// new account dir with onboarding marker DOES use proxy until cleared.
	existingDir := t.TempDir()
	newDir := t.TempDir()
	if got := srv.effectiveProxyForDir(existingDir, "old@example.com"); got != "" {
		t.Fatalf("existing account should not use onboarding proxy, got %q", got)
	}
	if err := markOnboardingProxy(newDir); err != nil {
		t.Fatalf("markOnboardingProxy: %v", err)
	}
	if got := srv.effectiveProxyForDir(newDir, "new@example.com"); got == "" {
		t.Fatalf("new onboarding account should use proxy")
	}
	clearOnboardingProxy(newDir)
	if got := srv.effectiveProxyForDir(newDir, "new@example.com"); got != "" {
		t.Fatalf("cleared onboarding account should return to direct, got %q", got)
	}

	// 5. Disable without re-sending proxy URL: preserves saved config, turns effective proxy off.
	rec = doReq("POST", "/api/proxy", map[string]any{"enabled": false})
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/proxy disable status=%d body=%s", rec.Code, rec.Body.String())
	}
	if srv.effectiveGlobalProxy() != "" {
		t.Fatalf("expected empty effectiveGlobalProxy after disable")
	}
	// Re-enable without re-sending proxy URL: restores saved proxy.
	rec = doReq("POST", "/api/proxy", map[string]any{"enabled": true})
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/proxy re-enable status=%d body=%s", rec.Code, rec.Body.String())
	}
	if srv.effectiveGlobalProxy() == "" {
		t.Fatalf("expected saved proxy restored after re-enable")
	}

	// 5. Clear removes config.
	rec = doReq("POST", "/api/proxy", map[string]any{"clear": true})
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/proxy clear status=%d body=%s", rec.Code, rec.Body.String())
	}
	if srv.effectiveGlobalProxy() != "" {
		t.Fatalf("expected empty effectiveGlobalProxy after clear")
	}
}
