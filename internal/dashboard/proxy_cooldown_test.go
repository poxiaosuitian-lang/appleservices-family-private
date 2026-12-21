//go:build windows

package dashboard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Laky-64/appleservices/internal/control"
)

func TestRotateProxySessionURLPreservesFormatAndRotatesSID(t *testing.T) {
	orig := "socks5://acct123-region-US-st-California-sid-abcd1234-t-5:secretPass@us.1024proxy.io:3000"
	next, ok := rotateProxySessionURL(orig)
	if !ok {
		t.Fatal("expected -sid- token to rotate")
	}
	if next == orig {
		t.Fatal("rotated proxy URL did not change")
	}
	parsed, err := url.Parse(next)
	if err != nil {
		t.Fatalf("rotated URL invalid: %v", err)
	}
	if parsed.Scheme != "socks5" || parsed.Host != "us.1024proxy.io:3000" {
		t.Fatalf("unexpected scheme/host: %s %s", parsed.Scheme, parsed.Host)
	}
	pass, _ := parsed.User.Password()
	if pass != "secretPass" {
		t.Fatalf("password altered: got %q", pass)
	}
	user := parsed.User.Username()
	if !strings.HasPrefix(user, "acct123-region-US-st-California-sid-") || !strings.HasSuffix(user, "-t-5") {
		t.Fatalf("username prefix/suffix altered: %q", user)
	}
	if strings.Contains(user, "abcd1234") {
		t.Fatalf("old session token still present: %q", user)
	}

	plain := "socks5://plainuser:secretPass@us.1024proxy.io:3000"
	unchanged, ok := rotateProxySessionURL(plain)
	if ok || unchanged != plain {
		t.Fatalf("expected plain username not to rotate: ok=%v got=%q", ok, unchanged)
	}
}

func TestRotateGlobalProxyOnFailureCoolsDownIPFor48HoursAndSkipsBlockedIPs(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	srv := &Server{
		config:  Config{Dir: dir},
		token:   "test-token",
		nowFunc: func() time.Time { return now },
	}
	initialURL := "socks5://acct123-region-US-st-California-sid-aaaa1111-t-5:pw@us.1024proxy.io:3000"
	srv.proxyMu.Lock()
	if err := srv.saveGlobalProxyLocked(globalProxyConfig{Version: 1, Enabled: true, RawURL: initialURL}); err != nil {
		srv.proxyMu.Unlock()
		t.Fatal(err)
	}
	// Pre-populate one already-cooled-down IP and set CurrentIP to the failing IP.
	if err := srv.saveProxyCooldownLocked(proxyCooldownFile{
		Version:   1,
		CurrentIP: "45.50.145.129",
		Entries: map[string]proxyCooldownEntry{
			"76.240.116.65": {
				IP:           "76.240.116.65",
				Reason:       "previous-503",
				CreatedAt:    now.Add(-2 * time.Hour),
				BlockedUntil: now.Add(46 * time.Hour),
			},
		},
	}); err != nil {
		srv.proxyMu.Unlock()
		t.Fatal(err)
	}
	srv.proxyMu.Unlock()

	// Probe sequence: 1st dead node, 2nd repeats failing IP, 3rd hits pre-existing cooled IP, 4th returns clean IP.
	probeIdx := 0
	srv.probeProxyIP = func(_ context.Context, rawURL string) (proxyProbeInfo, error) {
		probeIdx++
		switch probeIdx {
		case 1:
			return proxyProbeInfo{}, errors.New("proxy timeout")
		case 2:
			return proxyProbeInfo{IP: "45.50.145.129", Country: "US", Region: "California"}, nil
		case 3:
			return proxyProbeInfo{IP: "76.240.116.65", Country: "US", Region: "California"}, nil
		default:
			return proxyProbeInfo{IP: "104.28.19.44", Country: "US", Region: "Texas", City: "Dallas"}, nil
		}
	}

	res := srv.rotateGlobalProxyOnFailure(context.Background(), "gsa-503")
	if !res.Rotated || res.OldIP != "45.50.145.129" || res.NewIP != "104.28.19.44" || res.CooldownCount != 2 {
		t.Fatalf("unexpected rotation result: %+v", res)
	}
	if probeIdx != 4 {
		t.Fatalf("expected 4 probes skipping failed & cooled IPs, got %d", probeIdx)
	}

	// Verify 45.50.145.129 is persisted in 48h cooldown and global-proxy.dpapi was rotated.
	srv.proxyMu.Lock()
	cfg, err := srv.loadGlobalProxyLocked()
	state, _ := srv.loadProxyCooldownLocked(now)
	srv.proxyMu.Unlock()
	if err != nil || cfg.RawURL == initialURL {
		t.Fatalf("global proxy was not rotated on disk: err=%v url=%q", err, cfg.RawURL)
	}
	entry, ok := state.Entries["45.50.145.129"]
	if !ok || !entry.BlockedUntil.Equal(now.Add(48*time.Hour)) {
		t.Fatalf("bad IP did not receive exact 48h cooldown: %+v", entry)
	}
	if state.CurrentIP != "104.28.19.44" {
		t.Fatalf("CurrentIP = %q, want 104.28.19.44", state.CurrentIP)
	}

	// Verify cooldown persists at 47h59m and expires at 48h01m.
	now = now.Add(47*time.Hour + 59*time.Minute)
	if _, count := srv.proxyCooldownSummary(); count != 1 {
		// 76.240.116.65 expired (was +46h), 45.50.145.129 still active (+48h).
		t.Fatalf("expected 1 active cooldown at 47h59m, got %d", count)
	}
	now = now.Add(2 * time.Minute)
	if _, count := srv.proxyCooldownSummary(); count != 0 {
		t.Fatalf("expected 0 active cooldowns after 48h01m, got %d", count)
	}
}

func TestProxyFailureClassifiersAndDirectAccountIsolation(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "daemon.err.log")

	for _, tc := range []struct {
		line       string
		wantReason string
	}{
		{`trusted-device: appleservices: login: gsa: init request: gsa: no usable response (HTTP 503)`, "gsa-503"},
		{`2026-12-21T10:27:18Z Login state=account_inactive error=gsa http=0 code=-20755`, "account-inactive"},
		{`2026-12-21T04:25:02Z Renewal state=reconnect_required error=gsa http=0 code=-22421`, "gsa-22421"},
		{`trusted-device: aps: courier TLS verification or handshake failed`, "aps-handshake"},
		{`trusted-device: appleservices: login: gsa: init request: gsa: request failed: Post "https://gsa.apple.com/grandslam/GsService2": EOF`, "gsa-transport"},
		{`trusted-device: appleservices: iCloud login: icloud: mobileme delegate refused status=1`, ""},
		{`trusted-device: gsa: complete rejected (protocol=s2k, ec=-22406) - server said: Enter the correct password`, ""},
		{`trusted-device: gsa: complete rejected (ec=-20101)`, ""},
	} {
		if err := os.WriteFile(logPath, []byte(tc.line+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if got := proxyFailureReasonFromLog(logPath); got != tc.wantReason {
			t.Fatalf("proxyFailureReasonFromLog(%q) = %q, want %q", tc.line, got, tc.wantReason)
		}
	}

	if _, ok := isProxyActionFailure("family-add-self", control.Result{Message: "加入家庭失败：该账号与母号的 iTunes 商店国家/地区不一致"}); ok {
		t.Fatal("region mismatch must not rotate proxy")
	}
	if _, ok := isProxyActionFailure("family-add-self", control.Result{Message: "家庭操作未完成：ephemeral FamilyKit authentication failed"}); !ok {
		t.Fatal("ephemeral FamilyKit failure should trigger proxy rotation")
	}
	if _, ok := isProxyActionFailure("activation-plan", control.Result{Message: "未能重新验证 Apple 登录，已停止本次激活（gsa: init request, request failed, TLS handshake timeout）"}); !ok {
		t.Fatal("activation TLS timeout should trigger proxy rotation")
	}
	if _, ok := isProxyActionFailure("hme-server-web-recover", control.Result{Message: "本机 iCloud 网页会话尚未通过验证：SRP init: Apple 网页登录未完成（HTTP 400，代码 -900007）；请在 iCloud.com/mail 核实账号验证要求后重新连接"}); !ok {
		t.Fatal("web recovery -900007 should trigger proxy rotation")
	}
	if _, ok := isProxyActionFailure("hme-server-web-recover", control.Result{Message: "本机 iCloud 网页会话尚未通过验证：网络连接中断（eof）"}); !ok {
		t.Fatal("web recovery network drop should trigger proxy rotation")
	}
	if _, ok := isProxyActionFailure("hme-server-web-recover", control.Result{Message: "Apple 要求人工验证，请输入验证码"}); ok {
		t.Fatal("verification prompt must not rotate proxy")
	}

	// Direct account (no onboarding-proxy.json) must never trigger rotation.
	srv := &Server{config: Config{Dir: dir}, token: "tok"}
	srv.probeProxyIP = func(context.Context, string) (proxyProbeInfo, error) {
		t.Fatal("direct account triggered proxy probe")
		return proxyProbeInfo{}, nil
	}
	acctDir := filepath.Join(dir, "01-account")
	_ = os.MkdirAll(acctDir, 0700)
	if res := srv.maybeRotateProxyForAccountFailure(context.Background(), &Account{ID: "01-account", AppleID: "a@example.test", Dir: acctDir}, "gsa-503"); res.Rotated {
		t.Fatal("direct account rotated proxy")
	}

	// Automatic restart after proxy rotation is bounded to once per 5 minutes per account.
	now := time.Date(2026, 12, 22, 3, 45, 0, 0, time.UTC)
	srv.nowFunc = func() time.Time { return now }
	proxied := &Account{ID: "06-account", AppleID: "b@example.test"}
	if !srv.allowProxyRotationRestart(proxied) {
		t.Fatal("first proxy rotation restart should be allowed")
	}
	if srv.allowProxyRotationRestart(proxied) {
		t.Fatal("immediate second proxy rotation restart must be suppressed")
	}
	now = now.Add(6 * time.Minute)
	if !srv.allowProxyRotationRestart(proxied) {
		t.Fatal("proxy rotation restart should be allowed again after 5m cooldown")
	}

	// Historical restricted status (>2m old) must never trigger proxy rotation on startup.
	proxiedDir := filepath.Join(dir, "08-account")
	_ = os.MkdirAll(proxiedDir, 0700)
	_ = os.WriteFile(filepath.Join(proxiedDir, "onboarding-proxy.json"), []byte(`{"active":true}`), 0600)
	srv.proxyMu.Lock()
	_ = srv.saveGlobalProxyLocked(globalProxyConfig{Version: 1, Enabled: true, RawURL: "socks5://u-sid-abc123:p@us.1024proxy.io:3000"})
	srv.proxyMu.Unlock()
	srv.observeProxiedWorkerStatus(&Account{ID: "08-account", AppleID: "c@example.test", Dir: proxiedDir}, Status{
		State:     "account_inactive",
		UpdatedAt: now.Add(-10 * time.Minute),
	})
	if _, seen := srv.proxyFailureSeen.Load("08-account"); seen {
		t.Fatal("stale historical account_inactive status triggered proxy rotation")
	}
}

func TestServeGlobalProxyRotateEndpoint(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	srv := &Server{
		config:  Config{Dir: dir},
		token:   "test-token",
		nowFunc: func() time.Time { return now },
	}
	srv.proxyMu.Lock()
	if err := srv.saveGlobalProxyLocked(globalProxyConfig{
		Version: 1,
		Enabled: true,
		RawURL:  "socks5://acct123-region-US-st-CA-sid-old12345-t-5:pw@us.1024proxy.io:3000",
	}); err != nil {
		srv.proxyMu.Unlock()
		t.Fatal(err)
	}
	srv.proxyMu.Unlock()

	calls := 0
	srv.probeProxyIP = func(context.Context, string) (proxyProbeInfo, error) {
		calls++
		if calls == 1 {
			return proxyProbeInfo{IP: "203.0.113.10", Country: "US"}, nil
		}
		return proxyProbeInfo{IP: "203.0.113.99", Country: "US", Region: "Oregon"}, nil
	}

	req := httptest.NewRequest(http.MethodPost, "/api/proxy/rotate", bytes.NewReader([]byte(`{}`)))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.serveGlobalProxyRotate(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("HTTP %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		OK            bool              `json:"ok"`
		OldIP         string            `json:"old_ip"`
		NewIP         string            `json:"new_ip"`
		CooldownCount int               `json:"cooldown_count"`
		Proxy         globalProxyPublic `json:"proxy"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.OK || resp.OldIP != "203.0.113.10" || resp.NewIP != "203.0.113.99" || resp.CooldownCount != 1 || resp.Proxy.CooldownHours != 48 || resp.Proxy.CurrentIP != "203.0.113.99" {
		t.Fatalf("unexpected rotate response: %+v", resp)
	}
}

func TestRotateGlobalProxySkipsAndCoolsDownAppleTLSBrokenNodes(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 22, 4, 0, 0, 0, time.UTC)
	srv := &Server{
		config:  Config{Dir: dir},
		token:   "test-token",
		nowFunc: func() time.Time { return now },
	}
	srv.proxyMu.Lock()
	if err := srv.saveGlobalProxyLocked(globalProxyConfig{
		Version: 1,
		Enabled: true,
		RawURL:  "socks5://acct123-region-US-sid-init0001-t-5:pw@us.1024proxy.io:3000",
	}); err != nil {
		srv.proxyMu.Unlock()
		t.Fatal(err)
	}
	srv.proxyMu.Unlock()

	ips := []string{"198.51.100.1", "198.51.100.2", "198.51.100.3", "198.51.100.4"}
	idx := 0
	srv.probeProxyIP = func(context.Context, string) (proxyProbeInfo, error) {
		ip := ips[idx]
		idx++
		return proxyProbeInfo{IP: ip, Country: "US"}, nil
	}
	appleChecks := 0
	srv.verifyProxyApple = func(context.Context, string) error {
		appleChecks++
		if appleChecks <= 2 {
			return errors.New("apple tls EOF")
		}
		return nil
	}

	res := srv.rotateGlobalProxyOnFailure(context.Background(), "aps-handshake")
	if !res.Rotated || res.OldIP != "198.51.100.1" || res.NewIP != "198.51.100.4" {
		t.Fatalf("expected rotation to skip Apple-TLS-broken nodes and pick .4, got %+v", res)
	}
	if res.CooldownCount != 3 {
		t.Fatalf("expected bad IP + 2 Apple-TLS-broken candidate IPs in 48h cooldown, got %d", res.CooldownCount)
	}
	srv.proxyMu.Lock()
	state, _ := srv.loadProxyCooldownLocked(now)
	srv.proxyMu.Unlock()
	for _, blockedIP := range []string{"198.51.100.1", "198.51.100.2", "198.51.100.3"} {
		if _, ok := state.Entries[blockedIP]; !ok {
			t.Fatalf("expected %s to be in 48h cooldown, entries=%v", blockedIP, state.Entries)
		}
	}
}
