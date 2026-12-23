package dashboard

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/Laky-64/appleservices/gsa"
	"github.com/Laky-64/appleservices/internal/atomicfile"
	"github.com/Laky-64/appleservices/internal/control"
)

const (
	proxyCooldownFileName    = "proxy-ip-cooldown.json"
	defaultProxyIPCooldown   = 48 * time.Hour
	maxProxyRotationAttempts = 10
	proxyRotationDebounce    = 8 * time.Second
)

var proxySessionTokenRe = regexp.MustCompile(`(?i)((?:^|[-_])(?:sid|session|sessid|sess)[-_:])([A-Za-z0-9]{4,32})`)

type proxyCooldownEntry struct {
	IP           string    `json:"ip"`
	Reason       string    `json:"reason,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	BlockedUntil time.Time `json:"blocked_until"`
}

type proxyCooldownFile struct {
	Version   int                           `json:"version"`
	CurrentIP string                        `json:"current_ip,omitempty"`
	Entries   map[string]proxyCooldownEntry `json:"entries"`
}

type proxyProbeInfo struct {
	IP      string `json:"ip"`
	City    string `json:"city"`
	Region  string `json:"region"`
	Country string `json:"country"`
	Org     string `json:"org"`
}

type proxyRotationResult struct {
	Rotated        bool   `json:"rotated"`
	OldIP          string `json:"old_ip,omitempty"`
	NewIP          string `json:"new_ip,omitempty"`
	Location       string `json:"location,omitempty"`
	CooldownCount  int    `json:"cooldown_count"`
	WorkersUpdated int    `json:"workers_updated"`
	Reason         string `json:"reason,omitempty"`
	Message        string `json:"message,omitempty"`
}

func (s *Server) proxyCooldownPath() string {
	return filepath.Join(s.config.Dir, proxyCooldownFileName)
}

func (s *Server) proxyNow() time.Time {
	if s.nowFunc != nil {
		return s.nowFunc().UTC()
	}
	return time.Now().UTC()
}

func (s *Server) proxyCooldownDuration() time.Duration {
	if s.proxyCooldownTTL > 0 {
		return s.proxyCooldownTTL
	}
	return defaultProxyIPCooldown
}

func (s *Server) loadProxyCooldownLocked(now time.Time) (proxyCooldownFile, bool) {
	state := proxyCooldownFile{Version: 1, Entries: map[string]proxyCooldownEntry{}}
	data, err := os.ReadFile(s.proxyCooldownPath())
	if err != nil || len(data) == 0 || len(data) > 2<<20 {
		return state, false
	}
	if json.Unmarshal(data, &state) != nil {
		return proxyCooldownFile{Version: 1, Entries: map[string]proxyCooldownEntry{}}, false
	}
	if state.Version == 0 {
		state.Version = 1
	}
	if state.Entries == nil {
		state.Entries = map[string]proxyCooldownEntry{}
	}
	pruned := false
	for ip, entry := range state.Entries {
		if net.ParseIP(strings.TrimSpace(ip)) == nil || !entry.BlockedUntil.After(now) {
			delete(state.Entries, ip)
			pruned = true
		}
	}
	return state, pruned
}

func (s *Server) saveProxyCooldownLocked(state proxyCooldownFile) error {
	if err := os.MkdirAll(s.config.Dir, 0700); err != nil {
		return err
	}
	state.Version = 1
	if state.Entries == nil {
		state.Entries = map[string]proxyCooldownEntry{}
	}
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.config.Dir, ".proxy-cooldown-*.tmp")
	if err != nil {
		return err
	}
	cleanup := tmp.Name()
	defer os.Remove(cleanup)
	if err = tmp.Chmod(0600); err == nil {
		_, err = tmp.Write(data)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return atomicfile.Replace(cleanup, s.proxyCooldownPath())
}

func isIPInCooldown(state proxyCooldownFile, ip string, now time.Time) bool {
	trimmed := strings.TrimSpace(ip)
	if trimmed == "" || state.Entries == nil {
		return false
	}
	entry, ok := state.Entries[trimmed]
	return ok && entry.BlockedUntil.After(now)
}

func randomSessionToken(length int, avoid string) (string, error) {
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	if length < 8 {
		length = 8
	}
	if length > 24 {
		length = 24
	}
	buf := make([]byte, length)
	for range 5 {
		if _, err := rand.Read(buf); err != nil {
			return "", err
		}
		var b strings.Builder
		b.Grow(length)
		for _, v := range buf {
			b.WriteByte(alphabet[int(v)%len(alphabet)])
		}
		token := b.String()
		if !strings.EqualFold(token, avoid) {
			return token, nil
		}
	}
	return "", errors.New("无法生成新的代理会话标识")
}

// rotateProxySessionURL replaces a sticky-session token (such as 1024proxy's
// "-sid-<token>" or "-session-<token>") inside the proxy username so the
// upstream residential provider allocates a new exit IP while preserving host,
// port, region, TTL, and password.
func rotateProxySessionURL(raw string) (string, bool) {
	parsed, err := gsa.ParseProxyURL(raw)
	if err != nil || parsed == nil || parsed.User == nil {
		return raw, false
	}
	user := parsed.User.Username()
	loc := proxySessionTokenRe.FindStringSubmatchIndex(user)
	if loc == nil {
		return parsed.String(), false
	}
	oldToken := user[loc[4]:loc[5]]
	newToken, err := randomSessionToken(len(oldToken), oldToken)
	if err != nil {
		return parsed.String(), false
	}
	newUser := user[:loc[4]] + newToken + user[loc[5]:]
	if pass, hasPass := parsed.User.Password(); hasPass {
		parsed.User = url.UserPassword(newUser, pass)
	} else {
		parsed.User = url.User(newUser)
	}
	return parsed.String(), true
}

func formatProxyLocation(info proxyProbeInfo) string {
	locParts := make([]string, 0, 3)
	for _, p := range []string{info.Country, info.Region, info.City} {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			locParts = append(locParts, trimmed)
		}
	}
	summary := strings.TrimSpace(info.IP)
	if len(locParts) > 0 {
		summary += " · " + strings.Join(locParts, " / ")
	}
	if org := strings.TrimSpace(info.Org); org != "" {
		summary += " (" + org + ")"
	}
	return summary
}

func probeProxyExitIP(ctx context.Context, rawURL string) (proxyProbeInfo, error) {
	parsed, err := gsa.ParseProxyURL(rawURL)
	if err != nil || parsed == nil {
		return proxyProbeInfo{}, errors.New("代理地址无效")
	}
	transport, err := buildSingleProxyTransport(parsed)
	if err != nil {
		return proxyProbeInfo{}, err
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{Transport: transport, Timeout: 12 * time.Second}
	if info, err := fetchIPInfo(ctx, client); err == nil {
		return info, nil
	}
	return fetchIPify(ctx, client)
}

func fetchIPInfo(ctx context.Context, client *http.Client) (proxyProbeInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://ipinfo.io/json", nil)
	if err != nil {
		return proxyProbeInfo{}, err
	}
	req.Header.Set("User-Agent", "curl/8.7.1")
	resp, err := client.Do(req)
	if err != nil {
		return proxyProbeInfo{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return proxyProbeInfo{}, fmt.Errorf("ipinfo http %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return proxyProbeInfo{}, err
	}
	var info proxyProbeInfo
	if json.Unmarshal(body, &info) != nil || net.ParseIP(strings.TrimSpace(info.IP)) == nil {
		return proxyProbeInfo{}, errors.New("ipinfo invalid")
	}
	info.IP = strings.TrimSpace(info.IP)
	return info, nil
}

func fetchIPify(ctx context.Context, client *http.Client) (proxyProbeInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.ipify.org?format=json", nil)
	if err != nil {
		return proxyProbeInfo{}, err
	}
	req.Header.Set("User-Agent", "curl/8.7.1")
	resp, err := client.Do(req)
	if err != nil {
		return proxyProbeInfo{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return proxyProbeInfo{}, fmt.Errorf("ipify http %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	if err != nil {
		return proxyProbeInfo{}, err
	}
	var payload struct {
		IP string `json:"ip"`
	}
	if json.Unmarshal(body, &payload) != nil || net.ParseIP(strings.TrimSpace(payload.IP)) == nil {
		return proxyProbeInfo{}, errors.New("ipify invalid")
	}
	return proxyProbeInfo{IP: strings.TrimSpace(payload.IP)}, nil
}

func (s *Server) probeProxy(ctx context.Context, rawURL string) (proxyProbeInfo, error) {
	if s.probeProxyIP != nil {
		return s.probeProxyIP(ctx, rawURL)
	}
	return probeProxyExitIP(ctx, rawURL)
}

func (s *Server) checkProxyApple(ctx context.Context, rawURL string) error {
	if s.verifyProxyApple != nil {
		return s.verifyProxyApple(ctx, rawURL)
	}
	// Keep unit tests that only mock probeProxyIP completely offline.
	if s.probeProxyIP != nil {
		return nil
	}
	return verifyProxyAppleTLS(ctx, rawURL)
}

// verifyProxyAppleTLS performs credential-free TLS handshakes to Apple's APS
// courier (5223) and GSA (443) endpoints through the candidate proxy so exit
// nodes that reach ipify/ipinfo but drop Apple TLS are rejected immediately.
func verifyProxyAppleTLS(ctx context.Context, rawURL string) error {
	parsed, err := gsa.ParseProxyURL(rawURL)
	if err != nil || parsed == nil {
		return errors.New("代理地址无效")
	}
	transport, err := buildSingleProxyTransport(parsed)
	if err != nil {
		return err
	}
	defer transport.CloseIdleConnections()
	if parsed.Scheme != "socks5" && parsed.Scheme != "socks5h" {
		return nil
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	pool.AppendCertsFromPEM([]byte(gsa.AppleRootCAPEM))
	targets := []struct {
		addr       string
		serverName string
		alpn       []string
	}{
		{addr: "1-courier.push.apple.com:5223", serverName: "courier.push.apple.com", alpn: []string{"apns-security-v3"}},
		{addr: "gsa.apple.com:443", serverName: "gsa.apple.com"},
	}
	for _, target := range targets {
		conn, dialErr := transport.DialContext(ctx, "tcp", target.addr)
		if dialErr != nil {
			return fmt.Errorf("apple dial %s: %w", target.addr, dialErr)
		}
		tlsCfg := &tls.Config{
			RootCAs:    pool,
			ServerName: target.serverName,
			MinVersion: tls.VersionTLS12,
			NextProtos: target.alpn,
		}
		secure := tls.Client(conn, tlsCfg)
		hsErr := secure.HandshakeContext(ctx)
		_ = secure.Close()
		if hsErr != nil {
			return fmt.Errorf("apple tls %s: %w", target.addr, hsErr)
		}
	}
	return nil
}

func (s *Server) recordActiveProxyIP(ip string) (int, bool) {
	trimmed := strings.TrimSpace(ip)
	now := s.proxyNow()
	s.proxyMu.Lock()
	defer s.proxyMu.Unlock()
	state, pruned := s.loadProxyCooldownLocked(now)
	inCooldown := isIPInCooldown(state, trimmed, now)
	if trimmed != "" && net.ParseIP(trimmed) != nil && state.CurrentIP != trimmed {
		state.CurrentIP = trimmed
		_ = s.saveProxyCooldownLocked(state)
	} else if pruned {
		_ = s.saveProxyCooldownLocked(state)
	}
	return len(state.Entries), inCooldown
}

func (s *Server) proxyCooldownSummary() (currentIP string, cooldownCount int) {
	now := s.proxyNow()
	s.proxyMu.Lock()
	defer s.proxyMu.Unlock()
	state, pruned := s.loadProxyCooldownLocked(now)
	if pruned {
		_ = s.saveProxyCooldownLocked(state)
	}
	return state.CurrentIP, len(state.Entries)
}

// rotateGlobalProxyOnFailure places the failing residential exit IP into a
// 48-hour cooldown, rotates the sticky-session ID to obtain a fresh exit IP
// that is not in cooldown, persists the updated proxy, and hot-reloads any
// running onboarding-proxied workers without restarting direct accounts.
func (s *Server) rotateGlobalProxyOnFailure(ctx context.Context, reason string) proxyRotationResult {
	s.proxyRotateMu.Lock()
	defer s.proxyRotateMu.Unlock()

	now := s.proxyNow()
	if reason != "manual" && !s.lastProxyRotateAt.IsZero() && now.Sub(s.lastProxyRotateAt) < proxyRotationDebounce {
		curIP, count := s.proxyCooldownSummary()
		return proxyRotationResult{NewIP: curIP, CooldownCount: count, Reason: reason}
	}

	s.proxyMu.Lock()
	cfg, cfgErr := s.loadGlobalProxyLocked()
	state, _ := s.loadProxyCooldownLocked(now)
	s.proxyMu.Unlock()
	if cfgErr != nil || !cfg.Enabled || strings.TrimSpace(cfg.RawURL) == "" {
		return proxyRotationResult{Reason: reason}
	}

	badIP := strings.TrimSpace(state.CurrentIP)
	if badIP == "" {
		probeCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
		if info, err := s.probeProxy(probeCtx, cfg.RawURL); err == nil && info.IP != "" {
			badIP = info.IP
		}
		cancel()
	}

	ttl := s.proxyCooldownDuration()
	if badIP != "" && net.ParseIP(badIP) != nil {
		state.Entries[badIP] = proxyCooldownEntry{
			IP:           badIP,
			Reason:       reason,
			CreatedAt:    now,
			BlockedUntil: now.Add(ttl),
		}
	}
	state.CurrentIP = ""
	s.proxyMu.Lock()
	_ = s.saveProxyCooldownLocked(state)
	s.proxyMu.Unlock()

	var chosenURL string
	var chosenInfo proxyProbeInfo
	var lastCandidate string
	canRotate := false
	for attempt := 0; attempt < maxProxyRotationAttempts; attempt++ {
		if ctx.Err() != nil {
			break
		}
		candidateURL, rotated := rotateProxySessionURL(cfg.RawURL)
		canRotate = canRotate || rotated
		lastCandidate = candidateURL
		probeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		info, probeErr := s.probeProxy(probeCtx, candidateURL)
		cancel()
		if probeErr == nil && info.IP != "" && info.IP != badIP && !isIPInCooldown(state, info.IP, now) {
			appleCtx, appleCancel := context.WithTimeout(ctx, 10*time.Second)
			appleErr := s.checkProxyApple(appleCtx, candidateURL)
			appleCancel()
			if appleErr == nil {
				chosenURL = candidateURL
				chosenInfo = info
				break
			}
			if net.ParseIP(info.IP) != nil {
				state.Entries[info.IP] = proxyCooldownEntry{
					IP:           info.IP,
					Reason:       "apple-tls-probe-failed",
					CreatedAt:    now,
					BlockedUntil: now.Add(ttl),
				}
				s.proxyMu.Lock()
				_ = s.saveProxyCooldownLocked(state)
				s.proxyMu.Unlock()
			}
		}
		if !rotated {
			break
		}
	}

	if chosenURL == "" && canRotate && lastCandidate != "" && lastCandidate != cfg.RawURL {
		// Even if probing timed out, persist the fresh session ID so the next
		// request leaves the failed sticky exit node.
		chosenURL = lastCandidate
	}
	if chosenURL == "" {
		return proxyRotationResult{
			OldIP:         badIP,
			CooldownCount: len(state.Entries),
			Reason:        reason,
			Message:       proxyRotationFailureMessage(badIP, canRotate),
		}
	}

	s.proxyMu.Lock()
	latest, loadErr := s.loadGlobalProxyLocked()
	if loadErr == nil && latest.Enabled && latest.RawURL == cfg.RawURL {
		latest.RawURL = chosenURL
		_ = s.saveGlobalProxyLocked(latest)
	}
	if chosenInfo.IP != "" {
		state.CurrentIP = chosenInfo.IP
	}
	_ = s.saveProxyCooldownLocked(state)
	s.proxyMu.Unlock()

	s.lastProxyRotateAt = now
	broadcastCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	updated := s.broadcastGlobalProxy(broadcastCtx, chosenURL)
	cancel()

	msg := "已将异常代理 IP 打入 48 小时冷却并切换新 IP"
	if badIP != "" && chosenInfo.IP != "" {
		msg = fmt.Sprintf("已将异常代理 IP %s 打入 48 小时冷却，已切换新 IP %s", badIP, chosenInfo.IP)
	} else if chosenInfo.IP != "" {
		msg = fmt.Sprintf("已切换新的住宅代理 IP %s（旧 IP 已进入 48 小时冷却）", chosenInfo.IP)
	} else if badIP != "" {
		msg = fmt.Sprintf("已将异常代理 IP %s 打入 48 小时冷却并刷新代理会话", badIP)
	}
	return proxyRotationResult{
		Rotated:        true,
		OldIP:          badIP,
		NewIP:          chosenInfo.IP,
		Location:       formatProxyLocation(chosenInfo),
		CooldownCount:  len(state.Entries),
		WorkersUpdated: updated,
		Reason:         reason,
		Message:        msg,
	}
}

func proxyRotationFailureMessage(badIP string, canRotate bool) string {
	if !canRotate {
		if badIP != "" {
			return fmt.Sprintf("已将异常代理 IP %s 打入 48 小时冷却，但当前代理用户名不含可轮换会话参数（如 -sid-）", badIP)
		}
		return "当前代理用户名不含可轮换会话参数（如 -sid-），无法自动切换 IP"
	}
	if badIP != "" {
		return fmt.Sprintf("已将异常代理 IP %s 打入 48 小时冷却，但暂未探测到可用的新出口 IP，请稍后重试或检查代理余额", badIP)
	}
	return "暂未探测到可用的新出口 IP，请稍后重试或检查代理余额"
}

func proxyFailureReasonFromLog(diagPath string) string {
	data, err := os.ReadFile(diagPath)
	if err != nil {
		return ""
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}
		lower := strings.ToLower(line)
		// Never rotate proxy on explicit wrong password or normal pre-activation status=1.
		if strings.Contains(line, "ec=-20101") ||
			(strings.Contains(line, "ec=-22406") && strings.Contains(lower, "correct password")) ||
			strings.Contains(line, "mobileme delegate refused status=1") {
			return ""
		}
		switch {
		case strings.Contains(line, "HTTP 503"), strings.Contains(line, "http=503"):
			return "gsa-503"
		case strings.Contains(line, "HTTP 429"), strings.Contains(line, "http=429"):
			return "gsa-429"
		case strings.Contains(line, "HTTP 403"), strings.Contains(line, "http=403"):
			return "gsa-403"
		case strings.Contains(line, "code=-22421"), strings.Contains(line, "ec=-22421"):
			return "gsa-22421"
		case strings.Contains(line, "code=-22406"), strings.Contains(line, "ec=-22406"):
			return "gsa-22406"
		case strings.Contains(line, "code=-20755"), strings.Contains(line, "ec=-20755"), strings.Contains(line, "state=account_inactive"):
			return "account-inactive"
		case strings.Contains(line, "TLS handshake timeout"):
			return "tls-timeout"
		case strings.Contains(line, "aps: courier TLS verification or handshake failed"), strings.Contains(line, "aps: courier connection failed"):
			return "aps-handshake"
		case strings.Contains(line, "gsa: init request: gsa: request failed:"), strings.Contains(line, "gsa: complete request: gsa: request failed:"):
			return "gsa-transport"
		case strings.Contains(line, "transport failed"), strings.Contains(line, "EOF"), strings.Contains(lower, "connection reset"), strings.Contains(lower, "i/o timeout"), strings.Contains(lower, "socks"):
			return "proxy-transport"
		}
		// Only inspect the most recent failure line.
		break
	}
	return ""
}

func isProxyActionFailure(action string, res control.Result) (string, bool) {
	if res.OK {
		return "", false
	}
	msg := res.Message
	lower := strings.ToLower(msg)
	if strings.Contains(msg, "国家/地区不一致") || strings.Contains(lower, "country/region does not match") ||
		strings.Contains(msg, "密码") || strings.Contains(msg, "验证码") {
		return "", false
	}
	switch {
	case strings.Contains(msg, "HTTP 503"), strings.Contains(msg, "HTTP 502"), strings.Contains(msg, "HTTP 504"):
		return "action-5xx-" + action, true
	case strings.Contains(msg, "HTTP 429"):
		return "action-429-" + action, true
	case strings.Contains(msg, "ec=-22421"), strings.Contains(msg, "ec=-22406"):
		return "action-gsa-ratelimit-" + action, true
	case (action == "hme-server-web-recover" || action == "hme-server-sync") && strings.Contains(msg, "代码 -900007"):
		return "action-web-init-900007-" + action, true
	case strings.Contains(msg, "ephemeral FamilyKit authentication failed"):
		return "action-family-auth", true
	case strings.Contains(msg, "TLS handshake timeout"), strings.Contains(msg, "request failed"),
		strings.Contains(msg, "transport failed"), strings.Contains(msg, "握手超时"),
		strings.Contains(msg, "网络连接中断"), strings.Contains(msg, "请求超时"),
		strings.Contains(msg, "登录服务器中断"), strings.Contains(msg, "NAC HTTP 5"),
		strings.Contains(msg, "NAC verified TLS request failed"), strings.Contains(msg, "context deadline exceeded"),
		strings.Contains(msg, "i/o timeout"), strings.Contains(msg, "EOF"), strings.Contains(lower, "connection reset"):
		return "action-transport-" + action, true
	}
	return "", false
}

func (s *Server) maybeRotateProxyForAccountFailure(ctx context.Context, account *Account, reason string) proxyRotationResult {
	if account == nil || reason == "" || !hasOnboardingProxy(account.Dir, account.AppleID) {
		return proxyRotationResult{}
	}
	if s.effectiveGlobalProxy() == "" {
		return proxyRotationResult{}
	}
	return s.rotateGlobalProxyOnFailure(ctx, reason)
}

func (s *Server) allowProxyRotationRestart(account *Account) bool {
	if account == nil || account.ID == "" {
		return false
	}
	now := s.proxyNow()
	if prev, ok := s.proxyRestartAt.Load(account.ID); ok {
		if ts, ok := prev.(time.Time); ok && now.Sub(ts) < 5*time.Minute {
			return false
		}
	}
	s.proxyRestartAt.Store(account.ID, now)
	return true
}

func (s *Server) observeProxiedWorkerStatus(account *Account, status Status) {
	if account == nil || !hasOnboardingProxy(account.Dir, account.AppleID) || s.effectiveGlobalProxy() == "" {
		return
	}
	// Ignore stale historical statuses from prior runs (for example a stopped
	// restricted account from hours/days ago) so restarting the dashboard never
	// burns the current healthy proxy IP.
	if status.UpdatedAt.IsZero() || s.proxyNow().Sub(status.UpdatedAt.UTC()) > 2*time.Minute {
		return
	}
	var reason string
	switch status.State {
	case "account_inactive", "account_locked", "account_disabled":
		reason = "worker-" + status.State
	case "reconnect_required", "auto_reconnecting", "device_query_failed", "refresh_failed":
		reason = "worker-" + status.State
	default:
		return
	}
	stamp := status.UpdatedAt.UTC().Format(time.RFC3339Nano)
	if stamp == "" {
		return
	}
	key := account.ID + "\x00" + status.State + "\x00" + stamp
	if prev, ok := s.proxyFailureSeen.Load(account.ID); ok && prev == key {
		return
	}
	s.proxyFailureSeen.Store(account.ID, key)
	go func() {
		rotCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = s.rotateGlobalProxyOnFailure(rotCtx, reason)
	}()
}

func (s *Server) serveGlobalProxyRotate(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Reason string `json:"reason"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		if !readJSON(w, r, &input) {
			return
		}
	}
	reason := strings.TrimSpace(input.Reason)
	if reason == "" {
		reason = "manual"
	}
	s.proxyMu.Lock()
	cfg, err := s.loadGlobalProxyLocked()
	s.proxyMu.Unlock()
	if err != nil || !cfg.Enabled || strings.TrimSpace(cfg.RawURL) == "" {
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]any{"ok": false, "message": "请先配置并开启住宅代理"})
		return
	}
	rotCtx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	res := s.rotateGlobalProxyOnFailure(rotCtx, reason)
	s.proxyMu.Lock()
	latest, _ := s.loadGlobalProxyLocked()
	s.proxyMu.Unlock()
	pub := publicFromGlobalProxy(latest)
	pub.CurrentIP, pub.CooldownCount = s.proxyCooldownSummary()
	pub.CooldownHours = int(s.proxyCooldownDuration() / time.Hour)
	if pub.Enabled && pub.Configured {
		pub.ActiveCount = s.activeOnboardingProxyCount()
	}
	json.NewEncoder(w).Encode(map[string]any{
		"ok":              res.Rotated,
		"message":         res.Message,
		"old_ip":          res.OldIP,
		"new_ip":          res.NewIP,
		"location":        res.Location,
		"cooldown_count":  res.CooldownCount,
		"workers_updated": res.WorkersUpdated,
		"proxy":           pub,
	})
}
