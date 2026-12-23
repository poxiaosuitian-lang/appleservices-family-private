package dashboard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Laky-64/appleservices/gsa"
	"github.com/Laky-64/appleservices/internal/atomicfile"
	"github.com/Laky-64/appleservices/internal/control"
	"github.com/Laky-64/appleservices/internal/itunesstatus"
	xproxy "golang.org/x/net/proxy"
)

const (
	globalProxyFileName   = "global-proxy.dpapi"
	onboardingProxyMarker = "onboarding-proxy.json"
)

type globalProxyConfig struct {
	Version int    `json:"version"`
	Enabled bool   `json:"enabled"`
	RawURL  string `json:"raw_url"`
}

type globalProxyPublic struct {
	Enabled       bool   `json:"enabled"`
	Configured    bool   `json:"configured"`
	Scheme        string `json:"scheme,omitempty"`
	Host          string `json:"host,omitempty"`
	Username      string `json:"username,omitempty"`
	PasswordSaved bool   `json:"password_saved"`
	ActiveCount   int    `json:"active_count"`
	CurrentIP     string `json:"current_ip,omitempty"`
	CooldownCount int    `json:"cooldown_count"`
	CooldownHours int    `json:"cooldown_hours"`
	Summary       string `json:"summary"`
}

func (s *Server) globalProxyPath() string {
	return filepath.Join(s.config.Dir, globalProxyFileName)
}

func (s *Server) loadGlobalProxyLocked() (globalProxyConfig, error) {
	data, err := os.ReadFile(s.globalProxyPath())
	if errors.Is(err, os.ErrNotExist) {
		return globalProxyConfig{Version: 1}, nil
	}
	if err != nil {
		return globalProxyConfig{}, errors.New("无法读取全局代理配置")
	}
	plain, err := protectGlobalProxy(data, true)
	if err != nil {
		return globalProxyConfig{}, err
	}
	var cfg globalProxyConfig
	if json.Unmarshal(plain, &cfg) != nil {
		return globalProxyConfig{}, errors.New("全局代理配置格式已损坏")
	}
	if cfg.Version == 0 {
		cfg.Version = 1
	}
	return cfg, nil
}

func (s *Server) saveGlobalProxyLocked(cfg globalProxyConfig) error {
	if err := os.MkdirAll(s.config.Dir, 0700); err != nil {
		return errors.New("无法写入状态目录")
	}
	cfg.Version = 1
	plain, err := json.Marshal(cfg)
	if err != nil {
		return errors.New("无法编码全局代理配置")
	}
	sealed, err := protectGlobalProxy(plain, false)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.config.Dir, ".global-proxy-*.tmp")
	if err != nil {
		return errors.New("无法创建临时代理配置文件")
	}
	cleanup := tmp.Name()
	defer os.Remove(cleanup)
	if err = tmp.Chmod(0600); err == nil {
		_, err = tmp.Write(sealed)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return errors.New("无法保存全局代理配置")
	}
	if err := atomicfile.Replace(cleanup, s.globalProxyPath()); err != nil {
		return errors.New("无法更新全局代理配置")
	}
	return nil
}

func (s *Server) clearGlobalProxyLocked() error {
	if err := os.Remove(s.globalProxyPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return errors.New("无法清除全局代理配置")
	}
	return nil
}

func publicFromGlobalProxy(cfg globalProxyConfig) globalProxyPublic {
	raw := strings.TrimSpace(cfg.RawURL)
	if raw == "" {
		return globalProxyPublic{
			Enabled:    false,
			Configured: false,
			Summary:    "未配置（走本机默认网络 / Clash）",
		}
	}
	parsed, err := gsa.ParseProxyURL(raw)
	if err != nil {
		return globalProxyPublic{
			Enabled:    false,
			Configured: false,
			Summary:    "已保存配置无效，请重新填写",
		}
	}
	out := globalProxyPublic{
		Enabled:    cfg.Enabled,
		Configured: true,
		Scheme:     parsed.Scheme,
		Host:       parsed.Host,
		Summary:    parsed.Scheme + "://" + parsed.Host,
	}
	if parsed.User != nil {
		out.Username = parsed.User.Username()
		_, out.PasswordSaved = parsed.User.Password()
	}
	return out
}

// effectiveGlobalProxy returns the canonical proxy URL when global proxy is
// enabled and valid, or an empty string when direct / system Clash routing
// should be used.
func (s *Server) effectiveGlobalProxy() string {
	s.proxyMu.Lock()
	defer s.proxyMu.Unlock()
	cfg, err := s.loadGlobalProxyLocked()
	if err != nil || !cfg.Enabled || strings.TrimSpace(cfg.RawURL) == "" {
		return ""
	}
	parsed, err := gsa.ParseProxyURL(cfg.RawURL)
	if err != nil {
		return ""
	}
	return parsed.String()
}

func markOnboardingProxy(dir string) error {
	payload, _ := json.Marshal(map[string]any{
		"active":     true,
		"created_at": time.Now().UTC().Format(time.RFC3339),
	})
	return os.WriteFile(filepath.Join(dir, onboardingProxyMarker), payload, 0600)
}

func clearOnboardingProxy(dir string) {
	_ = os.Remove(filepath.Join(dir, onboardingProxyMarker))
}

func hasOnboardingProxy(dir, appleID string) bool {
	if strings.TrimSpace(dir) == "" {
		return false
	}
	if _, err := os.Stat(filepath.Join(dir, onboardingProxyMarker)); err != nil {
		return false
	}
	if strings.TrimSpace(appleID) != "" {
		if st, err := itunesstatus.Load(dir, appleID); err == nil && st != nil && st.Onboarded {
			clearOnboardingProxy(dir)
			return false
		}
	}
	return true
}

// effectiveProxyForDir returns the global proxy URL ONLY if the global proxy
// feature is enabled AND this specific account directory is still in its
// new-account onboarding phase (before US iTunes Store onboarding completes).
// Existing accounts always return "" so they stay on local Clash / direct.
func (s *Server) effectiveProxyForDir(dir, appleID string) string {
	proxyURL := s.effectiveGlobalProxy()
	if proxyURL == "" {
		return ""
	}
	if !hasOnboardingProxy(dir, appleID) {
		return ""
	}
	return proxyURL
}

func (s *Server) activeOnboardingProxyCount() int {
	s.accountsMu.Lock()
	accounts := append([]*Account(nil), s.accounts...)
	s.accountsMu.Unlock()
	count := 0
	for _, account := range accounts {
		if account != nil && hasOnboardingProxy(account.Dir, account.AppleID) {
			count++
		}
	}
	return count
}

func withGlobalProxyEnv(baseEnv []string, proxyURL string) []string {
	result := make([]string, 0, len(baseEnv)+1)
	for _, entry := range baseEnv {
		key, _, _ := strings.Cut(entry, "=")
		if strings.EqualFold(key, "APPLESERVICES_SOCKS_PROXY") {
			continue
		}
		result = append(result, entry)
	}
	if strings.TrimSpace(proxyURL) != "" {
		result = append(result, "APPLESERVICES_SOCKS_PROXY="+strings.TrimSpace(proxyURL))
	}
	return result
}

// broadcastGlobalProxy only updates running accounts that are currently in the
// new-account onboarding phase. Existing accounts are never touched.
func (s *Server) broadcastGlobalProxy(ctx context.Context, proxyURL string) int {
	s.accountsMu.Lock()
	accounts := append([]*Account(nil), s.accounts...)
	s.accountsMu.Unlock()
	updated := 0
	for _, account := range accounts {
		if account == nil || !s.accountStatus(account).Running {
			continue
		}
		if !hasOnboardingProxy(account.Dir, account.AppleID) {
			continue
		}
		callCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		var res control.Result
		err := s.callFor(callCtx, account.Dir, "/action", control.Action{
			Action: "proxy-reload",
			Note:   proxyURL,
		}, &res)
		cancel()
		if err == nil && res.OK {
			updated++
		}
	}
	return updated
}

func (s *Server) serveGlobalProxy(w http.ResponseWriter, r *http.Request) {
	if r.Method == "GET" {
		s.proxyMu.Lock()
		cfg, err := s.loadGlobalProxyLocked()
		s.proxyMu.Unlock()
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			json.NewEncoder(w).Encode(map[string]any{"message": err.Error()})
			return
		}
		pub := publicFromGlobalProxy(cfg)
		pub.CurrentIP, pub.CooldownCount = s.proxyCooldownSummary()
		pub.CooldownHours = int(s.proxyCooldownDuration() / time.Hour)
		if pub.Enabled && pub.Configured {
			pub.ActiveCount = s.activeOnboardingProxyCount()
		}
		json.NewEncoder(w).Encode(pub)
		return
	}

	var input struct {
		Enabled *bool  `json:"enabled"`
		Proxy   string `json:"proxy"`
		Clear   bool   `json:"clear"`
	}
	if !readJSON(w, r, &input) {
		return
	}

	s.proxyMu.Lock()
	if input.Clear {
		err := s.clearGlobalProxyLocked()
		s.proxyMu.Unlock()
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			json.NewEncoder(w).Encode(map[string]any{"message": err.Error()})
			return
		}
		updated := s.broadcastGlobalProxy(r.Context(), "")
		json.NewEncoder(w).Encode(map[string]any{
			"ok":              true,
			"message":         "已清除新号代理配置，新添加账号将走本机网络 / Clash",
			"proxy":           publicFromGlobalProxy(globalProxyConfig{Version: 1}),
			"workers_updated": updated,
		})
		return
	}

	cfg, err := s.loadGlobalProxyLocked()
	if err != nil {
		// Allow overwriting a corrupted config when a new proxy is supplied.
		if strings.TrimSpace(input.Proxy) == "" {
			s.proxyMu.Unlock()
			w.WriteHeader(http.StatusInternalServerError)
			json.NewEncoder(w).Encode(map[string]any{"message": err.Error()})
			return
		}
		cfg = globalProxyConfig{Version: 1}
	}

	if raw := strings.TrimSpace(input.Proxy); raw != "" {
		parsed, parseErr := gsa.ParseProxyURL(raw)
		if parseErr != nil {
			s.proxyMu.Unlock()
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]any{"message": "代理格式无效，请使用 host:port:user:pass 或 socks5://user:pass@host:port"})
			return
		}
		cfg.RawURL = parsed.String()
		state, _ := s.loadProxyCooldownLocked(s.proxyNow())
		if state.CurrentIP != "" {
			state.CurrentIP = ""
			_ = s.saveProxyCooldownLocked(state)
		}
	}

	if input.Enabled != nil {
		cfg.Enabled = *input.Enabled
	}

	if cfg.Enabled && strings.TrimSpace(cfg.RawURL) == "" {
		s.proxyMu.Unlock()
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]any{"message": "请先填写代理地址后再开启新号自动代理"})
		return
	}

	if err := s.saveGlobalProxyLocked(cfg); err != nil {
		s.proxyMu.Unlock()
		w.WriteHeader(http.StatusInternalServerError)
		json.NewEncoder(w).Encode(map[string]any{"message": err.Error()})
		return
	}
	pub := publicFromGlobalProxy(cfg)
	effective := ""
	if cfg.Enabled {
		effective = cfg.RawURL
		pub.ActiveCount = s.activeOnboardingProxyCount()
	}
	state, _ := s.loadProxyCooldownLocked(s.proxyNow())
	pub.CurrentIP = state.CurrentIP
	pub.CooldownCount = len(state.Entries)
	pub.CooldownHours = int(s.proxyCooldownDuration() / time.Hour)
	s.proxyMu.Unlock()

	updated := s.broadcastGlobalProxy(r.Context(), effective)
	msg := "已关闭新号自动代理，所有账号走本机默认网络 / Clash"
	if cfg.Enabled {
		msg = fmt.Sprintf("已开启新号自动代理（%s）：添加新号时自动生效，美区 iTunes 开通后自动切回本机", pub.Summary)
	}
	if updated > 0 {
		msg += fmt.Sprintf("；已同步 %d 个开通中的新号", updated)
	}
	json.NewEncoder(w).Encode(map[string]any{
		"ok":              true,
		"message":         msg,
		"proxy":           pub,
		"workers_updated": updated,
	})
}

func buildSingleProxyTransport(parsed *url.URL) (*http.Transport, error) {
	baseDialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
		DisableKeepAlives:     true,
	}
	switch parsed.Scheme {
	case "socks5", "socks5h":
		dialer, err := xproxy.FromURL(parsed, baseDialer)
		if err != nil {
			return nil, err
		}
		transport.Proxy = nil
		transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if cd, ok := dialer.(xproxy.ContextDialer); ok {
				return cd.DialContext(ctx, network, addr)
			}
			return dialer.Dial(network, addr)
		}
	case "http", "https":
		transport.Proxy = http.ProxyURL(parsed)
		transport.DialContext = baseDialer.DialContext
	default:
		return nil, errors.New("不支持的代理协议")
	}
	return transport, nil
}

func (s *Server) serveGlobalProxyTest(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Proxy string `json:"proxy"`
	}
	if !readJSON(w, r, &input) {
		return
	}
	raw := strings.TrimSpace(input.Proxy)
	testingSaved := false
	if raw == "" {
		testingSaved = true
		s.proxyMu.Lock()
		cfg, err := s.loadGlobalProxyLocked()
		s.proxyMu.Unlock()
		if err != nil || strings.TrimSpace(cfg.RawURL) == "" {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]any{"ok": false, "message": "请先填写代理地址"})
			return
		}
		raw = cfg.RawURL
	}
	parsed, err := gsa.ParseProxyURL(raw)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]any{"ok": false, "message": "代理格式无效，请使用 host:port:user:pass 或 socks5://user:pass@host:port"})
		return
	}
	transport, err := buildSingleProxyTransport(parsed)
	if err != nil {
		json.NewEncoder(w).Encode(map[string]any{"ok": false, "message": "无法初始化代理连接"})
		return
	}
	defer transport.CloseIdleConnections()

	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", "https://ipinfo.io/json", nil)
	if err != nil {
		json.NewEncoder(w).Encode(map[string]any{"ok": false, "message": "无法构造测试请求"})
		return
	}
	req.Header.Set("User-Agent", "curl/8.7.1")
	client := &http.Client{Transport: transport, Timeout: 12 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		json.NewEncoder(w).Encode(map[string]any{"ok": false, "message": "代理连接失败，请检查代理地址、账号密码或流量余额"})
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		json.NewEncoder(w).Encode(map[string]any{"ok": false, "message": fmt.Sprintf("代理出口返回 HTTP %d", resp.StatusCode)})
		return
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		json.NewEncoder(w).Encode(map[string]any{"ok": false, "message": "读取出口信息失败"})
		return
	}
	var info struct {
		IP      string `json:"ip"`
		City    string `json:"city"`
		Region  string `json:"region"`
		Country string `json:"country"`
		Org     string `json:"org"`
	}
	if json.Unmarshal(body, &info) != nil || info.IP == "" {
		json.NewEncoder(w).Encode(map[string]any{"ok": false, "message": "代理已连通，但出口信息解析失败"})
		return
	}
	summary := formatProxyLocation(proxyProbeInfo{
		IP:      info.IP,
		City:    info.City,
		Region:  info.Region,
		Country: info.Country,
		Org:     info.Org,
	})
	cooldownCount := 0
	inCooldown := false
	if testingSaved {
		cooldownCount, inCooldown = s.recordActiveProxyIP(info.IP)
	} else {
		_, cooldownCount = s.proxyCooldownSummary()
	}
	msg := "代理连通成功：" + summary
	if inCooldown {
		msg += "（该 IP 正处于 48 小时冷却期内，建议切换新 IP）"
	}
	json.NewEncoder(w).Encode(map[string]any{
		"ok":             true,
		"ip":             info.IP,
		"city":           info.City,
		"region":         info.Region,
		"country":        info.Country,
		"org":            info.Org,
		"in_cooldown":    inCooldown,
		"cooldown_count": cooldownCount,
		"message":        msg,
	})
}
