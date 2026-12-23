package icloud

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Laky-64/appleservices/gsa"
	"github.com/Laky-64/appleservices/internal/atomicfile"
	"github.com/Laky-64/appleservices/internal/netdiag"
	"github.com/Laky-64/appleservices/internal/srp"
)

const (
	hmeBuildNumber  = "2640Build24"
	hmeOAuthClient  = "d39ba9916b7251055b22c7f910e2ea796ee65e98b2ddecea8f5dde8d9d1a815d"
	hmeWebUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/147.0.0.0 Safari/537.36"
)

var (
	hmeEntitlementRetryDelay = 2 * time.Second
	hmeHTTPTimeout           = 35 * time.Second
)

var (
	ErrHMEAuthenticationRequired      = errors.New("hide my email web authentication required")
	ErrHMEVerificationRequired        = errors.New("Apple Web 验证未完成，需要人工处理")
	ErrHMEWebRepairRequired           = errors.New("Apple 要求先接受当前 iCloud Web 条款")
	ErrHMEWebRepairSessionUnavailable = errors.New("没有可复用的 iCloud Web repair 会话")
)

type HideMyEmailAlias struct {
	Email           string `json:"email"`
	Label           string `json:"label,omitempty"`
	Note            string `json:"note,omitempty"`
	Active          bool   `json:"active"`
	CreateTimestamp int64  `json:"create_timestamp,omitempty"`
	ForwardToEmail  string `json:"forward_to_email,omitempty"`
	Origin          string `json:"origin,omitempty"`
	anonymousID     string
}

type HideMyEmailInfo struct {
	Aliases         []HideMyEmailAlias `json:"aliases"`
	ActiveCount     int                `json:"active_count"`
	InactiveCount   int                `json:"inactive_count"`
	ForwardToEmails []string           `json:"forward_to_emails,omitempty"`
	SelectedForward string             `json:"selected_forward_to,omitempty"`
	CheckedAt       time.Time          `json:"checked_at"`
}

type hmeCookie struct {
	Scope   string    `json:"scope"`
	Name    string    `json:"name"`
	Value   string    `json:"value"`
	Path    string    `json:"path,omitempty"`
	Secure  bool      `json:"secure,omitempty"`
	Expires time.Time `json:"expires,omitempty"`
}

type hmeSession struct {
	AppleID        string      `json:"apple_id"`
	DSID           string      `json:"dsid"`
	ClientID       string      `json:"client_id"`
	ServiceURL     string      `json:"service_url"`
	AccountCountry string      `json:"account_country,omitempty"`
	Cookies        []hmeCookie `json:"cookies"`
	UpdatedAt      time.Time   `json:"updated_at"`
}

type HideMyEmailClient struct {
	questions     SecurityQuestionsProvider
	serviceName   string // empty preserves the Hide My Email service
	appleID       string
	sessionPath   string
	authBase      string
	setupBase     string
	http          *http.Client
	jar           http.CookieJar
	session       hmeSession
	pendingRepair *hmeAuthState
}

func (c *HideMyEmailClient) SetSecurityQuestionsProvider(provider SecurityQuestionsProvider) {
	c.questions = provider
}

// NewHideMyEmailClient creates an account-bound client. Web cookies are kept
// only in the account's ignored state directory and are never returned to the
// dashboard API.
func NewHideMyEmailClient(accountDir, appleID string) (*HideMyEmailClient, error) {
	appleID = strings.TrimSpace(appleID)
	if accountDir == "" || appleID == "" {
		return nil, errors.New("hide my email account binding is incomplete")
	}
	c := &HideMyEmailClient{
		appleID:     appleID,
		sessionPath: filepath.Join(accountDir, "hme-session.json"),
		authBase:    "https://idmsa.apple.com/appleauth/auth",
		setupBase:   "https://setup.icloud.com/setup/ws/1",
	}
	c.resetHTTP()
	_ = c.loadSession()
	return c, nil
}

func (c *HideMyEmailClient) resetHTTP() {
	c.pendingRepair = nil
	jar, _ := cookiejar.New(nil)
	transport := gsa.AppleRootTransport().(*http.Transport)
	transport.Proxy = nil
	c.jar = &webSessionJar{CookieJar: jar}
	c.http = &http.Client{Jar: c.jar, Transport: transport, Timeout: hmeHTTPTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func randomHex(bytesCount int) string {
	b := make([]byte, bytesCount)
	if _, err := rand.Read(b); err != nil {
		return strings.Repeat("0", bytesCount*2)
	}
	return hex.EncodeToString(b)
}

func (c *HideMyEmailClient) loadSession() error {
	data, err := os.ReadFile(c.sessionPath)
	if err != nil {
		return err
	}
	var saved hmeSession
	if json.Unmarshal(data, &saved) != nil || !strings.EqualFold(saved.AppleID, c.appleID) || saved.DSID == "" || saved.ServiceURL == "" || saved.ClientID == "" {
		return errors.New("hide my email session binding is invalid")
	}
	c.session = saved
	for _, item := range saved.Cookies {
		u, parseErr := url.Parse(item.Scope)
		if parseErr != nil || u.Scheme != "https" || u.Hostname() == "" || item.Name == "" {
			continue
		}
		if jar, ok := c.jar.(*webSessionJar); ok {
			jar.restore(u, item)
		} else {
			c.jar.SetCookies(u, []*http.Cookie{{Name: item.Name, Value: item.Value, Path: item.Path, Secure: item.Secure, Expires: item.Expires}})
		}
	}
	return nil
}

func (c *HideMyEmailClient) saveSession() error {
	c.session.AppleID = c.appleID
	c.session.UpdatedAt = time.Now().UTC()
	c.session.Cookies = nil
	scopes := []string{c.authBase, c.setupBase, "https://www.icloud.com", c.session.ServiceURL}
	seen := map[string]bool{}
	for _, scope := range scopes {
		u, err := url.Parse(scope)
		if err != nil || u.Hostname() == "" {
			continue
		}
		origin := "https://" + u.Hostname()
		for _, cookie := range c.jar.Cookies(u) {
			key := origin + "\x00" + cookie.Name
			if cookie.Value == "" || seen[key] {
				continue
			}
			seen[key] = true
			c.session.Cookies = append(c.session.Cookies, hmeCookie{Scope: origin, Name: cookie.Name, Value: cookie.Value, Path: cookie.Path, Secure: cookie.Secure, Expires: cookie.Expires})
		}
	}
	data, err := json.Marshal(c.session)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(c.sessionPath), 0700); err != nil {
		return err
	}
	temp := c.sessionPath + ".tmp"
	if err := os.WriteFile(temp, data, 0600); err != nil {
		return err
	}
	return atomicfile.Replace(temp, c.sessionPath)
}

type hmeAuthState struct {
	fdClientInfo                   string
	frameID, clientID, srpSession  string
	authAttributes, sessionID      string
	scnt, sessionToken, trustToken string
	grantCode                      string
	accountCountry                 string
}

func (c *HideMyEmailClient) captureAuth(state *hmeAuthState, response *http.Response) {
	for name, target := range map[string]*string{
		"X-Apple-Auth-Attributes":    &state.authAttributes,
		"X-Apple-ID-Session-Id":      &state.sessionID,
		"scnt":                       &state.scnt,
		"X-Apple-Session-Token":      &state.sessionToken,
		"X-Apple-TwoSV-Trust-Token":  &state.trustToken,
		"X-Apple-OAuth-Grant-Code":   &state.grantCode,
		"X-Apple-ID-Account-Country": &state.accountCountry,
	} {
		if value := response.Header.Get(name); value != "" {
			*target = value
		}
	}
}

func hmeFDClientInfo() string {
	return fmt.Sprintf(`{"U":%q,"L":"zh-CN","Z":"GMT+08:00","V":"1.1","F":%q}`, hmeWebUserAgent, "."+randomHex(48))
}

func (c *HideMyEmailClient) authHeaders(state *hmeAuthState) http.Header {
	h := make(http.Header)
	if state.scnt != "" {
		h.Set("scnt", state.scnt)
	}
	if state.sessionID != "" {
		h.Set("X-Apple-ID-Session-Id", state.sessionID)
	}
	if state.authAttributes != "" {
		h.Set("X-Apple-Auth-Attributes", state.authAttributes)
	}
	if state.sessionToken != "" {
		h.Set("X-Apple-Session-Token", state.sessionToken)
	}
	h.Set("X-Apple-OAuth-Client-Id", state.clientID)
	h.Set("X-Apple-OAuth-Client-Type", "firstPartyAuth")
	h.Set("X-Apple-OAuth-Redirect-URI", "https://www.icloud.com")
	h.Set("X-Apple-OAuth-Require-Grant-Code", "true")
	h.Set("X-Apple-OAuth-Response-Mode", "web_message")
	h.Set("X-Apple-OAuth-Response-Type", "code")
	h.Set("X-Apple-OAuth-State", state.frameID)
	h.Set("X-Apple-Widget-Key", state.clientID)
	h.Set("X-Apple-Frame-Id", state.frameID)
	h.Set("X-Apple-Domain-Id", "6")
	h.Set("X-Apple-Locale", "zh_CN")
	h.Set("X-Apple-Offer-Security-Upgrade", "1")
	h.Set("X-Apple-Privacy-Consent", "true")
	if state.fdClientInfo == "" {
		state.fdClientInfo = hmeFDClientInfo()
	}
	h.Set("X-Apple-I-FD-Client-Info", state.fdClientInfo)
	h.Set("X-Requested-With", "XMLHttpRequest")
	h.Set("Content-Type", "application/json")
	h.Set("Accept", "application/json")
	if authURL, err := url.Parse(c.authBase); err == nil {
		h.Set("Origin", authURL.Scheme+"://"+authURL.Host)
	}
	h.Set("Referer", c.authBase+"/")
	h.Set("User-Agent", hmeWebUserAgent)
	return h
}

func closeIdleHTTPConnections(client *http.Client) {
	if client == nil {
		return
	}
	if tr, ok := client.Transport.(interface{ CloseIdleConnections() }); ok {
		tr.CloseIdleConnections()
	}
}

func isRetryablePreAuthTransportError(ctx context.Context, response *http.Response, err error) bool {
	if err == nil || response != nil || (ctx != nil && ctx.Err() != nil) {
		return false
	}
	if errors.Is(err, context.Canceled) {
		return false
	}
	// Go's http.Client.Timeout wraps context.DeadlineExceeded even when the
	// caller's ctx is still alive. Allow a single fresh-connection retry for
	// per-request timeouts only while ctx is non-nil and not expired.
	if errors.Is(err, context.DeadlineExceeded) {
		return ctx != nil && ctx.Err() == nil
	}
	return true
}

func waitPreAuthRetry(ctx context.Context) error {
	timer := time.NewTimer(300 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (c *HideMyEmailClient) authRequest(ctx context.Context, state *hmeAuthState, method, endpoint string, body []byte, headers http.Header) (*http.Response, []byte, error) {
	request, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
	}
	request.Header = headers
	response, err := c.http.Do(request)
	if err != nil {
		return nil, nil, err
	}
	c.captureAuth(state, response)
	data, readErr := io.ReadAll(io.LimitReader(response.Body, (2<<20)+1))
	response.Body.Close()
	if readErr != nil || len(data) > 2<<20 {
		return response, nil, errors.New("Apple authentication response was invalid")
	}
	return response, data, nil
}

// preAuthRequest retries at most once on a pure transport drop before any
// password proof is sent (e.g. a rotating proxy closing a keep-alive tunnel).
// Never call it for /signin/complete, 2FA verification, or trust writes.
func (c *HideMyEmailClient) preAuthRequest(ctx context.Context, state *hmeAuthState, method, endpoint string, body []byte, headers http.Header) (*http.Response, []byte, error) {
	response, data, err := c.authRequest(ctx, state, method, endpoint, body, headers)
	if !isRetryablePreAuthTransportError(ctx, response, err) {
		return response, data, err
	}
	closeIdleHTTPConnections(c.http)
	if waitErr := waitPreAuthRetry(ctx); waitErr != nil {
		return nil, nil, waitErr
	}
	return c.authRequest(ctx, state, method, endpoint, body, headers)
}

// Authenticate creates a dedicated iCloud Web session. codeProvider runs only
// after Apple has issued a trusted-device challenge for this same account.
func (c *HideMyEmailClient) Authenticate(ctx context.Context, password string, codeProvider func(context.Context) (string, error)) error {
	return c.authenticate(ctx, password, codeProvider, false)
}

// AuthenticateAndAcceptTerms creates a fresh iCloud Web session and accepts
// the exact iCloud terms version Apple advertises for this account. Callers
// must obtain explicit user authorization immediately before invoking it.
func (c *HideMyEmailClient) AuthenticateAndAcceptTerms(ctx context.Context, password string, codeProvider func(context.Context) (string, error)) error {
	return c.authenticate(ctx, password, codeProvider, true)
}

// AcceptPendingTerms uses a previously saved, account-bound repair session.
// It does not authenticate, create aliases, or alter family membership.
func (c *HideMyEmailClient) AcceptPendingTerms(ctx context.Context) error {
	if c.pendingRepair != nil {
		state := c.pendingRepair
		c.pendingRepair = nil
		return c.accountLogin(ctx, state, true)
	}
	setupBase := c.setupBase
	locale := "en-us"
	if strings.EqualFold(c.session.AccountCountry, "CHN") || strings.EqualFold(c.session.AccountCountry, "CN") {
		setupBase = "https://setup.icloud.com.cn/setup/ws/1"
		locale = "zh-cn"
	}
	setupURL, err := url.Parse(setupBase)
	if err != nil {
		return errors.New("iCloud Web repair endpoint is invalid")
	}
	hasRepair := false
	for _, cookie := range c.jar.Cookies(setupURL) {
		if cookie.Name == "X-APPLE-WEBAUTH-REPAIR" && cookie.Value != "" {
			hasRepair = true
			break
		}
	}
	if !hasRepair {
		return ErrHMEWebRepairSessionUnavailable
	}
	if err := c.acceptHMEWebTerms(ctx, setupBase, locale); err != nil {
		return err
	}
	return c.saveSession()
}

var webSRPInitRetryDelay = 4 * time.Second

func (c *HideMyEmailClient) authenticate(ctx context.Context, password string, codeProvider func(context.Context) (string, error), acceptTerms bool) error {
	if password == "" {
		return errors.New("hide my email web login requires the current account password")
	}
	params := srp.NewParams()
	var (
		state     *hmeAuthState
		srpClient *srp.Client
		initData  []byte
	)
	for attempt := 0; attempt < 2; attempt++ {
		c.resetHTTP()
		state = &hmeAuthState{frameID: "auth-" + randomHex(16), clientID: hmeOAuthClient}
		query := url.Values{"frame_id": {state.frameID}, "language": {"en_US"}, "skVersion": {"7"}, "iframeId": {state.frameID}, "client_id": {state.clientID}, "redirect_uri": {"https://www.icloud.com"}, "response_type": {"code"}, "response_mode": {"web_message"}, "state": {state.frameID}, "authVersion": {"latest"}}
		startHeaders := make(http.Header)
		startHeaders.Set("Accept", "*/*")
		startHeaders.Set("User-Agent", hmeWebUserAgent)
		response, _, err := c.preAuthRequest(ctx, state, http.MethodGet, c.authBase+"/authorize/signin?"+query.Encode(), nil, startHeaders)
		if err != nil {
			return fmt.Errorf("Apple web authentication could not be initialized (%s)", netdiag.Kind(err))
		}
		if response.StatusCode < 200 || response.StatusCode >= 300 {
			return errors.New("Apple web authentication could not be initialized")
		}

		federateBody, _ := json.Marshal(map[string]any{"accountName": c.appleID, "rememberMe": true})
		response, _, err = c.preAuthRequest(ctx, state, http.MethodPost, c.authBase+"/federate?isRememberMeEnabled=true", federateBody, c.authHeaders(state))
		if err != nil {
			return fmt.Errorf("Apple web account federation failed (%s)", netdiag.Kind(err))
		}
		if response.StatusCode < 200 || response.StatusCode >= 300 {
			return errors.New("Apple web account federation failed")
		}

		srpClient = srp.NewClient(params, c.appleID)
		initBody, _ := json.Marshal(map[string]any{"a": base64.StdEncoding.EncodeToString(srpClient.PublicA().Bytes()), "accountName": c.appleID, "protocols": []string{"s2k", "s2k_fo"}})
		response, initData, err = c.preAuthRequest(ctx, state, http.MethodPost, c.authBase+"/signin/init", initBody, c.authHeaders(state))
		if err != nil {
			return fmt.Errorf("Apple web SRP challenge failed (%s)", netdiag.Kind(err))
		}
		if response.StatusCode >= 200 && response.StatusCode < 300 {
			break
		}
		// Apple occasionally rejects pre-credential /signin/init with HTTP 400 / -900007
		// during rapid multi-account recovery bursts. No password proof has been sent yet,
		// so a single fresh pre-auth retry after a calm pause is safe.
		if attempt == 0 && isTransientWebSRPInitError(response.StatusCode, initData) {
			timer := time.NewTimer(webSRPInitRetryDelay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
			continue
		}
		return fmt.Errorf("SRP init: %w", primaryMailLoginError(response.StatusCode, initData))
	}
	var challenge struct {
		Iteration            int `json:"iteration"`
		Salt, Protocol, B, C string
	}
	if json.Unmarshal(initData, &challenge) != nil || challenge.Iteration <= 0 || challenge.Salt == "" || challenge.B == "" || challenge.C == "" {
		return errors.New("Apple web SRP challenge was incomplete")
	}
	state.srpSession = challenge.C
	salt, saltErr := base64.StdEncoding.DecodeString(challenge.Salt)
	bBytes, bErr := base64.StdEncoding.DecodeString(challenge.B)
	if saltErr != nil || bErr != nil {
		return errors.New("Apple web SRP challenge encoding was invalid")
	}
	passwordKey, keyErr := deriveWebPasswordKey(password, challenge.Protocol, salt, challenge.Iteration)
	if keyErr != nil {
		return keyErr
	}
	x := params.DeriveX(salt, passwordKey)
	m1, _, proofErr := srpClient.ProcessChallenge(x, salt, new(big.Int).SetBytes(bBytes))
	if proofErr != nil {
		return proofErr
	}
	m2, proofErr := srpClient.ExpectedM2()
	if proofErr != nil {
		return proofErr
	}
	completeBody, _ := json.Marshal(map[string]any{"accountName": c.appleID, "rememberMe": true, "trustTokens": []string{}, "m1": base64.StdEncoding.EncodeToString(m1), "c": state.srpSession, "m2": base64.StdEncoding.EncodeToString(m2)})
	response, completeData, err := c.authRequest(ctx, state, http.MethodPost, c.authBase+"/signin/complete?isRememberMeEnabled=true", completeBody, c.authHeaders(state))
	if err != nil {
		return err
	}
	if securityQuestionChallenge(response.StatusCode, completeData) {
		if err := answerSecurityQuestions(ctx, c.authBase, state, c.authRequest, c.authHeaders, c.questions); err != nil {
			return err
		}
	} else if response.StatusCode == http.StatusConflict {
		if c.serviceName == "mccgateway" {
			var challenge struct {
				AuthType string `json:"authType"`
			}
			_ = json.Unmarshal(completeData, &challenge)
			if challenge.AuthType != "hsa2" {
				return errors.New("Apple 要求额外账号验证（如安全提示问题），请先在 iCloud.com/mail 完成验证后重新连接")
			}
		}
		if codeProvider == nil {
			return ErrHMEAuthenticationRequired
		}
		response, _, err = c.authRequest(ctx, state, http.MethodPut, c.authBase+"/verify/trusteddevice/securitycode", nil, c.authHeaders(state))
		if err != nil {
			return fmt.Errorf("Apple trusted-device code request failed (%s)", netdiag.Kind(err))
		}
		if response.StatusCode < 200 || response.StatusCode >= 300 {
			return fmt.Errorf("Apple trusted-device code request failed (HTTP %d)", response.StatusCode)
		}
		codeCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
		code, codeErr := codeProvider(codeCtx)
		cancel()
		if codeErr != nil || len(strings.TrimSpace(code)) != 6 {
			return ErrHMEVerificationRequired
		}
		// Waiting for the next 30-second TOTP window can outlive a rotating
		// proxy's keep-alive tunnel; dial a fresh connection for the code POST.
		closeIdleHTTPConnections(c.http)
		verifyBody, _ := json.Marshal(map[string]any{"securityCode": map[string]string{"code": strings.TrimSpace(code)}})
		response, verifyData, err := c.authRequest(ctx, state, http.MethodPost, c.authBase+"/verify/trusteddevice/securitycode", verifyBody, c.authHeaders(state))
		for index := range verifyBody {
			verifyBody[index] = 0
		}
		code = ""
		if err != nil {
			return fmt.Errorf("%w (%s)", ErrHMEVerificationRequired, netdiag.Kind(err))
		}
		if !((response.StatusCode >= 200 && response.StatusCode < 300) || (response.StatusCode == http.StatusConflict && state.sessionToken != "" && bytes.Contains(verifyData, []byte(`"valid":true`)))) {
			return fmt.Errorf("%w (HTTP %d)", ErrHMEVerificationRequired, response.StatusCode)
		}
	} else if response.StatusCode < 200 || response.StatusCode >= 300 {
		if c.serviceName == "mccgateway" {
			return primaryMailLoginError(response.StatusCode, completeData)
		}
		return fmt.Errorf("Apple web credentials were rejected (HTTP %d)", response.StatusCode)
	}
	response, _, err = c.preAuthRequest(ctx, state, http.MethodGet, c.authBase+"/2sv/trust", nil, c.authHeaders(state))
	if err != nil {
		return fmt.Errorf("Apple web session trust failed (%s)", netdiag.Kind(err))
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("Apple web session trust failed (HTTP %d)", response.StatusCode)
	}
	return c.accountLogin(ctx, state, acceptTerms)
}

func validateHMEWebCookies(cookies []*http.Cookie) error {
	hasWebSession, requiresRepair := false, false
	for _, cookie := range cookies {
		switch cookie.Name {
		case "X-APPLE-DS-WEB-SESSION-TOKEN", "X-APPLE-WEBAUTH-TOKEN":
			hasWebSession = cookie.Value != ""
		case "X-APPLE-WEBAUTH-REPAIR":
			requiresRepair = cookie.Value != ""
		}
	}
	if hasWebSession {
		return nil
	}
	if requiresRepair {
		return ErrHMEWebRepairRequired
	}
	return errors.New("Apple 未签发 iCloud Web 会话令牌")
}

type hmeAccountLoginResult struct {
	DSInfo struct {
		DSID         string `json:"dsid"`
		LanguageCode string `json:"languageCode"`
		AppleID      string `json:"appleId"`
	} `json:"dsInfo"`
	Webservices map[string]struct {
		URL    string `json:"url"`
		Status string `json:"status"`
	} `json:"webservices"`
	TermsUpdateNeeded bool `json:"termsUpdateNeeded"`
}

func (c *HideMyEmailClient) accountLogin(ctx context.Context, state *hmeAuthState, acceptTerms bool) error {
	setupBase := c.setupBase
	if strings.EqualFold(state.accountCountry, "CHN") || strings.EqualFold(state.accountCountry, "CN") {
		setupBase = "https://setup.icloud.com.cn/setup/ws/1"
	}
	loginBody, _ := json.Marshal(map[string]any{"dsWebAuthToken": state.sessionToken, "accountCountryCode": state.accountCountry, "extended_login": true, "trustToken": state.trustToken})
	data, err := c.hmeSetupRequest(ctx, http.MethodPost, setupBase+"/accountLogin", loginBody, true)
	if err != nil {
		return fmt.Errorf("Apple iCloud Web session establishment failed (%v)", err)
	}
	var result hmeAccountLoginResult
	if json.Unmarshal(data, &result) != nil || result.DSInfo.DSID == "" {
		return errors.New("Apple iCloud Web accountLogin 响应缺少账号信息")
	}
	if result.TermsUpdateNeeded {
		if !acceptTerms {
			c.pendingRepair = state
			return ErrHMEWebRepairRequired
		}
		if err := c.acceptHMEWebTerms(ctx, setupBase, result.DSInfo.LanguageCode); err != nil {
			return err
		}
		data, err = c.hmeSetupRequest(ctx, http.MethodPost, setupBase+"/accountLogin", loginBody, true)
		result = hmeAccountLoginResult{}
		if err != nil || json.Unmarshal(data, &result) != nil || result.TermsUpdateNeeded {
			return errors.New("Apple 未确认 iCloud Web 条款接受状态")
		}
	}
	serviceName := c.serviceName
	if serviceName == "" {
		serviceName = "premiummailsettings"
	}
	// Already-provisioned legacy mailboxes need only the mail service. Do not
	// fail their existence check merely because creation is unavailable.
	if serviceName == "mccgateway" && result.Webservices[serviceName].URL == "" && result.Webservices["mail"].URL != "" {
		serviceName = "mail"
	}
	if serviceName == "premiummailsettings" && result.Webservices[serviceName].URL == "" {
		// Newly joined family members can briefly miss premiummailsettings on
		// the first accountLogin; re-check once with the same session token.
		timer := time.NewTimer(hmeEntitlementRetryDelay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
		if retryData, retryErr := c.hmeSetupRequest(ctx, http.MethodPost, setupBase+"/accountLogin", loginBody, true); retryErr == nil {
			var refreshed hmeAccountLoginResult
			if json.Unmarshal(retryData, &refreshed) == nil && refreshed.DSInfo.DSID != "" && !refreshed.TermsUpdateNeeded {
				result = refreshed
			}
		}
	}
	if result.Webservices[serviceName].URL == "" {
		if serviceName == "mccgateway" {
			return errors.New("Apple 未提供 iCloud 邮箱创建服务，请在 iCloud.com/mail 检查账号资格")
		}
		return errors.New("Apple 暂未为当前账号提供 iCloud+ 隐藏邮件地址服务（若刚加入家庭共享，请稍候重试）")
	}
	c.session = hmeSession{AppleID: c.appleID, DSID: result.DSInfo.DSID, ClientID: randomHex(16), ServiceURL: strings.TrimRight(result.Webservices[serviceName].URL, "/"), AccountCountry: state.accountCountry}
	c.pendingRepair = nil
	serviceURL, _ := url.Parse(c.session.ServiceURL)
	if err := validateHMEWebCookies(c.jar.Cookies(serviceURL)); err != nil {
		if errors.Is(err, ErrHMEWebRepairRequired) {
			c.pendingRepair = state
		}
		return err
	}
	return c.saveSession()
}

func (c *HideMyEmailClient) hmeSetupRequestOnce(ctx context.Context, method, endpoint string, body []byte) (*http.Response, []byte, error) {
	request, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "*/*")
	request.Header.Set("Origin", "https://www.icloud.com")
	request.Header.Set("Referer", "https://www.icloud.com/")
	request.Header.Set("User-Agent", hmeWebUserAgent)
	response, err := c.http.Do(request)
	if err != nil {
		return nil, nil, err
	}
	defer response.Body.Close()
	data, readErr := io.ReadAll(io.LimitReader(response.Body, (4<<20)+1))
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return response, nil, fmt.Errorf("HTTP %d", response.StatusCode)
	}
	if readErr != nil {
		return nil, nil, readErr
	}
	if len(data) > 4<<20 {
		return response, nil, errors.New("invalid response")
	}
	return response, data, nil
}

func isRetryableSetupStatus(response *http.Response) bool {
	if response == nil {
		return false
	}
	switch response.StatusCode {
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	default:
		return false
	}
}

func (c *HideMyEmailClient) hmeSetupRequest(ctx context.Context, method, endpoint string, body []byte, retryTransport bool) ([]byte, error) {
	response, data, err := c.hmeSetupRequestOnce(ctx, method, endpoint, body)
	retryableStatus := ctx != nil && ctx.Err() == nil && isRetryableSetupStatus(response)
	if retryTransport && (isRetryablePreAuthTransportError(ctx, response, err) || retryableStatus) {
		closeIdleHTTPConnections(c.http)
		if waitErr := waitPreAuthRetry(ctx); waitErr != nil {
			return nil, waitErr
		}
		response, data, err = c.hmeSetupRequestOnce(ctx, method, endpoint, body)
	}
	if err != nil {
		if response == nil {
			return nil, errors.New(netdiag.Kind(err))
		}
		return nil, err
	}
	return data, nil
}

func (c *HideMyEmailClient) acceptHMEWebTerms(ctx context.Context, setupBase, locale string) error {
	if strings.TrimSpace(locale) == "" {
		locale = "zh-cn"
	}
	body, _ := json.Marshal(map[string]string{"locale": locale})
	data, err := c.hmeSetupRequest(ctx, http.MethodGet, strings.TrimRight(setupBase, "/")+"/getTerms", body, true)
	if err != nil {
		return errors.New("无法读取 Apple 当前 iCloud Web 条款版本")
	}
	var terms struct {
		ICloudTerms struct {
			Version int `json:"version"`
		} `json:"iCloudTerms"`
	}
	if json.Unmarshal(data, &terms) != nil || terms.ICloudTerms.Version <= 0 {
		return errors.New("Apple 未返回有效的 iCloud Web 条款版本")
	}
	body, _ = json.Marshal(map[string]int{"acceptedICloudTerms": terms.ICloudTerms.Version})
	if _, err = c.hmeSetupRequest(ctx, http.MethodGet, strings.TrimRight(setupBase, "/")+"/repairDone", body, false); err != nil {
		return errors.New("Apple 未接受 iCloud Web 条款确认")
	}
	return nil
}

type hmeEnvelope struct {
	Success bool            `json:"success"`
	Result  json.RawMessage `json:"result"`
	Error   *struct {
		ErrorCode            int `json:"errorCode"`
		ErrorMessage, Reason string
	} `json:"error"`
}

func (c *HideMyEmailClient) request(ctx context.Context, method, path string, payload any, out any) error {
	if c.session.ServiceURL == "" || c.session.DSID == "" {
		return ErrHMEAuthenticationRequired
	}
	endpoint, err := url.Parse(c.session.ServiceURL + path)
	if err != nil {
		return err
	}
	query := endpoint.Query()
	query.Set("clientBuildNumber", hmeBuildNumber)
	query.Set("clientMasteringNumber", hmeBuildNumber)
	query.Set("clientId", c.session.ClientID)
	query.Set("dsid", c.session.DSID)
	endpoint.RawQuery = query.Encode()
	var bodyBytes []byte
	if payload != nil {
		var marshalErr error
		bodyBytes, marshalErr = json.Marshal(payload)
		if marshalErr != nil {
			return marshalErr
		}
	}
	origin := "https://www.icloud.com"
	if strings.HasSuffix(strings.ToLower(endpoint.Hostname()), ".icloud.com.cn") {
		origin = "https://www.icloud.com.cn"
	}
	doOnce := func() (*http.Response, error) {
		var body io.Reader
		if bodyBytes != nil {
			body = bytes.NewReader(bodyBytes)
		}
		request, reqErr := http.NewRequestWithContext(ctx, method, endpoint.String(), body)
		if reqErr != nil {
			return nil, reqErr
		}
		request.Header.Set("Origin", origin)
		request.Header.Set("Referer", origin+"/")
		request.Header.Set("User-Agent", hmeWebUserAgent)
		request.Header.Set("Accept", "*/*")
		request.Header.Set("Content-Type", "text/plain")
		return c.http.Do(request)
	}
	response, err := doOnce()
	if method == http.MethodGet && payload == nil && isRetryablePreAuthTransportError(ctx, response, err) {
		closeIdleHTTPConnections(c.http)
		if waitErr := waitPreAuthRetry(ctx); waitErr != nil {
			return waitErr
		}
		response, err = doOnce()
	}
	if err != nil {
		return fmt.Errorf("Hide My Email request failed (%s)", netdiag.Kind(err))
	}
	data, readErr := io.ReadAll(io.LimitReader(response.Body, (4<<20)+1))
	response.Body.Close()
	if readErr != nil || len(data) > 4<<20 {
		return errors.New("Hide My Email response was invalid")
	}
	if response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden || response.StatusCode == 421 {
		return ErrHMEAuthenticationRequired
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("Hide My Email returned HTTP %d", response.StatusCode)
	}
	var envelope hmeEnvelope
	if json.Unmarshal(data, &envelope) != nil || !envelope.Success {
		if envelope.Error != nil && envelope.Error.ErrorCode != 0 {
			return fmt.Errorf("Hide My Email rejected the request (code %d)", envelope.Error.ErrorCode)
		}
		return errors.New("Hide My Email rejected the request")
	}
	if out != nil && json.Unmarshal(envelope.Result, out) != nil {
		return errors.New("Hide My Email returned an unexpected result")
	}
	_ = c.saveSession()
	return nil
}

func (c *HideMyEmailClient) List(ctx context.Context) (*HideMyEmailInfo, error) {
	var result struct {
		ForwardToEmails []string `json:"forwardToEmails"`
		SelectedForward string   `json:"selectedForwardTo"`
		Emails          []struct {
			HME, Label, Note                    string
			IsActive                            bool
			CreateTimestamp                     int64
			AnonymousID, ForwardToEmail, Origin string
		} `json:"hmeEmails"`
	}
	if err := c.request(ctx, http.MethodGet, "/v2/hme/list", nil, &result); err != nil {
		return nil, err
	}
	info := &HideMyEmailInfo{Aliases: make([]HideMyEmailAlias, 0, len(result.Emails)), ForwardToEmails: append([]string(nil), result.ForwardToEmails...), SelectedForward: result.SelectedForward, CheckedAt: time.Now().UTC()}
	for _, item := range result.Emails {
		alias := HideMyEmailAlias{Email: item.HME, Label: item.Label, Note: item.Note, Active: item.IsActive, CreateTimestamp: item.CreateTimestamp, ForwardToEmail: item.ForwardToEmail, Origin: item.Origin, anonymousID: item.AnonymousID}
		if alias.Active {
			info.ActiveCount++
		} else {
			info.InactiveCount++
		}
		info.Aliases = append(info.Aliases, alias)
	}
	return info, nil
}

func forwardingTargetAvailable(info *HideMyEmailInfo, target string) bool {
	target = strings.TrimSpace(target)
	if info == nil || target == "" {
		return false
	}
	if strings.EqualFold(target, strings.TrimSpace(info.SelectedForward)) {
		return true
	}
	for _, candidate := range info.ForwardToEmails {
		if strings.EqualFold(target, strings.TrimSpace(candidate)) {
			return true
		}
	}
	return false
}

// UpdateForwardTo changes the account-wide Hide My Email forwarding target.
// Apple applies this one target to every alias. The target must be one of the
// account-associated addresses returned by the live list response.
func (c *HideMyEmailClient) UpdateForwardTo(ctx context.Context, target string) error {
	target = strings.TrimSpace(target)
	info, err := c.List(ctx)
	if err != nil {
		return err
	}
	if !forwardingTargetAvailable(info, target) {
		return errors.New("forwarding target is not available for this Apple Account")
	}
	if strings.EqualFold(target, strings.TrimSpace(info.SelectedForward)) {
		return nil
	}
	return c.request(ctx, http.MethodPost, "/v1/hme/updateForwardTo", map[string]string{"forwardToEmail": target}, nil)
}

func (c *HideMyEmailClient) Generate(ctx context.Context, language string) (string, error) {
	if language == "" {
		language = "zh-cn"
	}
	var result struct {
		HME string `json:"hme"`
	}
	if err := c.request(ctx, http.MethodPost, "/v1/hme/generate", map[string]string{"langCode": language}, &result); err != nil {
		return "", err
	}
	if result.HME == "" {
		return "", errors.New("Hide My Email did not return a candidate")
	}
	return result.HME, nil
}

func (c *HideMyEmailClient) Reserve(ctx context.Context, candidate, label, note string) error {
	if candidate == "" || label == "" {
		return errors.New("candidate and label are required")
	}
	return c.request(ctx, http.MethodPost, "/v1/hme/reserve", map[string]string{"hme": candidate, "label": label, "note": note}, nil)
}

func (c *HideMyEmailClient) findAlias(ctx context.Context, email string) (*HideMyEmailAlias, error) {
	info, err := c.List(ctx)
	if err != nil {
		return nil, err
	}
	var match *HideMyEmailAlias
	for index := range info.Aliases {
		if strings.EqualFold(info.Aliases[index].Email, strings.TrimSpace(email)) {
			if match != nil {
				return nil, errors.New("Hide My Email alias binding is ambiguous")
			}
			copy := info.Aliases[index]
			match = &copy
		}
	}
	if match == nil || match.anonymousID == "" {
		return nil, errors.New("Hide My Email alias was not found")
	}
	return match, nil
}

func (c *HideMyEmailClient) Update(ctx context.Context, email, label, note string) error {
	alias, err := c.findAlias(ctx, email)
	if err != nil {
		return err
	}
	return c.request(ctx, http.MethodPost, "/v1/hme/updateMetaData", map[string]string{"anonymousId": alias.anonymousID, "label": label, "note": note}, nil)
}

func (c *HideMyEmailClient) SetActive(ctx context.Context, email string, active bool) error {
	alias, err := c.findAlias(ctx, email)
	if err != nil {
		return err
	}
	if alias.Active == active {
		return nil
	}
	path := "/v1/hme/deactivate"
	if active {
		path = "/v1/hme/reactivate"
	}
	return c.request(ctx, http.MethodPost, path, map[string]string{"anonymousId": alias.anonymousID}, nil)
}

func (c *HideMyEmailClient) Delete(ctx context.Context, email string) error {
	alias, err := c.findAlias(ctx, email)
	if err != nil {
		return err
	}
	if alias.Active {
		return errors.New("Hide My Email address must be deactivated before deletion")
	}
	return c.request(ctx, http.MethodPost, "/v1/hme/delete", map[string]string{"anonymousId": alias.anonymousID}, nil)
}
