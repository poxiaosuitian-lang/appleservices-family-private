package icloud

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/Laky-64/appleservices/gsa"
	"howett.net/plist"
)

func newStorageHTTPClient() (*http.Client, func()) {
	transport := gsa.AppleRootTransport().(*http.Transport)
	client := &http.Client{
		Transport:     transport,
		Timeout:       30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return client, transport.CloseIdleConnections
}

// StorageInfo intentionally contains no endpoint URLs or authentication tokens.
type StorageInfo struct {
	TotalBytes            uint64 `json:"total_bytes"`
	UsedBytes             uint64 `json:"used_bytes"`
	AvailableBytes        uint64 `json:"available_bytes"`
	PaidBytes             uint64 `json:"paid_bytes"`
	PlanEndpointAvailable bool   `json:"plan_endpoint_available"`
}

// StorageError exposes only the stage and status, never a credential-bearing URL.
type StorageError struct {
	Stage      string
	HTTPStatus int
	AppleCode  string
	Hint       string
}

var accountSettingsURL = "https://setup.icloud.com/setup/get_account_settings"

func HasStorageInfoEndpoint(sd map[string]any) bool {
	return quotaTemplate(sd, "storageInfoURL") != ""
}

func HasStoragePlanEndpoint(sd map[string]any) bool {
	return quotaTemplate(sd, "storagePlanURL") != ""
}

// HasQuotaUpdateEndpoint reports the native Windows iCloud upgrade route.
// It is supplied by account settings and is distinct from the Store's
// presentOffers endpoint.
func HasQuotaUpdateEndpoint(sd map[string]any) bool {
	return quotaTemplate(sd, "quotaUpdateURL") != ""
}

// ResolveQuotaUpdateEndpoint mirrors AOSKit's quota upgrade URL expansion.
// The Windows client replaces these three server supplied placeholders; the
// literal UDID value is part of that native route and is not the SAP GUID.
func ResolveQuotaUpdateEndpoint(sd map[string]any, appleID, prsID string) (string, error) {
	template := quotaTemplate(sd, "quotaUpdateURL")
	if template == "" || !appleEndpoint(template) {
		return "", &StorageError{Stage: "configuration"}
	}
	escape := func(s string) string { return strings.ReplaceAll(url.QueryEscape(s), "+", "%20") }
	resolved := strings.NewReplacer("$APPLE_ID$", escape(appleID), "$DS_PRS_ID$", escape(prsID), "$UDID$", "123").Replace(template)
	if strings.Contains(resolved, "$") || !appleEndpoint(resolved) {
		return "", &StorageError{Stage: "endpoint"}
	}
	return resolved, nil
}

// FetchAccountSettings retrieves Apple's authenticated service map. It is a
// read-only fallback when loginDelegates returns tokens without quota data.
func FetchAccountSettings(ctx context.Context, dsid, adsid, token string, headers map[string]string) (map[string]any, error) {
	if dsid == "" || adsid == "" || token == "" {
		return nil, &StorageError{Stage: "authentication"}
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, accountSettingsURL, nil)
	if err != nil {
		return nil, &StorageError{Stage: "request"}
	}
	for key, value := range headers {
		request.Header.Set(key, value)
	}
	request.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(dsid+":"+token)))
	request.Header.Set("X-Apple-ADSID", adsid)
	request.Header.Set("Cookie", "termsAccepted=true")
	request.Header.Set("X-MMe-Country", "US")
	request.Header.Set("X-MMe-Language", "en")
	request.Header.Set("Accept", "application/x-plist")
	request.Header.Set("User-Agent", "com.apple.iCloudHelper/282 CFNetwork/1408.0.4 Darwin/22.5.0")
	client, cleanup := newStorageHTTPClient()
	defer cleanup()
	response, err := client.Do(request)
	if err != nil {
		return nil, &StorageError{Stage: "settings-transport"}
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusConflict {
		_ = response.Body.Close()
		request, err = http.NewRequestWithContext(ctx, http.MethodGet, accountSettingsURL, nil)
		if err != nil {
			return nil, &StorageError{Stage: "settings-request"}
		}
		for key, value := range headers {
			request.Header.Set(key, value)
		}
		request.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(dsid+":"+token)))
		request.Header.Set("X-Apple-ADSID", adsid)
		request.Header.Set("Cookie", "termsAccepted=true")
		request.Header.Set("X-MMe-Country", "US")
		request.Header.Set("X-MMe-Language", "en")
		request.Header.Set("Accept", "application/x-plist")
		request.Header.Set("User-Agent", "com.apple.iCloudHelper/282 CFNetwork/1408.0.4 Darwin/22.5.0")
		response, err = client.Do(request)
		if err != nil {
			return nil, &StorageError{Stage: "settings-transport"}
		}
		defer response.Body.Close()
	}
	if response.StatusCode != http.StatusOK {
		return nil, &StorageError{Stage: "settings", HTTPStatus: response.StatusCode}
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 2*1024*1024+1))
	if err != nil || len(body) > 2*1024*1024 {
		return nil, &StorageError{Stage: "settings-response", HTTPStatus: response.StatusCode}
	}
	var settings map[string]any
	if _, err := plist.Unmarshal(body, &settings); err != nil {
		return nil, &StorageError{Stage: "settings-decode", HTTPStatus: response.StatusCode}
	}
	return settings, nil
}

func (e *StorageError) Error() string {
	return fmt.Sprintf("icloud: storage %s failed (HTTP %d)", e.Stage, e.HTTPStatus)
}

func dictionary(m map[string]any, key string) map[string]any {
	v, _ := m[key].(map[string]any)
	return v
}

// A partial map (e.g. offers only) must not hide the requested endpoint
// in account settings. Prefer the known layouts over a recursive search.
func quotaTemplate(sd map[string]any, key string) string {
	for _, source := range []map[string]any{sd, dictionary(sd, "account-settings")} {
		for _, config := range []map[string]any{
			dictionary(source, "com.apple.Dataclass.Quota"),
			dictionary(dictionary(source, "mme-info"), "quota"),
			dictionary(dictionary(source, "config"), "com.apple.Dataclass.Quota"),
			source,
		} {
			if template, _ := config[key].(string); template != "" {
				return template
			}
		}
	}
	var walk func(map[string]any, int) string
	walk = func(current map[string]any, depth int) string {
		if depth > 8 {
			return ""
		}
		if template, _ := current[key].(string); template != "" {
			return template
		}
		for _, k := range slices.Sorted(maps.Keys(current)) {
			if child, ok := current[k].(map[string]any); ok {
				if found := walk(child, depth+1); found != "" {
					return found
				}
			}
		}
		return ""
	}
	return walk(sd, 0)
}

// ResolveStorageEndpoint uses service data from the authenticated delegate.
// It is not an arbitrary URL fetcher and rejects non-Apple destinations.
func ResolveStorageEndpoint(sd map[string]any, key, appleID, dsid, token string) (string, error) {
	if key != "storageInfoURL" && key != "storagePlanURL" {
		return "", &StorageError{Stage: "configuration"}
	}
	template := quotaTemplate(sd, key)
	if template == "" && key == "storageInfoURL" {
		// Older Windows/iCloud responses omit the quota map entirely. This is
		// Apple's documented default quota service shape; the strict host check
		// below still applies before any token is substituted.
		template = "https://p01-quota.icloud.com/quotaservice/external/ios/$dsid$/storageUsageInfo"
	}
	if template == "" {
		return "", &StorageError{Stage: "configuration"}
	}
	// Check the template authority before substituting any secrets.
	if !appleEndpoint(template) {
		return "", &StorageError{Stage: "endpoint"}
	}
	escape := func(s string) string { return strings.ReplaceAll(url.QueryEscape(s), "+", "%20") }
	resolved := strings.NewReplacer("$apple_id$", escape(appleID), "$dsid$", escape(dsid), "$MMeAuthToken$", escape(token)).Replace(template)
	// Apple ships two placeholder sets: storagePlanURL uses the lower-case
	// names above, while storageInfoURL and quotaUpdateURL arrive with
	// $APPLE_ID$/$DS_PRS_ID$/$UDID$ (the native route pins the UDID literal).
	if strings.Contains(resolved, "$") {
		resolved = strings.NewReplacer("$APPLE_ID$", escape(appleID), "$DS_PRS_ID$", escape(dsid), "$UDID$", "123").Replace(resolved)
	}
	if strings.Contains(resolved, "$") || !appleEndpoint(resolved) {
		return "", &StorageError{Stage: "endpoint"}
	}
	return resolved, nil
}

func appleEndpoint(endpoint string) bool {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Fragment != "" || (u.Port() != "" && u.Port() != "443") {
		return false
	}
	host := strings.ToLower(u.Hostname())
	// The .com.cn authorities are Apple's mainland China deployment, operated
	// by GCBD. A mainland account's quota service only answers there.
	for _, suffix := range []string{"icloud.com", "apple.com", "icloud.com.cn", "apple.com.cn"} {
		if host == suffix || strings.HasSuffix(host, "."+suffix) {
			return true
		}
	}
	return false
}

// FetchStorageInfo performs a read-only authenticated quota request. Redirects
// are rejected so authentication cannot leak to a different service.
func FetchStorageInfo(ctx context.Context, sd map[string]any, appleID, dsid, adsid, token string, headers map[string]string) (*StorageInfo, error) {
	if dsid == "" || adsid == "" || token == "" {
		return nil, &StorageError{Stage: "authentication"}
	}
	endpoint, err := ResolveStorageEndpoint(sd, "storageInfoURL", appleID, dsid, token)
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, &StorageError{Stage: "request"}
	}
	for k, v := range headers {
		request.Header.Set(k, v)
	}
	request.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(dsid+":"+token)))
	request.Header.Set("X-Apple-ADSID", adsid)
	request.Header.Set("X-MMe-Language", "en")
	request.Header.Set("Accept", "application/x-plist, application/json")
	request.Header.Set("User-Agent", "com.apple.iCloudHelper/282 CFNetwork/1408.0.4 Darwin/22.5.0")
	if udid := request.Header.Get("X-Mme-Device-Id"); udid != "" {
		request.Header.Set("X-Client-UDID", strings.ToLower(udid))
	}
	client, cleanup := newStorageHTTPClient()
	defer cleanup()
	response, err := client.Do(request)
	if err != nil {
		return nil, &StorageError{Stage: "transport"}
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		stage := "quota"
		if !HasStorageInfoEndpoint(sd) {
			stage = "quota-default"
		}
		return nil, &StorageError{Stage: stage, HTTPStatus: response.StatusCode}
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 2*1024*1024+1))
	if err != nil || len(body) > 2*1024*1024 {
		return nil, &StorageError{Stage: "response", HTTPStatus: 200}
	}
	info, err := parseStorageInfo(body)
	if err != nil {
		return nil, &StorageError{Stage: "decode", HTTPStatus: 200}
	}
	_, err = ResolveStorageEndpoint(sd, "storagePlanURL", appleID, dsid, token)
	info.PlanEndpointAvailable = err == nil
	return info, nil
}

func parseStorageInfo(data []byte) (*StorageInfo, error) {
	var body map[string]any
	if _, err := plist.Unmarshal(data, &body); err != nil {
		if err = json.Unmarshal(data, &body); err != nil {
			return nil, err
		}
	}
	storage := dictionary(body, "storage_data")
	quota := dictionary(storage, "quota_info_in_bytes")
	usage := dictionary(storage, "storage_info_in_bytes")
	if quota == nil || usage == nil {
		return nil, errors.New("missing quota data")
	}
	total, okTotal := byteCount(quota["total_quota"])
	used, okUsed := byteCount(quota["total_used"])
	available, okAvailable := byteCount(quota["total_available"])
	// The Windows client tracks the paid state as quota_status.paid_quota and
	// never reads a paid byte count; that field is best-effort here too.
	paid, _ := byteCount(usage["commerce_storage_in_bytes"])
	if !okTotal || !okUsed || !okAvailable {
		return nil, errors.New("invalid quota values")
	}
	return &StorageInfo{TotalBytes: total, UsedBytes: used, AvailableBytes: available, PaidBytes: paid}, nil
}

func byteCount(value any) (uint64, bool) {
	switch v := value.(type) {
	case uint64:
		return v, true
	case int64:
		return uint64(v), v >= 0
	case float64:
		if v >= 0 && v < 1<<53 && v == float64(uint64(v)) {
			return uint64(v), true
		}
	}
	return 0, false
}
