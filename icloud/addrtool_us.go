package icloud

import (
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

// AddrToolUSAddressURL is the user's US address generator web page.
const AddrToolUSAddressURL = "https://addrtool.com/zh-cn/us-address"

//go:embed addrtool_us_catalog.json
var embeddedAddrToolCatalogJSON []byte

type addrToolCity struct {
	Name     string   `json:"name"`
	ZipCodes []string `json:"zipcodes"`
	AreaCode string   `json:"area_code"`
}

type addrToolState struct {
	Code   string         `json:"code"`
	Name   string         `json:"name"`
	Cities []addrToolCity `json:"cities"`
}

type addrToolCatalog struct {
	States     []addrToolState `json:"states"`
	Streets    []string        `json:"streets"`
	FirstNames []string        `json:"first_names"`
	LastNames  []string        `json:"last_names"`
}

var (
	addrToolChunkScriptPattern = regexp.MustCompile(`src="(/_next/static/chunks/[^"]+\.js)"`)
	addrToolStateBlockPattern  = regexp.MustCompile(`([A-Z]{2}):\{name:"([^"]+)",code:"([A-Z]{2})",capital:"[^"]+",cities:\[(.*?)\]\}`)
	addrToolCityItemPattern    = regexp.MustCompile(`\{name:"([^"]+)",population:\d+,zipcodes:\[([^\]]+)\],coordinates:\[[^\]]+\],areaCode:"(\d{3})"\}`)
	addrToolZipQuotedPattern   = regexp.MustCompile(`"(\d{5})"`)
	addrToolQuotedItemPattern  = regexp.MustCompile(`"([^"]+)"`)
	addrToolSurnamesPattern    = regexp.MustCompile(`surnames:\[([^\]]+)\]`)
	addrToolMaleFirstPattern   = regexp.MustCompile(`male:\{first:\[([^\]]+)\]`)
	addrToolFemaleFirstPattern = regexp.MustCompile(`female:\{first:\[([^\]]+)\]`)

	addrToolCacheMu      sync.Mutex
	addrToolCachedLive   *addrToolCatalog
	addrToolCachedAt     time.Time
	addrToolFallbackOnce sync.Once
	addrToolFallback     *addrToolCatalog
)

func loadEmbeddedAddrToolCatalog() (*addrToolCatalog, error) {
	addrToolFallbackOnce.Do(func() {
		var parsed addrToolCatalog
		if json.Unmarshal(embeddedAddrToolCatalogJSON, &parsed) == nil && validAddrToolCatalog(&parsed) {
			addrToolFallback = &parsed
		}
	})
	if addrToolFallback == nil {
		return nil, onboardingFailure("address-source")
	}
	return addrToolFallback, nil
}

func validAddrToolCatalog(c *addrToolCatalog) bool {
	if c == nil || len(c.States) == 0 || len(c.Streets) == 0 {
		return false
	}
	for _, st := range c.States {
		if _, _, ok := normalizeUSState(st.Code); !ok || len(st.Cities) == 0 {
			return false
		}
		for _, city := range st.Cities {
			if strings.TrimSpace(city.Name) == "" || len(city.ZipCodes) == 0 || !usAreaCodePattern.MatchString(city.AreaCode) {
				return false
			}
		}
	}
	return true
}

func parseAddrToolChunkJS(js string) (*addrToolCatalog, error) {
	if idx := strings.Index(js, "9336:("); idx > 0 {
		js = js[:idx]
	}
	stateMatches := addrToolStateBlockPattern.FindAllStringSubmatch(js, -1)
	if len(stateMatches) == 0 {
		return nil, errors.New("addrtool: no US states found in chunk")
	}
	var catalog addrToolCatalog
	for _, m := range stateMatches {
		stCode, stName, rawCities := m[1], m[2], m[4]
		if _, _, ok := normalizeUSState(stCode); !ok {
			continue
		}
		cityMatches := addrToolCityItemPattern.FindAllStringSubmatch(rawCities, -1)
		var cities []addrToolCity
		for _, cm := range cityMatches {
			var zips []string
			for _, zm := range addrToolZipQuotedPattern.FindAllStringSubmatch(cm[2], -1) {
				zips = append(zips, zm[1])
			}
			if len(zips) > 0 && usAreaCodePattern.MatchString(cm[3]) {
				cities = append(cities, addrToolCity{Name: cm[1], ZipCodes: zips, AreaCode: cm[3]})
			}
		}
		if len(cities) > 0 {
			catalog.States = append(catalog.States, addrToolState{Code: stCode, Name: stName, Cities: cities})
		}
	}
	if p := strings.Index(js, ",d=["); p >= 0 {
		if end := strings.Index(js[p:], "]"); end > 0 {
			for _, sm := range addrToolQuotedItemPattern.FindAllStringSubmatch(js[p:p+end+1], -1) {
				if s := strings.TrimSpace(sm[1]); s != "" {
					catalog.Streets = append(catalog.Streets, s)
				}
			}
		}
	}
	for _, pat := range []*regexp.Regexp{addrToolMaleFirstPattern, addrToolFemaleFirstPattern} {
		if m := pat.FindStringSubmatch(js); len(m) == 2 {
			for _, q := range addrToolQuotedItemPattern.FindAllStringSubmatch(m[1], -1) {
				if v := strings.TrimSpace(q[1]); v != "" {
					catalog.FirstNames = append(catalog.FirstNames, v)
				}
			}
		}
	}
	if m := addrToolSurnamesPattern.FindStringSubmatch(js); len(m) == 2 {
		for _, q := range addrToolQuotedItemPattern.FindAllStringSubmatch(m[1], -1) {
			if v := strings.TrimSpace(q[1]); v != "" {
				catalog.LastNames = append(catalog.LastNames, v)
			}
		}
	}
	if !validAddrToolCatalog(&catalog) {
		return nil, errors.New("addrtool: incomplete US catalog in chunk")
	}
	return &catalog, nil
}

func fetchAddrToolCatalogFromURL(ctx context.Context, pageURL string, client *http.Client) (*addrToolCatalog, error) {
	baseURL, err := url.Parse(strings.TrimSpace(pageURL))
	if err != nil || baseURL.Scheme != "https" || baseURL.User != nil || baseURL.Hostname() == "" {
		return nil, onboardingFailure("address-source")
	}
	expectedHost := strings.ToLower(baseURL.Hostname())
	httpClient := &http.Client{Timeout: 12 * time.Second}
	if client != nil {
		copied := *client
		httpClient = &copied
	}
	httpClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 3 || req.URL.Scheme != "https" || !strings.EqualFold(req.URL.Hostname(), expectedHost) {
			return http.ErrUseLastResponse
		}
		return nil
	}

	getText := func(target string, maxBytes int64) (string, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			return "", err
		}
		req.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15")
		req.Header.Set("Accept", "text/html,application/javascript,*/*;q=0.8")
		resp, err := httpClient.Do(req)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return "", fmt.Errorf("addrtool HTTP %d", resp.StatusCode)
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
		if err != nil || int64(len(raw)) > maxBytes {
			return "", errors.New("addrtool response size invalid")
		}
		return string(raw), nil
	}

	htmlBody, err := getText(baseURL.String(), 1<<20)
	if err != nil {
		return nil, err
	}
	chunks := addrToolChunkScriptPattern.FindAllStringSubmatch(htmlBody, -1)
	seen := make(map[string]bool, len(chunks))
	for _, m := range chunks {
		rel := m[1]
		if seen[rel] || strings.Contains(rel, "polyfills") || strings.Contains(rel, "webpack") || strings.Contains(rel, "main-app") {
			continue
		}
		seen[rel] = true
		chunkURL := (&url.URL{Scheme: baseURL.Scheme, Host: baseURL.Host, Path: rel}).String()
		jsBody, err := getText(chunkURL, 2<<20)
		if err != nil || !strings.Contains(jsBody, "generateAddressInfo") || !strings.Contains(jsBody, "zipcodes:[") {
			continue
		}
		if catalog, err := parseAddrToolChunkJS(jsBody); err == nil {
			return catalog, nil
		}
	}
	return nil, errors.New("addrtool: US address chunk not found")
}

func cryptoRandIndex(n int) (int, error) {
	if n <= 0 {
		return 0, errors.New("invalid bound")
	}
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0, err
	}
	return int(v.Int64()), nil
}

func cryptoRandRange(min, max int) (int, error) {
	idx, err := cryptoRandIndex(max - min + 1)
	if err != nil {
		return 0, err
	}
	return min + idx, nil
}

func sampleAddrToolCatalog(c *addrToolCatalog, stateFilter string) (USStoreBillingAddress, error) {
	if !validAddrToolCatalog(c) {
		return USStoreBillingAddress{}, onboardingFailure("address-source")
	}
	candidates := c.States
	if trimmed := strings.TrimSpace(stateFilter); trimmed != "" {
		if code, _, ok := normalizeUSState(trimmed); ok {
			var filtered []addrToolState
			for _, st := range c.States {
				if strings.EqualFold(st.Code, code) {
					filtered = append(filtered, st)
				}
			}
			if len(filtered) > 0 {
				candidates = filtered
			}
		}
	}
	stIdx, err := cryptoRandIndex(len(candidates))
	if err != nil {
		return USStoreBillingAddress{}, onboardingFailure("address-rng")
	}
	state := candidates[stIdx]
	cityIdx, err := cryptoRandIndex(len(state.Cities))
	if err != nil {
		return USStoreBillingAddress{}, onboardingFailure("address-rng")
	}
	city := state.Cities[cityIdx]
	zipIdx, err := cryptoRandIndex(len(city.ZipCodes))
	if err != nil {
		return USStoreBillingAddress{}, onboardingFailure("address-rng")
	}
	streetIdx, err := cryptoRandIndex(len(c.Streets))
	if err != nil {
		return USStoreBillingAddress{}, onboardingFailure("address-rng")
	}
	houseNum, err := cryptoRandRange(100, 9999)
	if err != nil {
		return USStoreBillingAddress{}, onboardingFailure("address-rng")
	}
	exchange, err := cryptoRandRange(200, 999)
	if err != nil {
		return USStoreBillingAddress{}, onboardingFailure("address-rng")
	}
	lineNum, err := cryptoRandRange(1000, 9999)
	if err != nil {
		return USStoreBillingAddress{}, onboardingFailure("address-rng")
	}

	addr := USStoreBillingAddress{
		Street1:       fmt.Sprintf("%d %s", houseNum, c.Streets[streetIdx]),
		City:          city.Name,
		State:         state.Code,
		PostalCode:    city.ZipCodes[zipIdx],
		PhoneAreaCode: city.AreaCode,
		PhoneNumber:   fmt.Sprintf("%03d%04d", exchange, lineNum),
	}
	if len(c.FirstNames) > 0 {
		if i, err := cryptoRandIndex(len(c.FirstNames)); err == nil {
			addr.FirstName = c.FirstNames[i]
		}
	}
	if len(c.LastNames) > 0 {
		if i, err := cryptoRandIndex(len(c.LastNames)); err == nil {
			addr.LastName = c.LastNames[i]
		}
	}
	normalized, _, err := validateUSBillingAddress(addr)
	if err != nil {
		return USStoreBillingAddress{}, err
	}
	return normalized, nil
}

// GenerateAddrToolUSBillingAddress generates a unique, cryptographically
// randomized US billing address and phone number from the addrtool.com catalog.
func GenerateAddrToolUSBillingAddress(stateFilter string) (USStoreBillingAddress, error) {
	catalog, err := loadEmbeddedAddrToolCatalog()
	if err != nil {
		return USStoreBillingAddress{}, err
	}
	return sampleAddrToolCatalog(catalog, stateFilter)
}

// FetchAddrToolUSBillingAddress loads the live US address generator catalog
// from https://addrtool.com/zh-cn/us-address (caching the parsed catalog in
// memory for 6 hours, falling back to the embedded addrtool.com snapshot only
// if the site is temporarily unreachable) and generates a fresh per-account US
// billing address + phone number so separate accounts never share one address.
func FetchAddrToolUSBillingAddress(ctx context.Context) (USStoreBillingAddress, error) {
	addrToolCacheMu.Lock()
	cached := addrToolCachedLive
	fresh := cached != nil && time.Since(addrToolCachedAt) < 6*time.Hour
	addrToolCacheMu.Unlock()

	if fresh {
		return sampleAddrToolCatalog(cached, "")
	}

	fetchCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	live, err := fetchAddrToolCatalogFromURL(fetchCtx, AddrToolUSAddressURL, nil)
	if err == nil && live != nil {
		addrToolCacheMu.Lock()
		addrToolCachedLive = live
		addrToolCachedAt = time.Now()
		addrToolCacheMu.Unlock()
		return sampleAddrToolCatalog(live, "")
	}
	return GenerateAddrToolUSBillingAddress("")
}
