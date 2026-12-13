package icloud

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/html"
)

const storeOnboardingUserAgent = "AppStore/3.0 (Macintosh; OS X 15.4.1; 24E263)"

var (
	usZip5Pattern      = regexp.MustCompile(`^\d{5}(?:-\d{4})?$`)
	usZipInlinePattern = regexp.MustCompile(`\b(\d{5})(?:-\d{4})?\b`)
	usPhoneInSummary   = regexp.MustCompile(`\(\d{3}\)\s*\d{7}|\b\d{3}-\d{3}-\d{4}\b`)
	usAreaCodePattern  = regexp.MustCompile(`^\d{3}$`)
	usPhoneNumPattern  = regexp.MustCompile(`^\d{7}$`)
	storePodHostRegexp = regexp.MustCompile(`^p(\d{1,5})-buy\.itunes\.apple\.com$`)
)

var usStateNames = map[string]string{
	"AL": "Alabama", "AK": "Alaska", "AZ": "Arizona", "AR": "Arkansas",
	"CA": "California", "CO": "Colorado", "CT": "Connecticut", "DE": "Delaware",
	"FL": "Florida", "GA": "Georgia", "HI": "Hawaii", "ID": "Idaho",
	"IL": "Illinois", "IN": "Indiana", "IA": "Iowa", "KS": "Kansas",
	"KY": "Kentucky", "LA": "Louisiana", "ME": "Maine", "MD": "Maryland",
	"MA": "Massachusetts", "MI": "Michigan", "MN": "Minnesota", "MS": "Mississippi",
	"MO": "Missouri", "MT": "Montana", "NE": "Nebraska", "NV": "Nevada",
	"NH": "New Hampshire", "NJ": "New Jersey", "NM": "New Mexico", "NY": "New York",
	"NC": "North Carolina", "ND": "North Dakota", "OH": "Ohio", "OK": "Oklahoma",
	"OR": "Oregon", "PA": "Pennsylvania", "RI": "Rhode Island", "SC": "South Carolina",
	"SD": "South Dakota", "TN": "Tennessee", "TX": "Texas", "UT": "Utah",
	"VT": "Vermont", "VA": "Virginia", "WA": "Washington", "WV": "West Virginia",
	"WI": "Wisconsin", "WY": "Wyoming", "DC": "District of Columbia",
}

// USStoreBillingAddress defines the US billing address submitted during
// iTunes Store / App Store payment-type None onboarding.
type USStoreBillingAddress struct {
	FirstName     string `json:"first_name,omitempty"`
	LastName      string `json:"last_name,omitempty"`
	Street1       string `json:"street1"`
	Street2       string `json:"street2,omitempty"`
	City          string `json:"city"`
	State         string `json:"state"`
	PostalCode    string `json:"postal_code"`
	PhoneAreaCode string `json:"phone_area_code"`
	PhoneNumber   string `json:"phone_number"`
}

// DefaultUSStoreBillingAddress returns a freshly generated, non-shared US
// billing address and phone number from https://addrtool.com/zh-cn/us-address.
func DefaultUSStoreBillingAddress() USStoreBillingAddress {
	if addr, err := GenerateAddrToolUSBillingAddress(""); err == nil {
		return addr
	}
	return USStoreBillingAddress{
		Street1:       "742 Evergreen Terrace",
		City:          "Portland",
		State:         "OR",
		PostalCode:    "97201",
		PhoneAreaCode: "503",
		PhoneNumber:   "5550199",
	}
}

// StoreOnboardingInfo is a redacted, value-safe summary of the US iTunes Store
// onboarding state. It never contains tokens, DSIDs, cookies, or raw HTML.
type StoreOnboardingInfo struct {
	Ready         bool   `json:"ready"`
	State         string `json:"state"`
	CountryRegion string `json:"country_region,omitempty"`
	PaymentType   string `json:"payment_type,omitempty"`
	BillingState  string `json:"billing_state,omitempty"`
	PostalCode    string `json:"postal_code,omitempty"`
}

func onboardingFailure(stage string) error {
	return &StorageError{Stage: "itunes-onboard-" + stage}
}

func normalizeUSState(raw string) (code, fullName string, ok bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", "", false
	}
	upper := strings.ToUpper(trimmed)
	if name, exists := usStateNames[upper]; exists {
		return upper, name, true
	}
	for k, v := range usStateNames {
		if strings.EqualFold(v, trimmed) {
			return k, v, true
		}
	}
	return "", "", false
}

func validateUSBillingAddress(addr USStoreBillingAddress) (USStoreBillingAddress, string, error) {
	addr.FirstName = strings.TrimSpace(addr.FirstName)
	addr.LastName = strings.TrimSpace(addr.LastName)
	addr.Street1 = strings.TrimSpace(addr.Street1)
	addr.Street2 = strings.TrimSpace(addr.Street2)
	addr.City = strings.TrimSpace(addr.City)
	addr.PostalCode = strings.TrimSpace(addr.PostalCode)
	addr.PhoneAreaCode = strings.TrimSpace(addr.PhoneAreaCode)
	addr.PhoneNumber = strings.TrimSpace(addr.PhoneNumber)

	if addr.Street1 == "" || len(addr.Street1) > 128 || addr.City == "" || len(addr.City) > 64 || len(addr.Street2) > 128 || len(addr.FirstName) > 64 || len(addr.LastName) > 64 {
		return USStoreBillingAddress{}, "", onboardingFailure("address-input")
	}
	stateCode, stateName, ok := normalizeUSState(addr.State)
	if !ok {
		return USStoreBillingAddress{}, "", onboardingFailure("address-state")
	}
	addr.State = stateCode
	if !usZip5Pattern.MatchString(addr.PostalCode) {
		return USStoreBillingAddress{}, "", onboardingFailure("address-zip")
	}
	if !usAreaCodePattern.MatchString(addr.PhoneAreaCode) || !usPhoneNumPattern.MatchString(addr.PhoneNumber) {
		return USStoreBillingAddress{}, "", onboardingFailure("address-phone")
	}
	return addr, stateName, nil
}

func validStoreOnboardingURL(u *url.URL) bool {
	if u == nil || u.Scheme != "https" || u.User != nil || u.Fragment != "" || (u.Port() != "" && u.Port() != "443") {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if host != "buy.itunes.apple.com" && !storePodHostRegexp.MatchString(host) {
		return false
	}
	return strings.HasPrefix(u.Path, "/WebObjects/MZFinance.woa/wa/") || strings.HasPrefix(u.Path, "/WebObjects/MZFinance.woa/wo/")
}

func (s *StoreCommerceSession) pinPodCookie(u *url.URL) {
	if s == nil || s.client == nil || s.client.Jar == nil || u == nil {
		return
	}
	if m := storePodHostRegexp.FindStringSubmatch(strings.ToLower(u.Hostname())); m != nil {
		hostURL, err := url.Parse("https://" + strings.ToLower(u.Hostname()) + "/")
		if err == nil {
			s.client.Jar.SetCookies(hostURL, []*http.Cookie{{Name: "itspod", Value: m[1], Path: "/"}})
		}
	}
}

func (s *StoreCommerceSession) onboardingRequest(ctx context.Context, method, endpoint, referer string, body []byte) ([]byte, *url.URL, error) {
	if s == nil || s.identity == nil || s.client == nil || !s.MatchesAccount(s.identity.DSID) || s.identity.GUID == "" {
		return nil, nil, onboardingFailure("session")
	}
	currentURL, err := url.Parse(endpoint)
	if err != nil || !validStoreOnboardingURL(currentURL) {
		return nil, nil, onboardingFailure("endpoint")
	}
	client := *s.client
	client.Timeout = 30 * time.Second
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	for redirects := 0; ; redirects++ {
		s.pinPodCookie(currentURL)
		var reqBody io.Reader
		if method == http.MethodPost && len(body) > 0 {
			reqBody = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, currentURL.String(), reqBody)
		if err != nil {
			return nil, nil, onboardingFailure("request")
		}
		s.identity.setHeaders(req)
		req.Header.Set("User-Agent", storeOnboardingUserAgent)
		req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
		if referer != "" {
			req.Header.Set("Referer", referer)
		}
		if method == http.MethodPost {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, nil, onboardingFailure("transport")
		}
		data, readErr := io.ReadAll(io.LimitReader(resp.Body, maxStoreBagBytes+1))
		resp.Body.Close()
		if readErr != nil || len(data) > maxStoreBagBytes {
			return nil, nil, &StorageError{Stage: "itunes-onboard-response", HTTPStatus: resp.StatusCode}
		}
		s.pinPodCookie(currentURL)
		if resp.StatusCode >= 300 && resp.StatusCode < 400 && resp.Header.Get("Location") != "" {
			if method != http.MethodGet || redirects >= 4 || (resp.StatusCode != http.StatusMovedPermanently && resp.StatusCode != http.StatusFound && resp.StatusCode != http.StatusTemporaryRedirect && resp.StatusCode != http.StatusPermanentRedirect) {
				return nil, nil, &StorageError{Stage: "itunes-onboard-redirect", HTTPStatus: resp.StatusCode}
			}
			nextURL, err := currentURL.Parse(resp.Header.Get("Location"))
			if err != nil || !validStoreOnboardingURL(nextURL) {
				return nil, nil, &StorageError{Stage: "itunes-onboard-redirect", HTTPStatus: resp.StatusCode}
			}
			referer = currentURL.String()
			currentURL = nextURL
			continue
		}
		if resp.StatusCode != http.StatusOK {
			return nil, nil, &StorageError{Stage: "itunes-onboard-response", HTTPStatus: resp.StatusCode}
		}
		return data, currentURL, nil
	}
}

// CheckUSStoreOnboarding reads the account's MZFinance accountSummary page
// without mutating any billing information and reports whether US iTunes Store
// onboarding is already complete.
func (s *StoreCommerceSession) CheckUSStoreOnboarding(ctx context.Context) (*StoreOnboardingInfo, error) {
	if s == nil || s.identity == nil || s.client == nil || !s.MatchesAccount(s.identity.DSID) || s.identity.GUID == "" {
		return nil, onboardingFailure("session")
	}
	host := "buy.itunes.apple.com"
	if s.identity.Pod != "" {
		if _, err := strconv.ParseUint(s.identity.Pod, 10, 16); err != nil {
			return nil, onboardingFailure("pod")
		}
		host = "p" + s.identity.Pod + "-buy.itunes.apple.com"
	}
	summaryEndpoint := "https://" + host + "/WebObjects/MZFinance.woa/wa/accountSummary?guid=" + url.QueryEscape(s.identity.GUID)
	summaryHTML, finalURL, err := s.onboardingRequest(ctx, http.MethodGet, summaryEndpoint, "", nil)
	if err != nil {
		return nil, err
	}
	if finalURL != nil && strings.Contains(strings.ToLower(finalURL.Path), "signupwizard") {
		return &StoreOnboardingInfo{Ready: false, State: "missing"}, nil
	}
	return parseUSAccountSummaryStatus(summaryHTML, s.frameworkEmail)
}

func parseUSAccountSummaryStatus(data []byte, expectedEmail string) (*StoreOnboardingInfo, error) {
	doc, err := html.Parse(bytes.NewReader(data))
	if err != nil {
		return nil, onboardingFailure("summary-page")
	}
	text := onboardingNodeText(doc)
	lower := strings.ToLower(text)
	if strings.Contains(lower, "welcome to the app store") || strings.Contains(lower, "not yet been used with the itunes store") {
		return &StoreOnboardingInfo{Ready: false, State: "missing"}, nil
	}
	if !strings.Contains(lower, "account settings") && !strings.Contains(text, "账户设置") && !strings.Contains(text, "帳號設定") {
		return &StoreOnboardingInfo{Ready: false, State: "missing"}, nil
	}
	if expectedEmail != "" {
		emails := regexp.MustCompile(`[A-Za-z0-9.!#$%&'*+/=?^_`+"`"+`{|}~-]+@[A-Za-z0-9.-]+`).FindAllString(text, -1)
		matched := false
		for _, candidate := range emails {
			cleaned := strings.TrimRight(candidate, ".")
			if strings.EqualFold(cleaned, expectedEmail) {
				matched = true
			} else if !strings.HasSuffix(strings.ToLower(cleaned), "@apple.com") {
				return nil, onboardingFailure("summary-account-mismatch")
			}
		}
		if !matched {
			return nil, onboardingFailure("summary-account-binding")
		}
	}
	info := &StoreOnboardingInfo{State: "missing", CountryRegion: summaryCountry(text)}
	if strings.Contains(lower, "no credit card on file") || strings.Contains(lower, "payment type: none") {
		info.PaymentType = "None"
	} else if strings.Contains(lower, "payment type:") {
		info.PaymentType = "OnFile"
	}
	if m := usZipInlinePattern.FindStringSubmatch(text); len(m) == 2 {
		info.PostalCode = m[1]
	}
	hasPhone := usPhoneInSummary.MatchString(text)
	if info.CountryRegion == "United States" && info.PaymentType != "" && info.PostalCode != "" && hasPhone {
		info.Ready = true
		info.State = "completed"
	}
	return info, nil
}

// OnboardUSStore configures the account's US iTunes Store / App Store payment
// type (None) and US billing address via MZFinance editAddress, then verifies
// persistence through an authoritative accountSummary readback.
func (s *StoreCommerceSession) OnboardUSStore(ctx context.Context, addr USStoreBillingAddress) (*StoreOnboardingInfo, error) {
	if s == nil || s.identity == nil || s.client == nil || !s.MatchesAccount(s.identity.DSID) || s.identity.GUID == "" {
		return nil, onboardingFailure("session")
	}
	normalizedAddr, stateName, err := validateUSBillingAddress(addr)
	if err != nil {
		return nil, err
	}
	host := "buy.itunes.apple.com"
	if s.identity.Pod != "" {
		if _, err := strconv.ParseUint(s.identity.Pod, 10, 16); err != nil {
			return nil, onboardingFailure("pod")
		}
		host = "p" + s.identity.Pod + "-buy.itunes.apple.com"
	}
	editEndpoint := "https://" + host + "/WebObjects/MZFinance.woa/wa/editAddress?guid=" + url.QueryEscape(s.identity.GUID)
	editHTML, editFinalURL, err := s.onboardingRequest(ctx, http.MethodGet, editEndpoint, "", nil)
	if err != nil {
		return nil, err
	}
	actionPath, formValues, err := parseUSBillingForm(editHTML, normalizedAddr, stateName)
	if err != nil {
		return nil, err
	}
	postURL, err := editFinalURL.Parse(actionPath)
	if err != nil || !validStoreOnboardingURL(postURL) || postURL.RawQuery != "" {
		return nil, onboardingFailure("form-action")
	}
	postHTML, postFinalURL, err := s.onboardingRequest(ctx, http.MethodPost, postURL.String(), editFinalURL.String(), []byte(formValues.Encode()))
	if err != nil {
		return nil, err
	}
	if !isUSBillingSubmitSuccess(postHTML) {
		return nil, onboardingFailure("submit-rejected")
	}
	activeHost := postFinalURL.Hostname()
	if activeHost == "" {
		activeHost = editFinalURL.Hostname()
	}
	summaryEndpoint := "https://" + activeHost + "/WebObjects/MZFinance.woa/wa/accountSummary?guid=" + url.QueryEscape(s.identity.GUID)
	summaryHTML, _, err := s.onboardingRequest(ctx, http.MethodGet, summaryEndpoint, postFinalURL.String(), nil)
	if err != nil {
		return nil, err
	}
	if err := verifyUSAccountSummary(summaryHTML, s.frameworkEmail, normalizedAddr, stateName); err != nil {
		return nil, err
	}
	return &StoreOnboardingInfo{
		Ready:         true,
		State:         "completed",
		CountryRegion: "United States",
		PaymentType:   "None",
		BillingState:  normalizedAddr.State,
		PostalCode:    normalizedAddr.PostalCode[:5],
	}, nil
}

func parseUSBillingForm(data []byte, addr USStoreBillingAddress, stateName string) (string, url.Values, error) {
	doc, err := html.Parse(bytes.NewReader(data))
	if err != nil {
		return "", nil, onboardingFailure("page")
	}
	var forms []*html.Node
	var findForms func(*html.Node, *html.Node)
	findForms = func(n, curForm *html.Node) {
		if n.Type == html.ElementNode && n.Data == "form" {
			curForm = n
		}
		if n.Type == html.ElementNode && n.Data == "input" && curForm != nil {
			for _, a := range n.Attr {
				if a.Key == "id" && a.Val == "street1" {
					forms = append(forms, curForm)
					break
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			findForms(c, curForm)
		}
	}
	findForms(doc, nil)
	if len(forms) != 1 {
		return "", nil, onboardingFailure("form")
	}
	form := forms[0]
	var action, method string
	for _, a := range form.Attr {
		switch strings.ToLower(a.Key) {
		case "action":
			action = strings.TrimSpace(a.Val)
		case "method":
			method = strings.ToUpper(strings.TrimSpace(a.Val))
		}
	}
	if action == "" || (method != "" && method != http.MethodPost) {
		return "", nil, onboardingFailure("form-action")
	}

	vals := url.Values{}
	seenRequired := map[string]bool{}
	hasNonePayment := false
	hasSubmit := false

	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode {
			attrs := map[string]string{}
			for _, a := range n.Attr {
				attrs[strings.ToLower(a.Key)] = a.Val
			}
			switch n.Data {
			case "input":
				name := strings.TrimSpace(attrs["name"])
				id := strings.TrimSpace(attrs["id"])
				typ := strings.ToLower(strings.TrimSpace(attrs["type"]))
				val := attrs["value"]
				if id == "cc_none" || (name == "card-type-id" && val == "0") {
					hasNonePayment = true
				}
				if name == "" {
					break
				}
				switch typ {
				case "submit", "button":
					if !hasSubmit && (strings.EqualFold(val, "Done") || strings.EqualFold(val, "Continue")) {
						vals.Set(name, val)
						hasSubmit = true
					}
				case "checkbox", "radio":
					if _, ok := attrs["checked"]; ok {
						vals.Set(name, val)
					}
				default:
					switch id {
					case "firstName":
						seenRequired["firstName"] = true
						if addr.FirstName != "" {
							val = addr.FirstName
						} else if strings.TrimSpace(val) == "" {
							val = "Apple"
						}
					case "lastName":
						seenRequired["lastName"] = true
						if addr.LastName != "" {
							val = addr.LastName
						} else if strings.TrimSpace(val) == "" {
							val = "User"
						}
					case "street1":
						seenRequired["street1"] = true
						val = addr.Street1
					case "street2":
						val = addr.Street2
					case "city":
						seenRequired["city"] = true
						val = addr.City
					case "postalcode":
						seenRequired["postalcode"] = true
						val = addr.PostalCode
					case "phone1AreaCode":
						seenRequired["phone1AreaCode"] = true
						val = addr.PhoneAreaCode
					case "phone1Number":
						seenRequired["phone1Number"] = true
						val = addr.PhoneNumber
					case "card_type_id":
						val = "0"
						hasNonePayment = true
					}
					if name == "credit-card-type" {
						val = ""
					}
					vals.Set(name, val)
				}
			case "select":
				name := strings.TrimSpace(attrs["name"])
				id := strings.TrimSpace(attrs["id"])
				if name == "" {
					break
				}
				selectedVal := ""
				matchedStateVal := ""
				for c := n.FirstChild; c != nil; c = c.NextSibling {
					if c.Type == html.ElementNode && c.Data == "option" {
						oattrs := map[string]string{}
						for _, a := range c.Attr {
							oattrs[strings.ToLower(a.Key)] = a.Val
						}
						label := strings.TrimSpace(onboardingNodeText(c))
						if _, ok := oattrs["selected"]; ok {
							selectedVal = oattrs["value"]
						}
						if id == "state" && (strings.EqualFold(label, stateName) || strings.EqualFold(label, addr.State) || strings.EqualFold(oattrs["value"], addr.State)) {
							matchedStateVal = oattrs["value"]
						}
					}
				}
				if id == "state" {
					if matchedStateVal != "" && matchedStateVal != "WONoSelectionString" {
						seenRequired["state"] = true
						vals.Set(name, matchedStateVal)
					}
				} else if selectedVal != "" {
					vals.Set(name, selectedVal)
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(form)

	for _, reqField := range []string{"firstName", "lastName", "street1", "city", "state", "postalcode", "phone1AreaCode", "phone1Number"} {
		if !seenRequired[reqField] {
			return "", nil, onboardingFailure("form-controls")
		}
	}
	if !hasNonePayment || !hasSubmit {
		return "", nil, onboardingFailure("form-controls")
	}
	return action, vals, nil
}

func isUSBillingSubmitSuccess(data []byte) bool {
	s := string(data)
	if strings.Contains(s, `id="MXPerformGoBack"`) || strings.Contains(s, `<string>GoBack</string>`) {
		return true
	}
	// Some desktop flows render Account Settings directly on success.
	return strings.Contains(s, "Account Settings") && strings.Contains(s, "No credit card on file.") && !strings.Contains(s, `id="street1"`)
}

func verifyUSAccountSummary(data []byte, expectedEmail string, addr USStoreBillingAddress, stateName string) error {
	doc, err := html.Parse(bytes.NewReader(data))
	if err != nil {
		return onboardingFailure("summary-page")
	}
	text := onboardingNodeText(doc)
	if expectedEmail != "" {
		emails := regexp.MustCompile(`[A-Za-z0-9.!#$%&'*+/=?^_`+"`"+`{|}~-]+@[A-Za-z0-9.-]+`).FindAllString(text, -1)
		matched := false
		for _, candidate := range emails {
			cleaned := strings.TrimRight(candidate, ".")
			if strings.EqualFold(cleaned, expectedEmail) {
				matched = true
			} else if !strings.HasSuffix(strings.ToLower(cleaned), "@apple.com") {
				return onboardingFailure("summary-account-mismatch")
			}
		}
		if !matched {
			return onboardingFailure("summary-account-binding")
		}
	}
	lower := strings.ToLower(text)
	if summaryCountry(text) != "United States" {
		return onboardingFailure("summary-country")
	}
	if !strings.Contains(lower, "no credit card on file") && !strings.Contains(lower, "payment type: none") {
		return onboardingFailure("summary-payment")
	}
	zip5 := addr.PostalCode[:5]
	if !strings.Contains(lower, strings.ToLower(addr.Street1)) ||
		!strings.Contains(lower, strings.ToLower(addr.City)) ||
		!strings.Contains(lower, strings.ToLower(zip5)) ||
		(!strings.Contains(text, addr.State) && !strings.Contains(lower, strings.ToLower(stateName))) {
		return onboardingFailure("summary-address")
	}
	return nil
}

func onboardingNodeText(n *html.Node) string {
	var b strings.Builder
	var walk func(*html.Node)
	walk = func(cur *html.Node) {
		if cur.Type == html.TextNode {
			b.WriteString(cur.Data)
			b.WriteByte(' ')
		}
		for c := cur.FirstChild; c != nil; c = c.NextSibling {
			if c.Data != "script" && c.Data != "style" {
				walk(c)
			}
		}
	}
	walk(n)
	return strings.Join(strings.Fields(b.String()), " ")
}
