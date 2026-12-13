package icloud

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

const onboardingEditAddressFixture = `<!DOCTYPE html>
<html>
<head><title>Edit Payment Information</title></head>
<body>
<form id="account" name="f_4_1_1_1_3_0_5_1_1_7_3" method="post" action="/WebObjects/MZFinance.woa/wo/2.4.1.1.1.3.0.5.1.1.7.3">
  <input name="credit-card-type" type="hidden" value="Visa">
  <input id="cc_none" name="None" type="submit" value="None">
  <input id="card_type_id" name="card-type-id" type="hidden" value="0">
  <input id="firstName" name="field.firstName" type="text" value="Banx">
  <input id="lastName" name="field.lastName" type="text" value="Yzxz">
  <input id="street1" name="field.street1" type="text" value="">
  <input id="street2" name="field.street2" type="text" value="">
  <input id="city" name="field.city" type="text" value="">
  <select id="state" name="state">
    <option value="WONoSelectionString">State</option>
    <option value="4">California</option>
    <option value="42">Texas</option>
  </select>
  <input id="postalcode" name="field.postalcode" type="text" value="">
  <input id="phone1AreaCode" name="field.phoneArea" type="tel" value="">
  <input id="phone1Number" name="field.phoneNumber" type="tel" value="">
  <input name="btn.cancel" type="submit" value="Cancel">
  <input name="btn.done" type="submit" value="Done">
</form>
</body>
</html>`

const onboardingGoBackFixture = `<!DOCTYPE html>
<html>
<body id="MXPerformGoBack" class="usa en null">
<script type="text/plist" id="protocol">
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>action</key><dict><key>kind</key><string>GoBack</string></dict></dict></plist>
</script>
</body>
</html>`

const onboardingSummaryFixture = `<!DOCTYPE html>
<html>
<head><title>Account Settings</title></head>
<body>
  <h1>Account Settings</h1>
  <div>Apple Account: owner@example.test</div>
  <div>Payment Type: No credit card on file.</div>
  <div>Billing Address: Banx Yzxz 1818 Harvey Mitchell Pkwy S College Station TX 77845-4297 (979) 8451234</div>
  <div>Country/Region: United States</div>
</body>
</html>`

func fixtureUSBillingAddress() USStoreBillingAddress {
	return USStoreBillingAddress{
		Street1:       "1818 Harvey Mitchell Pkwy S",
		City:          "College Station",
		State:         "TX",
		PostalCode:    "77845",
		PhoneAreaCode: "979",
		PhoneNumber:   "8451234",
	}
}

func TestOnboardUSStoreEndToEndAndPodPinning(t *testing.T) {
	jar := mustCookieJar()
	appleRoot, _ := url.Parse("https://auth.itunes.apple.com/")
	jar.SetCookies(appleRoot, []*http.Cookie{{Name: "itspod", Value: "51", Domain: ".apple.com", Path: "/"}})

	s := &StoreCommerceSession{
		identity:          &storeSession{DSID: "test-dsid", PasswordToken: "private-token", StoreFront: "143441-1,34", Pod: "51", GUID: "C8154EC4C75A"},
		frameworkEmail:    "owner@example.test",
		commerceUserAgent: "fixture",
		client:            &http.Client{Jar: jar},
	}

	step := 0
	s.client.Transport = testStoreTransport(func(r *http.Request) (*http.Response, error) {
		step++
		if r.Header.Get("X-Token") != "private-token" || r.Header.Get("X-Dsid") != "test-dsid" || r.Header.Get("User-Agent") != storeOnboardingUserAgent {
			t.Fatalf("step %d: missing store headers", step)
		}
		switch step {
		case 1:
			if r.Method != http.MethodGet || r.URL.String() != "https://p51-buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/editAddress?guid=C8154EC4C75A" {
				t.Fatalf("unexpected step 1 URL: %s", r.URL.String())
			}
			return &http.Response{
				StatusCode: http.StatusFound,
				Header:     http.Header{"Location": {"https://p55-buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/editAddress?guid=C8154EC4C75A"}},
				Body:       io.NopCloser(strings.NewReader("")),
				Request:    r,
			}, nil
		case 2:
			if r.Method != http.MethodGet || r.URL.Host != "p55-buy.itunes.apple.com" {
				t.Fatalf("unexpected step 2 request: %s %s", r.Method, r.URL.String())
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Set-Cookie": {"wosid=test-wo-session; Path=/; Secure"}},
				Body:       io.NopCloser(strings.NewReader(onboardingEditAddressFixture)),
				Request:    r,
			}, nil
		case 3:
			if r.Method != http.MethodPost || r.URL.String() != "https://p55-buy.itunes.apple.com/WebObjects/MZFinance.woa/wo/2.4.1.1.1.3.0.5.1.1.7.3" {
				t.Fatalf("unexpected step 3 POST: %s %s", r.Method, r.URL.String())
			}
			if r.Header.Get("Referer") != "https://p55-buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/editAddress?guid=C8154EC4C75A" {
				t.Fatalf("missing referer: %s", r.Header.Get("Referer"))
			}
			podSticky := false
			for _, c := range r.Cookies() {
				if c.Name == "itspod" && c.Value == "55" {
					podSticky = true
				}
			}
			if !podSticky {
				t.Fatal("host-pinned itspod=55 cookie not present on WebObjects POST")
			}
			body, _ := io.ReadAll(r.Body)
			vals, err := url.ParseQuery(string(body))
			if err != nil {
				t.Fatal(err)
			}
			if vals.Get("card-type-id") != "0" || vals.Get("credit-card-type") != "" ||
				vals.Get("field.street1") != "1818 Harvey Mitchell Pkwy S" ||
				vals.Get("field.city") != "College Station" ||
				vals.Get("state") != "42" ||
				vals.Get("field.postalcode") != "77845" ||
				vals.Get("field.phoneArea") != "979" ||
				vals.Get("field.phoneNumber") != "8451234" ||
				vals.Get("btn.done") != "Done" ||
				vals.Get("btn.cancel") != "" {
				t.Fatalf("unexpected form values: %v", vals)
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{},
				Body:       io.NopCloser(strings.NewReader(onboardingGoBackFixture)),
				Request:    r,
			}, nil
		case 4:
			if r.Method != http.MethodGet || r.URL.String() != "https://p55-buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/accountSummary?guid=C8154EC4C75A" {
				t.Fatalf("unexpected step 4 summary GET: %s", r.URL.String())
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{},
				Body:       io.NopCloser(strings.NewReader(onboardingSummaryFixture)),
				Request:    r,
			}, nil
		default:
			t.Fatalf("unexpected extra request %d", step)
			return nil, nil
		}
	})

	addr := fixtureUSBillingAddress()
	addr.State = "Texas"
	info, err := s.OnboardUSStore(context.Background(), addr)
	if err != nil {
		t.Fatalf("OnboardUSStore failed: %v", err)
	}
	if !info.Ready || info.State != "completed" || info.CountryRegion != "United States" || info.PaymentType != "None" || info.BillingState != "TX" || info.PostalCode != "77845" || step != 4 {
		t.Fatalf("unexpected onboarding info: %+v (steps=%d)", info, step)
	}
	raw, _ := json.Marshal(info)
	for _, secret := range []string{"private-token", "test-dsid", "owner@example.test", "C8154EC4C75A"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("sensitive value %q leaked in StoreOnboardingInfo", secret)
		}
	}
}

func TestOnboardUSStoreValidationAndSecurityGuards(t *testing.T) {
	base := fixtureUSBillingAddress()
	for _, invalid := range []USStoreBillingAddress{
		func() USStoreBillingAddress { a := base; a.Street1 = ""; return a }(),
		func() USStoreBillingAddress { a := base; a.City = ""; return a }(),
		func() USStoreBillingAddress { a := base; a.State = "ZZ"; return a }(),
		func() USStoreBillingAddress { a := base; a.PostalCode = "7784"; return a }(),
		func() USStoreBillingAddress { a := base; a.PhoneAreaCode = "97"; return a }(),
		func() USStoreBillingAddress { a := base; a.PhoneNumber = "123456"; return a }(),
	} {
		if _, _, err := validateUSBillingAddress(invalid); err == nil {
			t.Fatalf("invalid address accepted: %+v", invalid)
		}
	}

	for _, badSummary := range []string{
		strings.ReplaceAll(onboardingSummaryFixture, "owner@example.test", "other@example.test"),
		strings.ReplaceAll(onboardingSummaryFixture, "United States", "China mainland"),
		strings.ReplaceAll(onboardingSummaryFixture, "No credit card on file.", "Visa .... 1234"),
		strings.ReplaceAll(onboardingSummaryFixture, "1818 Harvey Mitchell Pkwy S", "999 Other St"),
	} {
		if err := verifyUSAccountSummary([]byte(badSummary), "owner@example.test", base, "Texas"); err == nil {
			t.Fatal("unverified account summary accepted")
		}
	}
}

func TestCheckUSStoreOnboardingStatus(t *testing.T) {
	readyInfo, err := parseUSAccountSummaryStatus([]byte(onboardingSummaryFixture), "owner@example.test")
	if err != nil || !readyInfo.Ready || readyInfo.State != "completed" || readyInfo.CountryRegion != "United States" || readyInfo.PaymentType != "None" || readyInfo.PostalCode != "77845" {
		t.Fatalf("expected ready summary, got %+v err=%v", readyInfo, err)
	}
	missingPhone := strings.ReplaceAll(onboardingSummaryFixture, " (979) 8451234", "")
	missingInfo, err := parseUSAccountSummaryStatus([]byte(missingPhone), "owner@example.test")
	if err != nil || missingInfo.Ready || missingInfo.State != "missing" {
		t.Fatalf("expected missing when billing phone absent, got %+v err=%v", missingInfo, err)
	}
	wizardHTML := `<html><body><h1>Welcome to the App Store</h1></body></html>`
	wizardInfo, err := parseUSAccountSummaryStatus([]byte(wizardHTML), "owner@example.test")
	if err != nil || wizardInfo.Ready || wizardInfo.State != "missing" {
		t.Fatalf("expected missing on signupWizard page, got %+v err=%v", wizardInfo, err)
	}
}

func TestStoreRegionFromAccountSummary(t *testing.T) {
	for _, tt := range []struct{ row, code string }{
		{"Country/Region: Germany <a>Edit</a>", "DE"},
		{"Country or Region: United Kingdom", "GB"},
		{"<table><tr><th>Country/Region</th><td>United States</td></tr></table>", "US"},
		{"国家或地区：中国大陆", "CN"},
		{"Country/Region: Japan", "JP"},
		{"Country/Region: Hong Kong", "HK"},
		{"Billing Address: United States", ""},
		{"Country/Region: Unknown <a>Change to United States</a>", ""},
		{"Country/Region: Germany Country/Region: United States", ""},
		{"<script>Country/Region: United States</script>", ""},
	} {
		t.Run(tt.row, func(t *testing.T) {
			summary := "<h1>Account Settings</h1> owner@example.test <div>" + tt.row + "</div><footer>United States</footer>"
			info, err := parseUSAccountSummaryStatus([]byte(summary), "owner@example.test")
			if err != nil || StoreRegionCode(info.CountryRegion) != tt.code || info.Ready {
				t.Fatalf("expected region %q without complete billing, got %+v, %v", tt.code, info, err)
			}
		})
	}
}
