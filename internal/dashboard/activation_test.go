package dashboard

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	appleservices "github.com/Laky-64/appleservices"
)

func TestParseActivationPlanReturnsOnlySafeTermsMetadata(t *testing.T) {
	output := []byte("diagnostic\n" + `{"terms-plan":true,"region":"US","icloud-version":"630101","media-version":"290571"}` + "\n")
	plan, err := parseActivationPlan(output)
	if err != nil {
		t.Fatal(err)
	}
	if !plan.Required || activationTuple(plan) != "US:630101:290571" || plan.ICloudTermsURL == "" || plan.MediaTermsURL == "" {
		t.Fatalf("unexpected activation plan: %#v", plan)
	}
}

func TestVerifiedGSACheckpointRequiresAccountBoundPET(t *testing.T) {
	dir := t.TempDir()
	session := appleservices.Session{AppleID: "owner@example.test", DSID: "123", Tokens: map[string]string{"com.apple.gs.idms.pet": "private"}}
	data, _ := json.Marshal(session)
	if err := os.WriteFile(filepath.Join(dir, "session.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	if !verifiedGSACheckpointReady(dir, "OWNER@example.test") {
		t.Fatal("valid account-bound GSA checkpoint was rejected")
	}
	if verifiedGSACheckpointReady(dir, "other@example.test") {
		t.Fatal("GSA checkpoint crossed account binding")
	}
	session.Tokens = nil
	data, _ = json.Marshal(session)
	if err := os.WriteFile(filepath.Join(dir, "session.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	if verifiedGSACheckpointReady(dir, session.AppleID) {
		t.Fatal("checkpoint without PET was accepted")
	}
}

func TestFilteredActivationEnvSetsRunAsInvokerAndStripsSecrets(t *testing.T) {
	t.Setenv("APPLESERVICES_PASSWORD", "secret")
	t.Setenv("HTTP_PROXY", "http://proxy.invalid")
	t.Setenv("__COMPAT_LAYER", "RequireAdministrator")
	t.Setenv("PYTHONUTF8", "0")
	env := filteredActivationEnv("owner@example.test")
	if !slices.Contains(env, "__COMPAT_LAYER=RunAsInvoker") {
		t.Fatal("activation env did not set __COMPAT_LAYER=RunAsInvoker")
	}
	if !slices.Contains(env, "PYTHONUTF8=1") {
		t.Fatal("activation env did not set PYTHONUTF8=1")
	}
	if !slices.Contains(env, "APPLESERVICES_APPLEID=owner@example.test") || !slices.Contains(env, "APPLESERVICES_DELEGATE_PATH=v2") || !slices.Contains(env, "NO_PROXY=*") {
		t.Fatal("activation env missing required settings")
	}
	for _, entry := range env {
		if entry == "APPLESERVICES_PASSWORD=secret" || entry == "HTTP_PROXY=http://proxy.invalid" || entry == "__COMPAT_LAYER=RequireAdministrator" || entry == "PYTHONUTF8=0" {
			t.Fatalf("unexpected inherited env entry: %s", entry)
		}
	}
}

func TestShouldAutoActivateICloudRequiresDelegateRefusalAndUnactivatedPET(t *testing.T) {
	dir := t.TempDir()
	account := &Account{ID: "06-account", AppleID: "owner@example.test", Dir: dir}
	diag := filepath.Join(dir, "daemon.err.log")
	if err := os.WriteFile(diag, []byte("starting...\ntrusted-device: appleservices: iCloud login: icloud: mobileme delegate refused status=1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if shouldAutoActivateICloud(diag, account) {
		t.Fatal("auto-activation allowed without verified GSA PET")
	}
	session := appleservices.Session{AppleID: account.AppleID, DSID: "123", Tokens: map[string]string{"com.apple.gs.idms.pet": "private"}}
	data, _ := json.Marshal(session)
	if err := os.WriteFile(filepath.Join(dir, "session.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	if !shouldAutoActivateICloud(diag, account) {
		t.Fatal("expected auto-activation for unactivated account with verified PET and mobileme delegate refusal")
	}
	if shouldAutoActivateICloud(diag, &Account{ID: "06-account", AppleID: "other@example.test", Dir: dir}) {
		t.Fatal("auto-activation crossed account binding")
	}
	if err := os.WriteFile(diag, []byte("trusted-device: gsa: ec=-22406 Enter the correct password\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if shouldAutoActivateICloud(diag, account) {
		t.Fatal("auto-activation triggered on non-delegate failure")
	}
	if err := os.WriteFile(diag, []byte("trusted-device: appleservices: iCloud login: icloud: mobileme delegate refused status=1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	accepted, _ := json.Marshal(map[string]any{
		"session":      map[string]any{"appleId": account.AppleID, "dsid": "123", "tokens": map[string]string{"mmeAuthToken": "private"}},
		"adsid":        "123",
		"service-data": map[string]any{},
	})
	if err := os.WriteFile(filepath.Join(dir, "icloud-accepted.json"), accepted, 0600); err != nil {
		t.Fatal(err)
	}
	if shouldAutoActivateICloud(diag, account) {
		t.Fatal("auto-activation triggered for already activated account")
	}
}

func TestActivationSharesOnePasswordFallback(t *testing.T) {
	fallback := activationPassword("fixture")
	if fallback.take() == "" || fallback.take() != "" {
		t.Fatal("activation replayed its password fallback")
	}
	for _, output := range []string{
		"delegate accepted; mme-token-present=true\nicloud: storage refused (HTTP 401) ErrorID=UNAUTHORIZED",
		"icloud: /setup/signin/v2/login refused (HTTP 403) ErrorID=UNAUTHORIZED",
		"unrelated HTTP 401",
		`{"HTTP":401,"gsa-authenticated":false}`,
		`{"HTTP":4010,"gsa-authenticated":true}`,
	} {
		if isActivationDelegateUnauthorized([]byte(output)) || isActivationUnauthorized([]byte(output)) {
			t.Fatal("unrelated failure could trigger another password login")
		}
	}
}

func TestActivationUnauthorizedDetectionAndCheckpointReplace(t *testing.T) {
	if !isActivationUnauthorized([]byte(`{"HTTP":401,"bytes":0,"gsa-authenticated":true}`)) {
		t.Fatal("failed to detect HTTP 401 output")
	}
	if isActivationUnauthorized([]byte(`{"HTTP":200,"bytes":123}`)) {
		t.Fatal("HTTP 200 misclassified as unauthorized")
	}

	dir := t.TempDir()
	dst := filepath.Join(dir, "session.json")
	src := filepath.Join(dir, "refreshed.json")
	valid, _ := json.Marshal(appleservices.Session{
		AppleID: "owner@example.test",
		DSID:    "dsid-1",
		Tokens:  map[string]string{"com.apple.gs.idms.pet": "fresh-pet"},
	})
	if err := os.WriteFile(src, valid, 0600); err != nil {
		t.Fatal(err)
	}
	if err := replaceGSACheckpoint(src, dst, "OWNER@example.test"); err != nil {
		t.Fatalf("unexpected error replacing checkpoint: %v", err)
	}
	if !verifiedGSACheckpointReady(dir, "owner@example.test") {
		t.Fatal("replaced checkpoint failed readiness check")
	}
	if err := replaceGSACheckpoint(src, dst, "other@example.test"); err == nil {
		t.Fatal("replaced checkpoint across mismatched account")
	}
	missingPET, _ := json.Marshal(appleservices.Session{
		AppleID: "owner@example.test",
		DSID:    "dsid-1",
		Tokens:  map[string]string{},
	})
	if err := os.WriteFile(src, missingPET, 0600); err != nil {
		t.Fatal(err)
	}
	if err := replaceGSACheckpoint(src, dst, "owner@example.test"); err == nil {
		t.Fatal("replaced checkpoint without PET")
	}
}

func TestSafeActivationDetailPreservesCodesAndStripsSecrets(t *testing.T) {
	output := []byte(`
APPLESERVICES_APPLEID=owner@example.test
secret token=super-secret-pet
icloud: /setup/signin/v2/login refused (HTTP 401) ErrorID=UNAUTHORIZED protocolVersion=2
icloud: /setup/signin/v2/login refused (HTTP 400) reason-code=3005
icloud: storage transport failed (HTTP 0)
fresh authentication requires a new 2FA challenge
Account limit reached. status=1
`)
	got := safeActivationDetail(output)
	for _, want := range []string{"HTTP 401", "ErrorID=UNAUTHORIZED", "HTTP 400", "reason-code=3005", "storage transport failed", "HTTP 0", "transport failed"} {
		if !strings.Contains(got, want) {
			t.Fatalf("safeActivationDetail(%q) missing %q", got, want)
		}
	}
	for _, secret := range []string{"owner@example.test", "super-secret-pet", "secret"} {
		if strings.Contains(got, secret) {
			t.Fatalf("safeActivationDetail leaked sensitive value %q: %q", secret, got)
		}
	}
	if detail := safeActivationDetail([]byte("fresh authentication requires a new 2FA challenge\nAccount limit reached. status=1\n")); !strings.Contains(detail, "requires a new 2FA challenge") || !strings.Contains(detail, "Account limit reached.") || !strings.Contains(detail, "status=1") {
		t.Fatalf("safeActivationDetail missed 2FA/account-limit detail: %q", detail)
	}
}

func TestSafeNACDetailPreservesSafeFailuresAndStripsSecrets(t *testing.T) {
	output := []byte(`
APPLESERVICES_APPLEID=owner@example.test
secret token=super-secret-token
NAC verified TLS request failed
NAC HTTP 503
Mac NAC diagnostic failed: UnicodeDecodeError
{"stage": "emulation-budget", "instruction": "0x1234"}
`)
	got := safeNACDetail(output)
	for _, want := range []string{"NAC verified TLS request failed", "NAC HTTP 503", "Mac NAC diagnostic failed: UnicodeDecodeError", "emulation-budget"} {
		if !strings.Contains(got, want) {
			t.Fatalf("safeNACDetail(%q) missing %q", got, want)
		}
	}
	for _, secret := range []string{"owner@example.test", "super-secret-token", "0x1234"} {
		if strings.Contains(got, secret) {
			t.Fatalf("safeNACDetail leaked value %q: %q", secret, got)
		}
	}
}

func TestActivationDelegateOutcomeClassifiers(t *testing.T) {
	if !isActivationTermsUpdateRequired([]byte(`icloud: /setup/signin/v2/login refused (HTTP 409) ErrorID=MOBILEME_TERMS_OF_SERVICE_UPDATE protocolVersion=2`)) {
		t.Fatal("failed to detect MOBILEME_TERMS_OF_SERVICE_UPDATE")
	}
	if isActivationTermsUpdateRequired([]byte(`icloud: /setup/signin/v2/login refused (HTTP 401)`)) {
		t.Fatal("misclassified HTTP 401 as terms update required")
	}
	if !isActivationDelegateUnauthorized([]byte(`icloud: /setup/signin/v2/login refused (HTTP 401) ErrorID=UNAUTHORIZED protocolVersion=2`)) {
		t.Fatal("failed to detect HTTP 401 delegate refusal")
	}
	if isActivationDelegateUnauthorized([]byte(`icloud: /setup/signin/v2/login refused (HTTP 409) ErrorID=MOBILEME_TERMS_OF_SERVICE_UPDATE`)) {
		t.Fatal("misclassified HTTP 409 as unauthorized")
	}
	okOutput := []byte("Mac NAC attached; validation-bytes=517\ndelegate accepted; mme-token-present=true\nquota accepted; total-bytes=5368709120; used-bytes=0; paid-bytes=0\n")
	if !activationDelegateSucceeded(okOutput, nil) {
		t.Fatal("failed to recognize delegate and quota success")
	}
	if activationDelegateSucceeded(okOutput, os.ErrInvalid) || activationDelegateSucceeded([]byte("delegate accepted; mme-token-present=false\nquota accepted;"), nil) {
		t.Fatal("accepted incomplete delegate output")
	}
	if !isActivationDelegateTransportRetryable([]byte("Mac NAC attached; validation-bytes=517\nicloud: /setup/signin/v2/login transport failed\n")) {
		t.Fatal("failed to recognize retryable pre-acceptance delegate transport failure")
	}
	if isActivationDelegateTransportRetryable([]byte("Mac NAC attached; validation-bytes=517\ndelegate accepted; mme-token-present=true\nicloud: storage transport failed (HTTP 0)\n")) {
		t.Fatal("incorrectly marked post-delegate storage failure as full delegate retryable")
	}
}

func TestActivationRefreshArgsUseLocalTrustedCodeAndFreshResumeWindow(t *testing.T) {
	planArgs := activationRefreshHelperArgs("state/accounts/07-account", "gsa-refreshed.json", "setup-refreshed.html")
	if !slices.Contains(planArgs, "-local-trusted-code") || !slices.Contains(planArgs, "-checkpoint") {
		t.Fatalf("activationRefreshHelperArgs missing -local-trusted-code or -checkpoint: %v", planArgs)
	}
	delegateArgs := activationDelegateRefreshAuthArgs("gsa-delegate-refreshed.json")
	if !slices.Contains(delegateArgs, "-local-trusted-code") || !slices.Contains(delegateArgs, "-checkpoint") {
		t.Fatalf("activationDelegateRefreshAuthArgs missing -local-trusted-code or -checkpoint: %v", delegateArgs)
	}

	dir := t.TempDir()
	sessionPath := filepath.Join(dir, "session.json")
	if err := os.WriteFile(sessionPath, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := os.Chtimes(sessionPath, now.Add(-30*time.Second), now.Add(-30*time.Second)); err != nil {
		t.Fatal(err)
	}
	if !activationResumeIsFresh(sessionPath, now) {
		t.Fatal("30s-old session.json should be treated as fresh")
	}
	if err := os.Chtimes(sessionPath, now.Add(-3*time.Minute), now.Add(-3*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if activationResumeIsFresh(sessionPath, now) {
		t.Fatal("3m-old session.json should not be treated as fresh")
	}

	timeoutDetail := safeActivationDetail([]byte("gsa: init request: gsa: request failed: Post \"https://gsa.apple.com/grandslam/GsService2\": net/http: TLS handshake timeout\nAPPLESERVICES_APPLEID=owner@example.test\n"))
	for _, want := range []string{"gsa: init request", "request failed", "TLS handshake timeout"} {
		if !strings.Contains(timeoutDetail, want) {
			t.Fatalf("safeActivationDetail(%q) missing %q", timeoutDetail, want)
		}
	}
	if strings.Contains(timeoutDetail, "owner@example.test") {
		t.Fatalf("safeActivationDetail leaked email: %q", timeoutDetail)
	}
	gsaDetail := safeActivationDetail([]byte("gsa: complete rejected (protocol=s2k, ec=-22421)\ngsa: submit trusted-device code: status 409\nlocal trusted code unavailable\n"))
	for _, want := range []string{"ec=-22421", "submit trusted-device code: status 409", "local trusted code unavailable"} {
		if !strings.Contains(gsaDetail, want) {
			t.Fatalf("safeActivationDetail(%q) missing %q", gsaDetail, want)
		}
	}
}
