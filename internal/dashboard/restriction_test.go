package dashboard

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Laky-64/appleservices/internal/control"
	"github.com/Laky-64/appleservices/internal/hmesync"
)

const legacyInactive = "2025-01-01T10:00:00Z Renewal state=account_disabled error=gsa http=0 code=-20755\n"

func TestLegacyWorkerRestriction(t *testing.T) {
	for _, test := range []struct{ state, log, want string }{
		{"account_disabled", legacyInactive, "account_inactive"},
		{"stopped", legacyInactive + "Session renewal incomplete (state=account_disabled).\nPush connection ended\n", "account_inactive"},
		{"failed", "trusted-device: gsa: init rejected (ec=-20970)", "account_disabled"},
		{"failed", "trusted-device: gsa: complete rejected (protocol=s2k, ec=-20209)", "account_locked"},
		{"failed", "trusted-device: gsa: init rejected (ec=-207550)", "failed"},
		{"online", legacyInactive, "online"},
		{"stopped", legacyInactive + "Worker starting build=fixture\n", "stopped"},
		{"stopped", "Renewal state=refresh_failed error=devices http=0 code=-20755", "stopped"},
		{"failed", "Renewal state=refresh_failed error=devices transport=eof", "failed"},
	} {
		dir := t.TempDir()
		data, _ := json.Marshal(Status{State: test.state})
		if err := os.WriteFile(filepath.Join(dir, "runtime.json"), data, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "daemon.err.log"), []byte(test.log), 0600); err != nil {
			t.Fatal(err)
		}
		if got := readWorkerStatus(dir).State; got != test.want {
			t.Errorf("state %q mapped to %q, expected %q", test.state, got, test.want)
		}
	}
}

func TestRestrictedAccountDoesNotUseCachedIdentity(t *testing.T) {
	s, err := New(Config{Dir: t.TempDir(), AutoApproveRequests: true})
	if err != nil {
		t.Fatal(err)
	}
	defer s.listener.Close()
	account, _ := standbyFixture(t, 13)
	s.accounts = []*Account{account}
	if _, ok := s.standbyEligible(account); !ok {
		t.Fatal("fixture lacks standby credentials")
	}
	if err := os.WriteFile(filepath.Join(account.Dir, "runtime.json"), []byte(`{"state":"stopped"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(account.Dir, "daemon.err.log"), []byte(legacyInactive), 0600); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.standbyEligible(account); ok || !s.accountBlockedFromAutoResume(account) {
		t.Fatal("standby or auto-resume eligible after restriction")
	}
	profile := syncProfile{RecoverySources: map[string]string{account.ID: hmesync.SourceID(account.AppleID)}}
	if len(s.recoverySourcesForProfile(profile)) != 0 {
		t.Fatal("recovery source not paused")
	}
	v := s.snapshotFor(context.Background(), account.ID)
	if v.Status.State != "account_inactive" || v.Accounts[0].State != v.Status.State || v.AutoApproveRequests || v.LocalCodeAvailable || v.ControlReady || v.ActivationReady || v.Pending != nil {
		t.Fatal("incorrect restricted dashboard view")
	}
	if res := s.startInModeInternal(context.Background(), account.Dir, credentials{AppleID: account.AppleID}, account, true, false); res.OK || !strings.Contains(res.Message, "非活跃") {
		t.Fatal("automatic launch ignored new restriction")
	}
	for _, action := range []string{"storage-info", "storage-plan", "family-info", "local-device-code", "allow", "validate-account"} {
		r := httptest.NewRequest("POST", s.URL()+"/api/action?account="+account.ID, strings.NewReader(`{"action":"`+action+`"}`))
		r.Header.Set("X-App-Token", s.token)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		var result control.Result
		if json.Unmarshal(w.Body.Bytes(), &result) != nil || result.OK || result.Stage != "account-inactive" {
			t.Fatalf("action %q did not stop at the restriction check", action)
		}
	}
}
