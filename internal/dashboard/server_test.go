package dashboard

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Laky-64/appleservices/internal/control"
	"github.com/Laky-64/appleservices/internal/hmesync"
	"github.com/Laky-64/appleservices/internal/itunesstatus"
)

func TestDashboardRejectsCrossOriginAndMissingCapability(t *testing.T) {
	server, err := New(Config{Dir: t.TempDir(), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer server.listener.Close()
	for _, test := range []struct{ name, token, host, origin string }{
		{"missing-token", "", "", ""}, {"wrong-token", "wrong", "", ""},
		{"foreign-host", server.token, "attacker.example", ""}, {"cross-origin", server.token, "", "http://attacker.example"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest("GET", server.URL()+"/api/view", nil)
			request.Header.Set("X-App-Token", test.token)
			if test.host != "" {
				request.Host = test.host
			}
			if test.origin != "" {
				request.Header.Set("Origin", test.origin)
			}
			recorder := httptest.NewRecorder()
			server.ServeHTTP(recorder, request)
			if recorder.Code != 403 {
				t.Fatal("cross-origin dashboard access accepted")
			}
		})
	}
	request := httptest.NewRequest("GET", server.URL()+"/api/view", nil)
	request.Header.Set("X-App-Token", server.token)
	recorder := httptest.NewRecorder()
	server.ServeHTTP(recorder, request)
	if recorder.Code != 200 || recorder.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("authorized dashboard request failed")
	}
}

func TestDashboardReportsItsBuildAndLeavesLegacyWorkerBuildUnknown(t *testing.T) {
	server, err := New(Config{Dir: t.TempDir(), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer server.listener.Close()
	result := server.snapshot(context.Background())
	if result.Build.Revision == "" || result.Build.GoVersion == "" {
		t.Fatal("dashboard build metadata was omitted")
	}
	if result.Status.Build != nil {
		t.Fatal("dashboard inferred a worker version that was not reported")
	}
}

func TestSnapshotUsesSelectedAccountsVerifiedStoreRegion(t *testing.T) {
	s, err := New(Config{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer s.listener.Close()
	a := &Account{ID: "a", AppleID: "a@example.test", Dir: t.TempDir()}
	b := &Account{ID: "b", AppleID: "b@example.test", Dir: t.TempDir()}
	s.accounts = []*Account{a, b}
	store := itunesstatus.State{AppleID: a.AppleID, CountryRegion: "United States"}
	for _, tt := range []struct{ phase, want string }{
		{"missing", "US"}, {"checking", ""}, {"blocked", ""}, {"pending", ""}, {"ready", "US"},
	} {
		store.Phase = tt.phase
		if err := store.Save(a.Dir); err != nil {
			t.Fatal(err)
		}
		if got := s.snapshotFor(context.Background(), a.ID).StoreRegionCode; got != tt.want {
			t.Fatalf("%s returned %q, want %q", tt.phase, got, tt.want)
		}
	}
	if err := store.Save(b.Dir); err != nil {
		t.Fatal(err)
	}
	if got := s.snapshotFor(context.Background(), b.ID).StoreRegionCode; got != "" {
		t.Fatalf("another account's region was displayed: %q", got)
	}
}

func TestDashboardFiltersRuntimeSecretsAndBindsDaemonPID(t *testing.T) {
	dir := t.TempDir()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	server, err := New(Config{Dir: dir, Worker: executable, Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer server.listener.Close()
	controller, err := control.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer controller.Close()
	data, _ := json.Marshal(map[string]any{"pid": os.Getpid(), "running": true, "authenticated": true, "state": "online", "private_password": "do-not-disclose"})
	if os.WriteFile(filepath.Join(dir, "runtime.json"), data, 0600) != nil {
		t.Fatal("state write failed")
	}
	controller.SetDevices([]control.Device{{Name: "test-device", Installation: true}})
	controller.SetStoreSessionReady(true)
	result := server.snapshot(context.Background())
	encoded, _ := json.Marshal(result)
	if !result.ControlReady || len(result.Devices) != 1 || strings.Contains(string(encoded), "do-not-disclose") {
		t.Fatal("public state leaked or live daemon was not attached")
	}
	if result.StoreSessionReady == nil || !*result.StoreSessionReady {
		t.Fatal("live commerce availability was not exposed")
	}
	controller.SetStoreSessionReady(false)
	result = server.snapshot(context.Background())
	if result.StoreSessionReady == nil || *result.StoreSessionReady {
		t.Fatal("cleared commerce availability remained ready")
	}
	// A restarted dashboard does not change the existing worker's mode.
	server.config.AutoApproveRequests = true
	controller.SetReady(true)
	if server.snapshot(context.Background()).AutoApproveRequests {
		t.Fatal("legacy worker was advertised as auto-approving")
	}
	for _, enabled := range []bool{false, true} {
		server.config.AutoApproveRequests = !enabled
		data, _ = json.Marshal(Status{PID: os.Getpid(), Running: true, Authenticated: true, AutoApproveRequests: &enabled})
		if err := os.WriteFile(filepath.Join(dir, "runtime.json"), data, 0600); err != nil {
			t.Fatal(err)
		}
		if server.snapshot(context.Background()).AutoApproveRequests != enabled {
			t.Fatal("dashboard advertised its own mode instead of the attached worker's")
		}
	}
	// A pending login may still have a usable encrypted password. Preserve
	// that fact and the local verification outcome without claiming online.
	for _, outcome := range []string{"failed", "request_failed"} {
		data, _ = json.Marshal(map[string]any{"pid": os.Getpid(), "running": true,
			"authenticated": false, "state": "awaiting_device_code", "password_remembered": true,
			"local_verification": outcome, "private_code": "synthetic-code"})
		if err := os.WriteFile(filepath.Join(dir, "runtime.json"), data, 0600); err != nil {
			t.Fatal(err)
		}
		result = server.snapshot(context.Background())
		encoded, _ = json.Marshal(result)
		if !result.Status.PasswordRemembered || result.Status.LocalVerification != outcome || result.Status.Authenticated || strings.Contains(string(encoded), "synthetic-code") {
			t.Fatal("pending verification state was lost or leaked secrets")
		}
	}
	record := controller.Record
	record.PID++
	data, _ = json.Marshal(record)
	os.WriteFile(filepath.Join(dir, "control.json"), data, 0600)
	if _, err := server.record(); err == nil {
		t.Fatal("stale daemon capability accepted")
	}
	// Restore the capability so the fixture can remove it on shutdown.
	data, _ = json.Marshal(controller.Record)
	os.WriteFile(filepath.Join(dir, "control.json"), data, 0600)
}

func TestDashboardControlAddressCannotReachExternalHosts(t *testing.T) {
	dir := t.TempDir()
	server, err := New(Config{Dir: dir, Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer server.listener.Close()
	for _, target := range []string{"https://127.0.0.1:8080", "http://attacker.example:8080", "http://127.0.0.1:8080/path", "http://user@127.0.0.1:8080", "http://127.0.0.1:8080?secret=yes"} {
		data, _ := json.Marshal(control.Record{PID: os.Getpid(), URL: target, Token: strings.Repeat("a", 64)})
		os.WriteFile(filepath.Join(dir, "control.json"), data, 0600)
		if _, err := server.record(); err == nil {
			t.Fatal("unsafe control destination accepted")
		}
	}
	parsed, _ := url.Parse(server.URL())
	if parsed.Hostname() != "127.0.0.1" {
		t.Fatal("dashboard listener was public")
	}
}

func TestAccountPrivateControlKeepsRenamedLiveWorkerOnline(t *testing.T) {
	root := t.TempDir()
	accountDir := filepath.Join(root, "accounts", "04-account")
	if err := os.MkdirAll(accountDir, 0700); err != nil {
		t.Fatal(err)
	}
	server, err := New(Config{Dir: root, Worker: filepath.Join(root, "bin", "replacement-worker.exe"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer server.listener.Close()
	controller, err := control.New(accountDir)
	if err != nil {
		t.Fatal(err)
	}
	defer controller.Close()
	data, _ := json.Marshal(Status{PID: os.Getpid(), Running: true, Authenticated: true, PushConnected: true, State: "online"})
	if err := os.WriteFile(filepath.Join(accountDir, "runtime.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	status := server.readStatusFrom(accountDir)
	if !status.Running || !status.Authenticated || !status.PushConnected || status.State != "online" {
		t.Fatalf("account-private live control was ignored: %#v", status)
	}
}

func TestDeadSavedPIDDoesNotClaimOnlineOrSkipLogin(t *testing.T) {
	dir := t.TempDir()
	server, err := New(Config{Dir: dir, Worker: filepath.Join(dir, "worker.exe"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer server.listener.Close()
	const deadPID = 2147483647
	data, _ := json.Marshal(Status{PID: deadPID, Running: true, Authenticated: true, PushConnected: true, State: "online"})
	os.WriteFile(filepath.Join(dir, "runtime.json"), data, 0600)
	data, _ = json.Marshal(control.Record{PID: deadPID, URL: "http://127.0.0.1:1", Token: strings.Repeat("a", 64)})
	os.WriteFile(filepath.Join(dir, "control.json"), data, 0600)
	status := server.readStatus()
	if status.Running || status.Authenticated || status.PushConnected || status.State == "online" {
		t.Fatal("dead saved PID presented as an online worker")
	}
	result := server.Start(context.Background(), credentials{})
	if result.OK || result.Message == "已连接到现有后台" {
		t.Fatal("stale capability prevented a new login")
	}
}

func TestLastProcessErrorDoesNotExposeLogSecrets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "worker.err")
	if err := os.WriteFile(path, []byte("first\n\n  second   failure\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := lastProcessError(path); got == "" || strings.Contains(got, "second") {
		t.Fatalf("got %q", got)
	}
}

func TestLastProcessErrorMapsAmbiguousLoginResponse(t *testing.T) {
	path := filepath.Join(t.TempDir(), "worker.err")
	for response, want := range map[string]string{
		"HTTP 429": "限制", "HTTP 403": "拒绝", "HTTP 503": "暂时不可用", "empty 200": "未收到有效的登录结果",
	} {
		if err := os.WriteFile(path, []byte("private gsa: no usable response ("+response+")"), 0600); err != nil {
			t.Fatal(err)
		}
		if got := lastProcessError(path); !strings.Contains(got, want) || strings.Contains(got, "private") {
			t.Fatalf("unexpected diagnostic for %s", response)
		}
	}
}

func TestLastProcessErrorMapsRejectedPasswordWithoutExposingLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "worker.err")
	line := "trusted-device: gsa: complete rejected (protocol=s2k, ec=-22406) - server said: Enter the correct password for this Apple Account."
	if err := os.WriteFile(path, []byte(line+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got := lastProcessError(path)
	if !strings.Contains(got, "Apple 拒绝了当前密码") {
		t.Fatalf("unexpected message %q", got)
	}
	if strings.Contains(got, "-22406") || strings.Contains(got, "trusted-device") {
		t.Fatalf("raw diagnostic leaked in %q", got)
	}
}

func TestLastProcessErrorMapsProxyHandshakeAndInitDrops(t *testing.T) {
	path := filepath.Join(t.TempDir(), "worker.err")
	for _, tc := range []struct {
		line string
		want string
	}{
		{
			line: `trusted-device: appleservices: login: gsa: init request: gsa: request failed: Post "https://gsa.apple.com/grandslam/GsService2": net/http: TLS handshake timeout`,
			want: "握手超时",
		},
		{
			line: `trusted-device: appleservices: login: gsa: init request: gsa: request failed: Post "https://gsa.apple.com/grandslam/GsService2": EOF`,
			want: "登录服务器中断",
		},
	} {
		if err := os.WriteFile(path, []byte(tc.line+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if got := lastProcessError(path); !strings.Contains(got, tc.want) || strings.Contains(got, "gsa.apple.com") {
			t.Fatalf("lastProcessError(%q) = %q, want %q without raw URL", tc.line, got, tc.want)
		}
	}
}

func TestLastProcessErrorMapsSMSRateLimitWithoutExposingLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "worker.err")
	line := "trusted-device: gsa: fetch boot_args page: status 423; ec=-22981; tooManyCodesSent=true; noTrustedDevices=true"
	if err := os.WriteFile(path, []byte(line+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got := lastProcessError(path)
	if !strings.Contains(got, "限制该账号继续发送短信验证码") || !strings.Contains(got, "没有可用受信任设备") {
		t.Fatalf("unexpected message %q", got)
	}
	for _, secret := range []string{"-22981", "tooManyCodesSent", "noTrustedDevices", "trusted-device"} {
		if strings.Contains(got, secret) {
			t.Fatalf("raw diagnostic %q leaked in %q", secret, got)
		}
	}
}

func TestLastProcessErrorSeparatesAcceptedCodeFromDelegateRefusal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "worker.err")
	line := "trusted-device: appleservices: iCloud login: icloud: mobileme delegate refused status=1"
	if err := os.WriteFile(path, []byte(line+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got := lastProcessError(path)
	if !strings.Contains(got, "验证码已经通过") || !strings.Contains(got, "已保留验证会话") {
		t.Fatalf("unexpected message %q", got)
	}
	if strings.Contains(got, "mobileme") || strings.Contains(got, "status=1") {
		t.Fatalf("raw delegate diagnostic leaked in %q", got)
	}
}

func TestLastProcessErrorMapsDeactivatedAndLockedAccountsWithoutExposingLog(t *testing.T) {
	for _, tc := range []struct {
		line      string
		wantSub   string
		forbidden []string
	}{
		{
			line:      "trusted-device: gsa: init rejected (ec=-20755) — server said: This Apple Account is not active.",
			wantSub:   "非活跃",
			forbidden: []string{"-20755", "not active", "trusted-device"},
		},
		{
			line:      "trusted-device: gsa: init rejected (ec=-20970)",
			wantSub:   "账户已停用",
			forbidden: []string{"-20970", "trusted-device"},
		},
		{
			line:      "trusted-device: gsa: complete rejected (ec=-20209) — server said: This Apple Account has been locked for security reasons.",
			wantSub:   "因安全原因被锁定",
			forbidden: []string{"-20209", "locked for security", "trusted-device"},
		},
	} {
		path := filepath.Join(t.TempDir(), "worker.err")
		if err := os.WriteFile(path, []byte(tc.line+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		got := lastProcessError(path)
		if !strings.Contains(got, tc.wantSub) {
			t.Fatalf("expected %q in %q", tc.wantSub, got)
		}
		for _, raw := range tc.forbidden {
			if strings.Contains(got, raw) {
				t.Fatalf("raw diagnostic %q leaked in %q", raw, got)
			}
		}
	}
}

func TestParseFamilyStatusUsesOnlyMarkedRedactedJSON(t *testing.T) {
	output := "helper diagnostic\n" + familyStatusPrefix + `{"member":true,"members":3,"organizers":1,"self":1,"storage_known":true,"storage_participating":true,"storage_available":true,"storage_enabled":true,"storage_bytes":53687091200}` + "\n"
	status, err := parseFamilyStatus(output)
	if err != nil {
		t.Fatal(err)
	}
	if !status.Member || status.Members != 3 || status.Self != 1 || !status.StorageParticipating || status.StorageBytes != 53687091200 {
		t.Fatalf("unexpected family status: %#v", status)
	}
	if _, err := parseFamilyStatus(`{"member":true}`); err == nil {
		t.Fatal("unmarked helper output accepted")
	}
}

func TestUniquePoolOrganizerRequiresOneMatchingFamily(t *testing.T) {
	current := &control.FamilyInfo{Member: true, Members: 3, Organizers: 1, StorageKnown: true, StorageBytes: 50 << 30}
	organizer := &Account{ID: "04-account", Name: "primary"}
	member := &Account{ID: "03-account", Name: "member"}
	candidates := []familyCandidate{
		{account: organizer, family: &control.FamilyInfo{Member: true, Organizer: true, Members: 3, Organizers: 1, StorageKnown: true, StorageBytes: 50 << 30}},
		{account: member, family: &control.FamilyInfo{Member: true, Organizer: false, Members: 3, Organizers: 1, StorageKnown: true, StorageBytes: 50 << 30}},
	}
	if got := uniquePoolOrganizer(current, candidates); got != organizer {
		t.Fatalf("unexpected organizer: %#v", got)
	}
	candidates = append(candidates, familyCandidate{account: &Account{ID: "other"}, family: &control.FamilyInfo{Member: true, Organizer: true, Members: 3, Organizers: 1, StorageKnown: true, StorageBytes: 50 << 30}})
	if got := uniquePoolOrganizer(current, candidates); got != nil {
		t.Fatalf("ambiguous organizer accepted: %#v", got)
	}
	member.AppleID = "child@example.test"
	candidates[0].family.MemberHashes = []string{accountBindingHash("organizer@example.test"), accountBindingHash("child@example.test")}
	candidates[2].family.MemberHashes = []string{accountBindingHash("other@example.test"), accountBindingHash("stranger@example.test")}
	if got := uniquePoolOrganizerFor(member, current, candidates); got != organizer {
		t.Fatalf("member_hashes failed to disambiguate matching-size families: %#v", got)
	}
}

func TestFamilyRemovalTargetRequiresExactNonOrganizerAccount(t *testing.T) {
	organizer := &Account{ID: "04-account"}
	target := &Account{ID: "01-primary"}
	accounts := []*Account{target, organizer}
	got, err := familyRemovalTarget(organizer, "01-primary", accounts)
	if err != nil || got != target {
		t.Fatalf("unexpected target=%#v err=%v", got, err)
	}
	for _, invalid := range []string{"", "04-account", "../01-primary", "missing"} {
		if got, err := familyRemovalTarget(organizer, invalid, accounts); err == nil || got != nil {
			t.Fatalf("invalid target %q accepted as %#v", invalid, got)
		}
	}
}

func TestFamilyRemovalFailureMessageReportsRestrictionWithoutInferringCause(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "runtime.json"), []byte(`{"state":"failed"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "daemon.err.log"), []byte("gsa: ec=-20755 This Apple Account is not active\n"), 0600); err != nil {
		t.Fatal(err)
	}
	target := &Account{ID: "07-account", Dir: dir}
	msg := familyRemovalFailureMessage("family member removal returned HTTP 422 response-keys=status,status-message status=1,status-message=This action cannot be completed at this time.", target)
	if !strings.Contains(msg, "非活跃") || strings.Contains(msg, "冻结") {
		t.Fatalf("unexpected restriction message: %q", msg)
	}
}

func TestFamilyDisbandFailureMessage(t *testing.T) {
	if msg := familyDisbandFailureMessage("leaveFamily HTTP=422 keys=status,status-message status=1,status-message=This action cannot be completed at this time."); !strings.Contains(msg, "锁定/风控停用") {
		t.Fatalf("unexpected disband 422 message: %q", msg)
	}
	if msg := familyDisbandFailureMessage("refusing to disband a family that still contains child accounts"); !strings.Contains(msg, "儿童账号") {
		t.Fatalf("unexpected disband child message: %q", msg)
	}
}

func TestSameFamilySummaryRequiresCurrentMatchingMember(t *testing.T) {
	organizer := &control.FamilyInfo{Member: true, Organizer: true, Members: 3, Organizers: 1, StorageKnown: true, StorageBytes: 50 << 30}
	member := &control.FamilyInfo{Member: true, Members: 3, Organizers: 1, StorageKnown: true, StorageBytes: 50 << 30}
	if !sameFamilySummary(organizer, member) {
		t.Fatal("matching member was not bound to organizer")
	}
	member.Members = 2
	if sameFamilySummary(organizer, member) {
		t.Fatal("different family size was accepted")
	}
	member.Members = 3
	member.StorageBytes = 200 << 30
	if sameFamilySummary(organizer, member) {
		t.Fatal("different shared storage was accepted")
	}
}

func TestWorkerHTTPErrorDistinguishesOldWorkerFromBusy(t *testing.T) {
	old := workerHTTPError(http.StatusBadRequest, []byte(`{"message":"unknown action"}`), control.Action{Action: "hme-list"})
	if old == nil || !strings.Contains(old.Error(), "版本不支持隐私邮箱") || strings.Contains(old.Error(), "忙") {
		t.Fatalf("old worker was misreported: %v", old)
	}
	busy := workerHTTPError(http.StatusGatewayTimeout, nil, control.Action{Action: "hme-list"})
	if busy == nil || !strings.Contains(busy.Error(), "正在处理其他操作") {
		t.Fatalf("busy worker was misreported: %v", busy)
	}
}

func TestReconnectRejectsDifferentAccountBeforeStartingWorker(t *testing.T) {
	s := &Server{}
	a := &Account{AppleID: "owner@example.test", Dir: t.TempDir()}
	result := s.startAccount(context.Background(), a, credentials{AppleID: "other@example.test", Password: "test"})
	if result.OK || !strings.Contains(result.Message, "不一致") {
		t.Fatal("different account accepted")
	}
	entries, _ := os.ReadDir(a.Dir)
	if len(entries) != 0 {
		t.Fatal("rejected login changed account state")
	}
}

func TestAccountBlockedFromAutoResumeAndRecoveryExcludesRestrictedAccounts(t *testing.T) {
	healthyDir := t.TempDir()
	disabledStateDir := t.TempDir()
	lockedStateDir := t.TempDir()
	failed20970Dir := t.TempDir()

	writeState := func(dir, state string) {
		raw, _ := json.Marshal(Status{State: state})
		if err := os.WriteFile(filepath.Join(dir, "runtime.json"), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeState(healthyDir, "stopped")
	writeState(disabledStateDir, "account_disabled")
	writeState(lockedStateDir, "account_locked")
	writeState(failed20970Dir, "failed")
	if err := os.WriteFile(filepath.Join(failed20970Dir, "daemon.err.log"), []byte("trusted-device: gsa: init rejected (ec=-20970)\n"), 0600); err != nil {
		t.Fatal(err)
	}

	healthy := &Account{ID: "01-account", AppleID: "healthy@example.test", Dir: healthyDir}
	disabled := &Account{ID: "02-account", AppleID: "disabled@example.test", Dir: disabledStateDir}
	locked := &Account{ID: "03-account", AppleID: "locked@example.test", Dir: lockedStateDir}
	failed20970 := &Account{ID: "04-account", AppleID: "failed@example.test", Dir: failed20970Dir}
	s := &Server{accounts: []*Account{healthy, disabled, locked, failed20970}}

	if s.accountBlockedFromAutoResume(healthy) {
		t.Fatal("healthy stopped account was blocked from auto-resume")
	}
	for _, restricted := range []*Account{disabled, locked, failed20970} {
		if !s.accountBlockedFromAutoResume(restricted) {
			t.Fatalf("restricted account %s was not blocked from auto-resume", restricted.ID)
		}
	}

	profile := syncProfile{
		RecoverySources: map[string]string{
			healthy.ID:     hmesync.SourceID(healthy.AppleID),
			disabled.ID:    hmesync.SourceID(disabled.AppleID),
			locked.ID:      hmesync.SourceID(locked.AppleID),
			failed20970.ID: hmesync.SourceID(failed20970.AppleID),
		},
	}
	sources := s.recoverySourcesForProfile(profile)
	want := hmesync.SourceID(healthy.AppleID)
	if len(sources) != 1 || sources[0] != want {
		t.Fatalf("recoverySourcesForProfile returned %v, want [%s]", sources, want)
	}
}

func TestWorkerRefreshEveryDefaultsToTwoHoursAndRespectsConfig(t *testing.T) {
	if got := (&Server{}).workerRefreshEvery(); got != 2*time.Hour {
		t.Fatalf("default workerRefreshEvery() = %v, want 2h", got)
	}
	if got := (&Server{config: Config{RefreshEvery: 10 * time.Second}}).workerRefreshEvery(); got != 2*time.Hour {
		t.Fatalf("sub-minute workerRefreshEvery() = %v, want 2h", got)
	}
	if got := (&Server{config: Config{RefreshEvery: 4 * time.Hour}}).workerRefreshEvery(); got != 4*time.Hour {
		t.Fatalf("configured workerRefreshEvery() = %v, want 4h", got)
	}
}

func TestDashboardDecodesLargeWorkerActionResponseAndAppPasswordRotate(t *testing.T) {
	dir := t.TempDir()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	server, err := New(Config{Dir: dir, Worker: executable, Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer server.listener.Close()
	controller, err := control.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer controller.Close()
	data, _ := json.Marshal(map[string]any{"pid": os.Getpid(), "running": true, "authenticated": true, "state": "online"})
	if err := os.WriteFile(filepath.Join(dir, "runtime.json"), data, 0600); err != nil {
		t.Fatal(err)
	}

	largeMsg := strings.Repeat("x", 220*1024)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 2; i++ {
			cmd := <-controller.Commands
			switch cmd.Action.Action {
			case "hme-list":
				cmd.Reply <- control.Result{OK: true, Message: largeMsg}
			case "app-password-rotate":
				cmd.Reply <- control.Result{OK: true, Message: cmd.Action.Label}
			default:
				cmd.Reply <- control.Result{OK: false, Message: "unexpected"}
			}
		}
	}()

	var largeResult control.Result
	if err := server.call(context.Background(), "/action", control.Action{Action: "hme-list"}, &largeResult); err != nil {
		t.Fatalf("call(hme-list >128KiB) failed: %v", err)
	}
	if !largeResult.OK || len(largeResult.Message) != len(largeMsg) {
		t.Fatalf("unexpected large result: ok=%v len=%d", largeResult.OK, len(largeResult.Message))
	}

	var rotateResult control.Result
	if err := server.call(context.Background(), "/action", control.Action{Action: "app-password-rotate", Label: "250405"}, &rotateResult); err != nil {
		t.Fatalf("call(app-password-rotate) failed: %v", err)
	}
	if !rotateResult.OK || rotateResult.Message != "250405" {
		t.Fatalf("unexpected rotate result: %+v", rotateResult)
	}
	<-done
}
