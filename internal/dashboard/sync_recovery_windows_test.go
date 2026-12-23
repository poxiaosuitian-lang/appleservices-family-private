//go:build windows

package dashboard

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Laky-64/appleservices"
	"github.com/Laky-64/appleservices/internal/control"
	"github.com/Laky-64/appleservices/internal/hmesync"
)

func TestRecoveryOptInIdentityAndPersistence(t *testing.T) {
	s, err := New(Config{Dir: t.TempDir(), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer s.listener.Close()
	a := &Account{ID: "fixture", AppleID: "owner@example.test"}
	s.accounts = []*Account{a}
	cfg, err := s.changeSyncProfiles(syncProfileInput{Operation: "save", URL: "https://fixture.example.test", Token: strings.Repeat("k", 32)})
	if err != nil {
		t.Fatal(err)
	}
	profile := cfg.Profiles[0]
	update := func(enabled bool, address string) int {
		body, _ := json.Marshal(map[string]any{"profile_id": profile.ID, "url": address, "enabled": enabled})
		r := httptest.NewRequest("POST", s.URL()+"/api/sync-recovery?account=fixture", strings.NewReader(string(body)))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-App-Token", s.token)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w.Code
	}
	if update(true, "https://other.example.test") != 400 {
		t.Fatal("stale destination accepted")
	}
	if update(true, profile.URL) != 200 {
		t.Fatal("opt in failed")
	}
	restarted := &Server{config: s.config}
	restored, err := restarted.readSyncProfiles()
	if err != nil {
		t.Fatal(err)
	}
	profile = restored.Profiles[0]
	source := hmesync.SourceID(a.AppleID)
	if profile.RecoverySources[a.ID] != source {
		t.Fatal("identity binding did not persist")
	}
	job := hmesync.RecoveryJob{ID: "job1", SourceID: source}
	if _, reserved := s.reserveRecovery(profile, job); !reserved {
		t.Fatal("first job not reserved")
	}
	if outcome, reserved := s.reserveRecovery(profile, job); reserved || outcome != "failed" {
		t.Fatal("duplicate crash replay allowed")
	}
	s.finishRecovery(profile, job, "ready")
	if outcome, reserved := restarted.reserveRecovery(profile, job); reserved || outcome != "ready" {
		t.Fatal("completed job re-executed after restart")
	}
	if _, reserved := s.reserveRecovery(profile, hmesync.RecoveryJob{ID: "job2", SourceID: source}); reserved {
		t.Fatal("distinct jobs bypassed cooldown")
	}
	s.finishRecovery(profile, job, "verification_required")
	if outcome, reserved := s.reserveRecovery(profile, hmesync.RecoveryJob{ID: "job2", SourceID: source}); reserved || outcome != "verification_required" {
		t.Fatal("manual verification was retried")
	}
	if update(false, profile.URL) != 200 {
		t.Fatal("disable failed")
	}
	if _, reserved := s.reserveRecovery(profile, job); reserved {
		t.Fatal("disabled identity accepted")
	}
	if update(true, profile.URL) != 200 {
		t.Fatal("explicit resume failed")
	}
	if _, reserved := s.reserveRecovery(profile, job); !reserved {
		t.Fatal("explicit resume did not clear pause")
	}
	if _, err := s.changeSyncProfiles(syncProfileInput{Operation: "save", ID: profile.ID, URL: "https://new.example.test", Token: strings.Repeat("x", 32)}); err != nil {
		t.Fatal(err)
	}
	changed, _ := s.readSyncProfiles()
	if len(changed.Profiles[0].RecoverySources) != 0 {
		t.Fatal("authorization migrated to different destination")
	}
	if outcome := s.handleRecoveryJob(context.Background(), profile, job); outcome != "local_unavailable" {
		t.Fatal("stale task executed")
	}
}

func TestRecoveryJobCallsOnlyBoundWorkerAndDeduplicates(t *testing.T) {
	for _, state := range []string{"ready", "otp_required", "wrong_identity", "web_ready"} {
		t.Run(state, func(t *testing.T) {
			dir := t.TempDir()
			executable, _ := os.Executable()
			s, err := New(Config{Dir: dir, Worker: executable, Port: 0})
			if err != nil {
				t.Fatal(err)
			}
			defer s.listener.Close()
			a := &Account{ID: "fixture", AppleID: "owner@example.test", Dir: dir}
			s.accounts = []*Account{a}
			source := hmesync.SourceID(a.AppleID)
			cfg, err := s.changeSyncProfiles(syncProfileInput{Operation: "save", URL: "https://destination.example.test", Token: strings.Repeat("k", 32)})
			if err != nil {
				t.Fatal(err)
			}
			cfg.Profiles[0].RecoverySources = map[string]string{a.ID: source}
			if err := s.writeSyncProfiles(cfg); err != nil {
				t.Fatal(err)
			}
			p := cfg.Profiles[0]
			var calls atomic.Int32
			worker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				var action control.Action
				wantAction := "hme-server-login"
				if state == "web_ready" {
					wantAction = "hme-server-web-recover"
				}
				if r.URL.Path != "/action" || json.NewDecoder(r.Body).Decode(&action) != nil || action.Action != wantAction || action.Note != p.URL || action.Code != p.Token {
					t.Error("unexpected worker action")
				}
				if state == "web_ready" {
					var payload hmesync.WebRecoveryPayload
					if json.Unmarshal([]byte(action.Label), &payload) != nil || payload.SourceID != source || payload.ClientID != p.ID || payload.JobID != "job1" {
						t.Error("web task lost its lease binding")
					}
				}
				result := &hmesync.LoginResult{State: state, SourceID: source}
				if state == "web_ready" {
					result.State = "ready"
				}
				if state == "wrong_identity" {
					result.State = "ready"
					result.SourceID = "other"
				}
				json.NewEncoder(w).Encode(control.Result{OK: true, ServerLogin: result})
			}))
			defer worker.Close()
			for name, value := range map[string]any{
				"control.json": control.Record{PID: os.Getpid(), URL: worker.URL, Token: strings.Repeat("a", 64)},
				"runtime.json": Status{PID: os.Getpid(), Running: true, Authenticated: true},
			} {
				raw, _ := json.Marshal(value)
				if err := os.WriteFile(filepath.Join(dir, name), raw, 0600); err != nil {
					t.Fatal(err)
				}
			}
			job := hmesync.RecoveryJob{ID: "job1", SourceID: source}
			if state == "web_ready" {
				job.Kind = "web_session"
			}
			foreign := job
			foreign.SourceID = "other"
			if s.handleRecoveryJob(context.Background(), p, foreign) != "local_unavailable" || calls.Load() != 0 {
				t.Fatal("foreign account invoked worker")
			}
			expected := "ready"
			if state == "otp_required" {
				expected = "verification_required"
			}
			if state == "wrong_identity" {
				expected = "failed"
			}
			for i := 0; i < 2; i++ {
				if got := s.handleRecoveryJob(context.Background(), p, job); got != expected {
					t.Fatalf("outcome %s, want %s", got, expected)
				}
			}
			if calls.Load() != 1 {
				t.Fatal("job replay submitted another login")
			}
		})
	}
}

func TestRecoveryCanceledAndNoProfilesNeverContactsWorker(t *testing.T) {
	s := &Server{config: Config{Dir: t.TempDir()}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.runRecoveryListeners(ctx); close(done) }()
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("listener did not stop")
	}
	if waitRecovery(ctx, time.Hour) {
		t.Fatal("cancellation ignored")
	}
}

func TestRecoveryStatusDoesNotLeakAcrossDisabledAccounts(t *testing.T) {
	s, err := New(Config{Dir: t.TempDir(), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer s.listener.Close()
	s.accounts = []*Account{{ID: "enabled", AppleID: "one@example.test"}, {ID: "disabled", AppleID: "two@example.test"}}
	cfg, err := s.changeSyncProfiles(syncProfileInput{Operation: "save", URL: "https://fixture.example.test", Token: strings.Repeat("k", 32)})
	if err != nil {
		t.Fatal(err)
	}
	cfg.Profiles[0].RecoverySources = map[string]string{"enabled": hmesync.SourceID("one@example.test")}
	if err = s.writeSyncProfiles(cfg); err != nil {
		t.Fatal(err)
	}
	s.setRecoveryStatus(cfg.Profiles[0].ID, "listening", "waiting")
	for _, id := range []string{"enabled", "disabled"} {
		r := httptest.NewRequest("GET", s.URL()+"/api/sync-profiles?account="+id, nil)
		r.Header.Set("X-App-Token", s.token)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		var out struct {
			Profiles []syncProfilePublic `json:"profiles"`
		}
		if json.Unmarshal(w.Body.Bytes(), &out) != nil || len(out.Profiles) != 1 {
			t.Fatal("invalid profile response")
		}
		if (out.Profiles[0].RecoveryStatus != nil) != (id == "enabled") {
			t.Fatal("another account's listener was shown for disabled account")
		}
		if id == "enabled" && (out.Profiles[0].RecoveryEnabled == nil || !*out.Profiles[0].RecoveryEnabled) {
			t.Fatal("enabled account missing recovery_enabled=true")
		}
		if id == "disabled" && out.Profiles[0].RecoveryEnabled != nil {
			t.Fatal("unconfigured account should omit recovery_enabled so UI defaults to opt-in")
		}
	}
	// Explicit opt-out persists recovery_enabled=false while unconfigured accounts remain omitted.
	body, _ := json.Marshal(map[string]any{"profile_id": cfg.Profiles[0].ID, "url": cfg.Profiles[0].URL, "enabled": false})
	req := httptest.NewRequest("POST", s.URL()+"/api/sync-recovery?account=disabled", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-App-Token", s.token)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatal("explicit disable failed")
	}
	req = httptest.NewRequest("GET", s.URL()+"/api/sync-profiles?account=disabled", nil)
	req.Header.Set("X-App-Token", s.token)
	w = httptest.NewRecorder()
	s.ServeHTTP(w, req)
	var out struct {
		Profiles []syncProfilePublic `json:"profiles"`
	}
	if json.Unmarshal(w.Body.Bytes(), &out) != nil || len(out.Profiles) != 1 || out.Profiles[0].RecoveryEnabled == nil || *out.Profiles[0].RecoveryEnabled {
		t.Fatal("explicit opt-out did not return recovery_enabled=false")
	}
	if _, err := s.changeSyncProfiles(syncProfileInput{Operation: "save", ID: cfg.Profiles[0].ID, URL: "https://changed.example.test", Token: strings.Repeat("x", 32)}); err != nil {
		t.Fatal(err)
	}
	changed, _ := s.readSyncProfiles()
	if len(changed.Profiles[0].RecoveryDisabled) != 0 {
		t.Fatal("explicit opt-out leaked across changed destination URL")
	}
}

func TestRecoveryPrunesDeletedAndMismatchedAccounts(t *testing.T) {
	dir := t.TempDir()
	s, err := New(Config{Dir: dir, Worker: filepath.Join(dir, "missing-worker.exe"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer s.listener.Close()

	_, idKeep := s.addAccount(context.Background(), credentials{AppleID: "keep@example.test", Password: "pw1"})
	_, idDrop := s.addAccount(context.Background(), credentials{AppleID: "drop@example.test", Password: "pw2"})
	cfg, err := s.changeSyncProfiles(syncProfileInput{Operation: "save", URL: "https://fixture.example.test", Token: strings.Repeat("k", 32)})
	if err != nil {
		t.Fatal(err)
	}
	keepSrc := hmesync.SourceID("keep@example.test")
	dropSrc := hmesync.SourceID("drop@example.test")
	ghostSrc := hmesync.SourceID("ghost@example.test")
	cfg.Profiles[0].RecoverySources = map[string]string{
		idKeep:       keepSrc,
		idDrop:       dropSrc,
		"99-deleted": ghostSrc,
	}
	if err := s.writeSyncProfiles(cfg); err != nil {
		t.Fatal(err)
	}

	// Removing idDrop immediately strips it from RecoverySources.
	if res := s.removeAccount(context.Background(), idDrop); !res.OK {
		t.Fatalf("removeAccount failed: %+v", res)
	}
	afterRemove, err := s.readSyncProfiles()
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := afterRemove.Profiles[0].RecoverySources[idDrop]; exists {
		t.Fatal("removeAccount left deleted account in RecoverySources")
	}

	// pruneStaleRecoveryProfiles strips pre-existing ghost/deleted entries while preserving idKeep.
	pruned, err := s.pruneStaleRecoveryProfiles()
	if err != nil {
		t.Fatal(err)
	}
	gotSources := pruned.Profiles[0].RecoverySources
	if len(gotSources) != 1 || gotSources[idKeep] != keepSrc {
		t.Fatalf("unexpected pruned RecoverySources: %+v", gotSources)
	}
}

type fakeRecoveryClient struct {
	badSource string
	job       *hmesync.RecoveryJob
	completed chan string
}

type availabilityRecoveryClient struct {
	calls   chan []string
	replies chan error
	closed  chan struct{}
}

func (f *availabilityRecoveryClient) Wait(ctx context.Context, _, _, _ string, sources []string) (*hmesync.RecoveryJob, error) {
	select {
	case f.calls <- append([]string(nil), sources...):
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	select {
	case err := <-f.replies:
		return nil, err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
func (*availabilityRecoveryClient) Complete(context.Context, string, string, string, hmesync.RecoveryJob, string) error {
	return nil
}
func (f *availabilityRecoveryClient) Close() { close(f.closed) }

func TestRecoveryListenerTracksAccountAvailability(t *testing.T) {
	dir := t.TempDir()
	account := &Account{ID: "availability", AppleID: "owner@example.test", Dir: dir}
	source := hmesync.SourceID(account.AppleID)
	profile := syncProfile{ID: "fixture", RecoverySources: map[string]string{account.ID: source}}
	fake := &availabilityRecoveryClient{calls: make(chan []string, 1), replies: make(chan error, 1), closed: make(chan struct{})}
	server := &Server{accounts: []*Account{account}, newRecoveryClient: func() recoveryClient { return fake }}
	writeState := func(state string) {
		t.Helper()
		data, _ := json.Marshal(Status{State: state})
		if err := os.WriteFile(filepath.Join(dir, "runtime.json"), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeState("account_locked")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); server.listenRecovery(ctx, profile) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Error("listener did not stop")
		}
	})
	waitPaused := func() {
		t.Helper()
		deadline := time.NewTimer(4 * time.Second)
		defer deadline.Stop()
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		for {
			if status, ok := server.recoveryStatus.Load(profile.ID); ok && status.(recoveryStatus).State == "disconnected" {
				return
			}
			select {
			case <-fake.closed:
				t.Fatal("listener exited while a registered account was temporarily locked")
			case <-fake.calls:
				t.Fatal("listener sent a wait request for a locked account")
			case <-ticker.C:
			case <-deadline.C:
				t.Fatal("listener did not pause for the locked account")
			}
		}
	}
	waitCall := func() {
		t.Helper()
		select {
		case sources := <-fake.calls:
			if len(sources) != 1 || sources[0] != source {
				t.Fatal("listener resumed with the wrong account")
			}
		case <-done:
			t.Fatal("listener exited instead of resuming")
		case <-time.After(4 * time.Second):
			t.Fatal("listener did not resume after account recovery")
		}
	}
	waitPaused()
	writeState("stopped")
	waitCall()
	// A terminal state after a successful long poll must be checked again.
	writeState("account_disabled")
	fake.replies <- nil
	waitPaused()
	writeState("stopped")
	waitCall()
	// An invalid server key remains a terminal listener error until config changes.
	fake.replies <- hmesync.ErrSyncUnauthorized
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("unauthorized listener did not stop")
	}
}

func (f *fakeRecoveryClient) Wait(ctx context.Context, _, _, _ string, sources []string) (*hmesync.RecoveryJob, error) {
	for _, s := range sources {
		if s == f.badSource {
			return nil, hmesync.ErrRecoveryBinding
		}
	}
	if f.job != nil {
		for _, s := range sources {
			if s == f.job.SourceID {
				out := *f.job
				f.job = nil
				return &out, nil
			}
		}
	}
	<-ctx.Done()
	return nil, ctx.Err()
}
func (f *fakeRecoveryClient) Complete(_ context.Context, _, _, _ string, _ hmesync.RecoveryJob, outcome string) error {
	f.completed <- outcome
	return nil
}
func (f *fakeRecoveryClient) Close() {}

func TestRecoveryListenerIsolatesUnboundSourceOn409(t *testing.T) {
	dir := t.TempDir()
	executable, _ := os.Executable()
	s, err := New(Config{Dir: dir, Worker: executable, Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer s.listener.Close()

	goodDir := filepath.Join(dir, "good")
	badDir := filepath.Join(dir, "bad")
	_ = os.MkdirAll(goodDir, 0700)
	_ = os.MkdirAll(badDir, 0700)
	goodAcc := &Account{ID: "01-good", AppleID: "good@example.test", Dir: goodDir}
	badAcc := &Account{ID: "02-bad", AppleID: "bad@example.test", Dir: badDir}
	s.accounts = []*Account{goodAcc, badAcc}

	goodSrc := hmesync.SourceID(goodAcc.AppleID)
	badSrc := hmesync.SourceID(badAcc.AppleID)
	cfg, err := s.changeSyncProfiles(syncProfileInput{Operation: "save", URL: "https://destination.example.test", Token: strings.Repeat("k", 32)})
	if err != nil {
		t.Fatal(err)
	}
	cfg.Profiles[0].RecoverySources = map[string]string{
		goodAcc.ID: goodSrc,
		badAcc.ID:  badSrc,
	}
	if err := s.writeSyncProfiles(cfg); err != nil {
		t.Fatal(err)
	}

	worker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(control.Result{OK: true, ServerLogin: &hmesync.LoginResult{State: "ready", SourceID: goodSrc}})
	}))
	defer worker.Close()
	for name, value := range map[string]any{
		"control.json": control.Record{PID: os.Getpid(), URL: worker.URL, Token: strings.Repeat("a", 64)},
		"runtime.json": Status{PID: os.Getpid(), Running: true, Authenticated: true},
	} {
		raw, _ := json.Marshal(value)
		if err := os.WriteFile(filepath.Join(goodDir, name), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}

	fake := &fakeRecoveryClient{
		badSource: badSrc,
		job:       &hmesync.RecoveryJob{ID: "job-good-1", Lease: strings.Repeat("a", 64), SourceID: goodSrc, Kind: "apple_login"},
		completed: make(chan string, 2),
	}
	s.newRecoveryClient = func() recoveryClient { return fake }

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); s.listenRecovery(ctx, cfg.Profiles[0]) }()

	select {
	case outcome := <-fake.completed:
		if outcome != "ready" {
			t.Fatalf("expected recovery outcome ready after isolating 409 source, got %q", outcome)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for recovery listener to isolate 409 source and process healthy job")
	}
	cancel()
	<-done
}

func writeRecoverySavedSessionFixture(t *testing.T, dir, appleID string) {
	t.Helper()
	raw, _ := json.Marshal(appleservices.Session{
		AppleID:             appleID,
		DSID:                "1234567890",
		DeviceIdentityToken: "synthetic-device-token",
		Tokens: map[string]string{
			"com.apple.gs.idms.pet":     "pet-token",
			"com.apple.gs.idms.hb":      "hb-token",
			"com.apple.gs.appleid.auth": "auth-token",
		},
	})
	if err := os.WriteFile(filepath.Join(dir, "session.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestRecoveryJobAutoLogsInOfflineAccountBeforeServerRecovery(t *testing.T) {
	oldInitial := recoveryInitialWaitWindow
	oldTimeout := recoveryAutoLoginTimeout
	oldGrace := recoveryLaunchGrace
	oldPoll := recoveryPollInterval
	oldCooldown := recoveryAutoLoginCooldown
	recoveryInitialWaitWindow = 100 * time.Millisecond
	recoveryAutoLoginTimeout = 2 * time.Second
	recoveryLaunchGrace = 200 * time.Millisecond
	recoveryPollInterval = 10 * time.Millisecond
	recoveryAutoLoginCooldown = 5 * time.Minute
	defer func() {
		recoveryInitialWaitWindow = oldInitial
		recoveryAutoLoginTimeout = oldTimeout
		recoveryLaunchGrace = oldGrace
		recoveryPollInterval = oldPoll
		recoveryAutoLoginCooldown = oldCooldown
	}()

	setup := func(t *testing.T, jobKind string, initialStatus Status, withSavedSession bool) (*Server, syncProfile, *Account, string, *atomic.Int32, *atomic.Int32, *bool) {
		t.Helper()
		dir := t.TempDir()
		executable, _ := os.Executable()
		s, err := New(Config{Dir: dir, Worker: executable, Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.listener.Close() })
		acctDir := filepath.Join(dir, "07-account")
		if err := os.MkdirAll(acctDir, 0700); err != nil {
			t.Fatal(err)
		}
		acc := &Account{ID: "07-account", AppleID: "owner@example.test", Dir: acctDir}
		s.accounts = []*Account{acc}
		source := hmesync.SourceID(acc.AppleID)
		cfg, err := s.changeSyncProfiles(syncProfileInput{Operation: "save", URL: "https://destination.example.test", Token: strings.Repeat("k", 32)})
		if err != nil {
			t.Fatal(err)
		}
		cfg.Profiles[0].RecoverySources = map[string]string{acc.ID: source}
		if err := s.writeSyncProfiles(cfg); err != nil {
			t.Fatal(err)
		}
		if withSavedSession {
			writeRecoverySavedSessionFixture(t, acctDir, acc.AppleID)
		}
		rawStatus, _ := json.Marshal(initialStatus)
		if err := os.WriteFile(filepath.Join(acctDir, "runtime.json"), rawStatus, 0600); err != nil {
			t.Fatal(err)
		}
		var workerCalls, startCalls atomic.Int32
		var gotResume bool
		worker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			workerCalls.Add(1)
			var action control.Action
			want := "hme-server-login"
			if jobKind == "web_session" {
				want = "hme-server-web-recover"
			}
			if json.NewDecoder(r.Body).Decode(&action) != nil || action.Action != want {
				t.Errorf("unexpected worker action: %#v want %s", action, want)
			}
			json.NewEncoder(w).Encode(control.Result{OK: true, ServerLogin: &hmesync.LoginResult{State: "ready", SourceID: source}})
		}))
		t.Cleanup(worker.Close)
		rawCtrl, _ := json.Marshal(control.Record{PID: os.Getpid(), URL: worker.URL, Token: strings.Repeat("a", 64)})
		if err := os.WriteFile(filepath.Join(acctDir, "control.json"), rawCtrl, 0600); err != nil {
			t.Fatal(err)
		}
		return s, cfg.Profiles[0], acc, source, &workerCalls, &startCalls, &gotResume
	}

	t.Run("offline-failed-account-auto-logs-in-and-completes-native-recovery", func(t *testing.T) {
		s, p, acc, source, workerCalls, startCalls, gotResume := setup(t, "apple_login", Status{State: "failed", Running: false, Authenticated: false}, true)
		s.startRecoveryAccount = func(_ context.Context, a *Account, resume bool) control.Result {
			startCalls.Add(1)
			*gotResume = resume
			go func() {
				time.Sleep(30 * time.Millisecond)
				online, _ := json.Marshal(Status{PID: os.Getpid(), State: "online", Running: true, Authenticated: true, UpdatedAt: time.Now().UTC()})
				_ = os.WriteFile(filepath.Join(a.Dir, "runtime.json"), online, 0600)
			}()
			return control.Result{OK: true, Message: "正在恢复已保存的 Apple 登录会话"}
		}
		got := s.handleRecoveryJob(context.Background(), p, hmesync.RecoveryJob{ID: "job-auto-1", SourceID: source, Kind: "apple_login"})
		if got != "ready" {
			t.Fatalf("expected outcome ready after auto-login, got %q", got)
		}
		if startCalls.Load() != 1 || !*gotResume || workerCalls.Load() != 1 {
			t.Fatalf("unexpected counts: startCalls=%d resume=%t workerCalls=%d", startCalls.Load(), *gotResume, workerCalls.Load())
		}
		_ = acc
	})

	t.Run("offline-account-auto-logs-in-for-web-session-recovery", func(t *testing.T) {
		s, p, _, source, workerCalls, startCalls, _ := setup(t, "web_session", Status{State: "stopped", Running: false, Authenticated: false}, true)
		s.startRecoveryAccount = func(_ context.Context, a *Account, _ bool) control.Result {
			startCalls.Add(1)
			online, _ := json.Marshal(Status{PID: os.Getpid(), State: "online", Running: true, Authenticated: true, UpdatedAt: time.Now().UTC()})
			_ = os.WriteFile(filepath.Join(a.Dir, "runtime.json"), online, 0600)
			return control.Result{OK: true}
		}
		got := s.handleRecoveryJob(context.Background(), p, hmesync.RecoveryJob{ID: "job-web-1", Lease: strings.Repeat("b", 64), SourceID: source, Kind: "web_session"})
		if got != "ready" || startCalls.Load() != 1 || workerCalls.Load() != 1 {
			t.Fatalf("web auto-login recovery failed: got=%q startCalls=%d workerCalls=%d", got, startCalls.Load(), workerCalls.Load())
		}
	})

	t.Run("running-reconnect-required-account-auto-restarts-and-recovers", func(t *testing.T) {
		s, p, _, source, workerCalls, startCalls, _ := setup(t, "apple_login", Status{PID: os.Getpid(), State: "reconnect_required", Running: true, Authenticated: false}, true)
		s.startRecoveryAccount = func(_ context.Context, a *Account, _ bool) control.Result {
			startCalls.Add(1)
			online, _ := json.Marshal(Status{PID: os.Getpid(), State: "online", Running: true, Authenticated: true, UpdatedAt: time.Now().UTC()})
			_ = os.WriteFile(filepath.Join(a.Dir, "runtime.json"), online, 0600)
			return control.Result{OK: true}
		}
		got := s.handleRecoveryJob(context.Background(), p, hmesync.RecoveryJob{ID: "job-reconn-1", SourceID: source, Kind: "apple_login"})
		if got != "ready" || startCalls.Load() != 1 || workerCalls.Load() != 1 {
			t.Fatalf("stuck reconnect_required recovery failed: got=%q startCalls=%d workerCalls=%d", got, startCalls.Load(), workerCalls.Load())
		}
	})

	t.Run("restricted-account-never-auto-starts", func(t *testing.T) {
		s, p, _, source, workerCalls, startCalls, _ := setup(t, "apple_login", Status{State: "account_inactive", Running: false, Authenticated: false}, true)
		s.startRecoveryAccount = func(context.Context, *Account, bool) control.Result {
			startCalls.Add(1)
			return control.Result{OK: true}
		}
		got := s.handleRecoveryJob(context.Background(), p, hmesync.RecoveryJob{ID: "job-restr-1", SourceID: source})
		if got != "local_unavailable" || startCalls.Load() != 0 || workerCalls.Load() != 0 {
			t.Fatalf("restricted account should not auto-start: got=%q startCalls=%d workerCalls=%d", got, startCalls.Load(), workerCalls.Load())
		}
	})

	t.Run("manual-verification-account-never-auto-restarts", func(t *testing.T) {
		s, p, _, source, workerCalls, startCalls, _ := setup(t, "apple_login", Status{PID: os.Getpid(), State: "awaiting_sms", Running: true, Authenticated: false, VerificationRequired: true}, true)
		s.startRecoveryAccount = func(context.Context, *Account, bool) control.Result {
			startCalls.Add(1)
			return control.Result{OK: true}
		}
		got := s.handleRecoveryJob(context.Background(), p, hmesync.RecoveryJob{ID: "job-otp-1", SourceID: source})
		if got != "local_unavailable" || startCalls.Load() != 0 || workerCalls.Load() != 0 {
			t.Fatalf("awaiting_sms account should not auto-restart: got=%q startCalls=%d workerCalls=%d", got, startCalls.Load(), workerCalls.Load())
		}
	})

	t.Run("failed-auto-login-obeys-per-account-cooldown", func(t *testing.T) {
		s, p, _, source, workerCalls, startCalls, _ := setup(t, "apple_login", Status{State: "failed", Running: false, Authenticated: false}, true)
		s.startRecoveryAccount = func(context.Context, *Account, bool) control.Result {
			startCalls.Add(1)
			return control.Result{OK: false, Message: "failed"}
		}
		for i := 0; i < 2; i++ {
			got := s.handleRecoveryJob(context.Background(), p, hmesync.RecoveryJob{ID: "job-cool-1", SourceID: source})
			if got != "local_unavailable" {
				t.Fatalf("attempt %d: expected local_unavailable, got %q", i, got)
			}
		}
		if startCalls.Load() != 1 || workerCalls.Load() != 0 {
			t.Fatalf("cooldown did not prevent repeated auto-login: startCalls=%d workerCalls=%d", startCalls.Load(), workerCalls.Load())
		}
	})
}
