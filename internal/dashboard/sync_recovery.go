package dashboard

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"time"

	"github.com/Laky-64/appleservices/internal/accountstate"
	"github.com/Laky-64/appleservices/internal/control"
	"github.com/Laky-64/appleservices/internal/hmesync"
)

var (
	recoveryAutoLoginCooldown = 5 * time.Minute
	recoveryInitialWaitWindow = 20 * time.Second
	recoveryAutoLoginTimeout  = 75 * time.Second
	recoveryLaunchGrace       = 8 * time.Second
	recoveryPollInterval      = 500 * time.Millisecond
)

type recoveryClient interface {
	Wait(ctx context.Context, base, token, clientID string, sources []string) (*hmesync.RecoveryJob, error)
	Complete(ctx context.Context, base, token, clientID string, job hmesync.RecoveryJob, outcome string) error
	Close()
}

// Sources bind opt-in to both the account ID and its verified login identity.
// They live inside the DPAPI-encrypted server profile, never browser storage.
type recoveryAttempt struct {
	JobID       string    `json:"job_id"`
	Outcome     string    `json:"outcome"`
	NextAllowed time.Time `json:"next_allowed"`
}
type recoveryStatus struct {
	State     string    `json:"state"`
	Message   string    `json:"message"`
	UpdatedAt time.Time `json:"updated_at"`
}

func (s *Server) setRecoveryStatus(profileID, state, message string) {
	s.recoveryStatus.Store(profileID, recoveryStatus{state, message, time.Now().UTC()})
}
func (s *Server) serveSyncRecovery(w http.ResponseWriter, r *http.Request) {
	var input struct {
		ProfileID string `json:"profile_id"`
		URL       string `json:"url"`
		Enabled   bool   `json:"enabled"`
	}
	if !readJSON(w, r, &input) {
		return
	}
	account := s.lookup(r.URL.Query().Get("account"))
	if account == nil {
		http.Error(w, `{"message":"账号不存在"}`, 400)
		return
	}
	s.syncProfilesMu.Lock()
	defer s.syncProfilesMu.Unlock()
	value, err := s.readSyncProfiles()
	if err != nil {
		http.Error(w, `{"message":"无法读取服务器配置"}`, 400)
		return
	}
	for i := range value.Profiles {
		p := &value.Profiles[i]
		if p.ID != input.ProfileID || p.URL != input.URL {
			continue
		}
		if p.RecoverySources == nil {
			p.RecoverySources = map[string]string{}
		}
		sourceID := hmesync.SourceID(account.AppleID)
		if input.Enabled {
			p.RecoverySources[account.ID] = sourceID
			delete(p.RecoveryDisabled, account.ID)
			delete(p.RecoveryHandled, sourceID)
			delete(p.RecoveryHandled, sourceID+":web")
		} else {
			delete(p.RecoverySources, account.ID)
			if p.RecoveryDisabled == nil {
				p.RecoveryDisabled = map[string]string{}
			}
			p.RecoveryDisabled[account.ID] = sourceID
		}
		p.RecoveryRevision++
		if s.writeSyncProfiles(value) != nil {
			http.Error(w, `{"message":"无法保存按需恢复配置"}`, 400)
			return
		}
		json.NewEncoder(w).Encode(map[string]bool{"ok": true, "enabled": input.Enabled})
		return
	}
	http.Error(w, `{"message":"服务器配置已更改，请重新打开窗口"}`, 400)
}

func (s *Server) pruneRemovedAccountRecovery(accountID, sourceID string) {
	if accountID == "" && sourceID == "" {
		return
	}
	s.syncProfilesMu.Lock()
	defer s.syncProfilesMu.Unlock()
	cfg, err := s.readSyncProfiles()
	if err != nil {
		return
	}
	changed := false
	for i := range cfg.Profiles {
		p := &cfg.Profiles[i]
		profileChanged := false
		if accountID != "" {
			if old, ok := p.RecoverySources[accountID]; ok {
				delete(p.RecoverySources, accountID)
				if old != "" {
					delete(p.RecoveryHandled, old)
					delete(p.RecoveryHandled, old+":web")
				}
				profileChanged = true
			}
			if _, ok := p.RecoveryDisabled[accountID]; ok {
				delete(p.RecoveryDisabled, accountID)
				profileChanged = true
			}
		}
		if sourceID != "" {
			for id, src := range p.RecoverySources {
				if src == sourceID {
					delete(p.RecoverySources, id)
					profileChanged = true
				}
			}
			if _, ok := p.RecoveryHandled[sourceID]; ok {
				delete(p.RecoveryHandled, sourceID)
				profileChanged = true
			}
			if _, ok := p.RecoveryHandled[sourceID+":web"]; ok {
				delete(p.RecoveryHandled, sourceID+":web")
				profileChanged = true
			}
		}
		if profileChanged {
			p.RecoveryRevision++
			changed = true
		}
	}
	if changed {
		_ = s.writeSyncProfiles(cfg)
	}
}

func (s *Server) pruneStaleRecoveryProfiles() (syncProfiles, error) {
	s.syncProfilesMu.Lock()
	defer s.syncProfilesMu.Unlock()
	config, err := s.readSyncProfiles()
	if err != nil {
		return config, err
	}
	changed := false
	for i := range config.Profiles {
		p := &config.Profiles[i]
		profileChanged := false
		for id, src := range p.RecoverySources {
			acc := s.lookup(id)
			if acc == nil || hmesync.SourceID(acc.AppleID) != src {
				delete(p.RecoverySources, id)
				delete(p.RecoveryHandled, src)
				delete(p.RecoveryHandled, src+":web")
				profileChanged = true
			}
		}
		for id, src := range p.RecoveryDisabled {
			acc := s.lookup(id)
			if acc == nil || hmesync.SourceID(acc.AppleID) != src {
				delete(p.RecoveryDisabled, id)
				profileChanged = true
			}
		}
		if profileChanged {
			p.RecoveryRevision++
			changed = true
		}
	}
	if changed {
		_ = s.writeSyncProfiles(config)
	}
	return config, nil
}

// The timer only reconciles local configuration and long-lived wait requests.
// No timer in this service performs an Apple status check or sign-in.
func (s *Server) runRecoveryListeners(ctx context.Context) {
	type running struct {
		signature string
		cancel    context.CancelFunc
		done      chan struct{}
	}
	active := map[string]running{}
	defer func() {
		for _, v := range active {
			v.cancel()
		}
	}()
	reconcile := func() {
		config, err := s.pruneStaleRecoveryProfiles()
		if err != nil {
			return
		}
		wanted := map[string]syncProfile{}
		for _, p := range config.Profiles {
			if len(p.RecoverySources) > 0 {
				wanted[p.ID] = p
			}
		}
		for id, v := range active {
			p, ok := wanted[id]
			p.RecoveryHandled = nil
			raw, _ := json.Marshal(p)
			if !ok || v.signature != string(raw) {
				v.cancel()
				select {
				case <-v.done:
					delete(active, id)
				default:
				}
				continue
			}
		}
		for id, p := range wanted {
			if _, ok := active[id]; ok {
				continue
			}
			p.RecoveryHandled = nil
			raw, _ := json.Marshal(p)
			child, cancel := context.WithCancel(ctx)
			done := make(chan struct{})
			active[id] = running{string(raw), cancel, done}
			go func(p syncProfile) { defer close(done); s.listenRecovery(child, p) }(p)
		}
	}
	reconcile()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			reconcile()
		}
	}
}

func (s *Server) recoverySourcesForProfile(p syncProfile) []string {
	seen := make(map[string]bool, len(p.RecoverySources))
	sources := make([]string, 0, len(p.RecoverySources))
	for id, source := range p.RecoverySources {
		acc := s.lookup(id)
		if acc == nil || hmesync.SourceID(acc.AppleID) != source || seen[source] || s.accountBlockedFromAutoResume(acc) {
			continue
		}
		seen[source] = true
		sources = append(sources, source)
	}
	sort.Strings(sources)
	return sources
}

func (s *Server) processRecoveryJob(ctx context.Context, client recoveryClient, p syncProfile, job hmesync.RecoveryJob) bool {
	s.setRecoveryStatus(p.ID, "recovering", "正在响应服务器请求，恢复 Apple 登录")
	outcome := s.handleRecoveryJob(ctx, p, job)
	if ctx.Err() != nil {
		return false
	}
	ackCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	err := client.Complete(ackCtx, p.URL, p.Token, p.ID, job, outcome)
	cancel()
	if err != nil {
		s.setRecoveryStatus(p.ID, "disconnected", "恢复结果未获服务器确认，不重复提交登录")
		return waitRecovery(ctx, 30*time.Second)
	}
	message := "服务器登录已恢复"
	switch outcome {
	case "verification_required":
		message = "Apple 要求人工验证，请打开同步窗口完成验证"
	case "failed":
		message = "登录恢复失败，等待服务器处理"
	case "local_unavailable":
		message = "本机账号离线或正在处理其他请求"
	}
	s.setRecoveryStatus(p.ID, outcome, message)
	return waitRecovery(ctx, time.Second)
}

func (s *Server) listenRecovery(ctx context.Context, p syncProfile) {
	var client recoveryClient
	if s.newRecoveryClient != nil {
		client = s.newRecoveryClient()
	} else {
		client = hmesync.NewRecoveryClient()
	}
	defer client.Close()
	skippedUntil := map[string]time.Time{}
	failures := 0
	for ctx.Err() == nil {
		// Availability can change without a profile edit. Keep an idle listener
		// alive for temporarily restricted accounts and refresh before each wait.
		allSources := s.recoverySourcesForProfile(p)
		if len(allSources) == 0 {
			s.setRecoveryStatus(p.ID, "disconnected", "账号暂不可用，恢复后继续监听")
			if !waitRecovery(ctx, 2*time.Second) {
				return
			}
			continue
		}
		now := time.Now()
		activeSources := make([]string, 0, len(allSources))
		for _, source := range allSources {
			if until, skipped := skippedUntil[source]; skipped && now.Before(until) {
				continue
			}
			activeSources = append(activeSources, source)
		}
		if len(activeSources) == 0 {
			s.setRecoveryStatus(p.ID, "disconnected", hmesync.ErrRecoveryBinding.Error())
			if !waitRecovery(ctx, time.Minute) {
				return
			}
			clear(skippedUntil)
			continue
		}
		s.setRecoveryStatus(p.ID, "listening", "等待服务器登录恢复任务")
		job, err := client.Wait(ctx, p.URL, p.Token, p.ID, activeSources)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			if errors.Is(err, hmesync.ErrSyncUnauthorized) {
				s.setRecoveryStatus(p.ID, "disconnected", err.Error())
				return
			}
			if errors.Is(err, hmesync.ErrRecoveryBinding) {
				if len(activeSources) > 1 {
					// One account deleted or unsynced on the remote server must never
					// block dual-channel recovery for the remaining healthy accounts.
					validCount := 0
					for _, src := range activeSources {
						if ctx.Err() != nil {
							return
						}
						probeCtx, probeCancel := context.WithTimeout(ctx, 2*time.Second)
						probeJob, probeErr := client.Wait(probeCtx, p.URL, p.Token, p.ID, []string{src})
						probeCancel()
						if errors.Is(probeErr, hmesync.ErrRecoveryBinding) {
							skippedUntil[src] = time.Now().Add(5 * time.Minute)
							continue
						}
						validCount++
						if probeErr == nil && probeJob != nil {
							if !s.processRecoveryJob(ctx, client, p, *probeJob) {
								return
							}
						}
					}
					if validCount > 0 {
						failures = 0
						continue
					}
				}
				s.setRecoveryStatus(p.ID, "disconnected", err.Error())
				if !waitRecovery(ctx, time.Minute) {
					return
				}
				continue
			}
			failures++
			s.setRecoveryStatus(p.ID, "disconnected", err.Error())
			if !waitRecovery(ctx, time.Duration(1<<min(failures, 6))*time.Second) {
				return
			}
			continue
		}
		failures = 0
		if job == nil {
			if !waitRecovery(ctx, time.Second) {
				return
			}
			continue
		}
		if !s.processRecoveryJob(ctx, client, p, *job) {
			return
		}
	}
}
func waitRecovery(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (s *Server) handleRecoveryJob(ctx context.Context, p syncProfile, job hmesync.RecoveryJob) string {
	// Serialize assisted logins with manual sync. Never interrupt an active OTP.
	if !s.syncActionMu.TryLock() {
		return "local_unavailable"
	}
	defer s.syncActionMu.Unlock()
	var account *Account
	for id, source := range p.RecoverySources {
		if source == job.SourceID {
			a := s.lookup(id)
			if a != nil && hmesync.SourceID(a.AppleID) == source {
				account = a
				break
			}
		}
	}
	if account == nil {
		return "local_unavailable"
	}
	s.syncProfilesMu.Lock()
	latest, err := s.readSyncProfiles()
	s.syncProfilesMu.Unlock()
	permitted := false
	if err == nil {
		for _, current := range latest.Profiles {
			if current.ID == p.ID && current.URL == p.URL && current.Token == p.Token && current.RecoverySources[account.ID] == job.SourceID {
				permitted = true
			}
		}
	}
	if !permitted || ctx.Err() != nil {
		return "local_unavailable"
	}
	if !s.ensureAccountOnlineForRecovery(ctx, p, account) {
		return "local_unavailable"
	}
	previous, reserved := s.reserveRecovery(p, job)
	if !reserved {
		return previous
	}
	outcome := "failed"
	defer func() { s.finishRecovery(p, job, outcome) }()
	actionCtx, cancel := context.WithTimeout(ctx, 185*time.Second)
	defer cancel()
	var result control.Result
	action := control.Action{Action: "hme-server-login", Note: p.URL, Code: p.Token}
	if job.Kind == "web_session" {
		metadata, _ := json.Marshal(hmesync.WebRecoveryPayload{Version: 1, ClientID: p.ID, JobID: job.ID, Lease: job.Lease, SourceID: job.SourceID})
		action.Action = "hme-server-web-recover"
		action.Label = string(metadata)
	}
	if s.callFor(actionCtx, account.Dir, "/action", action, &result) != nil {
		return "failed"
	}
	if result.OK && result.ServerLogin != nil && result.ServerLogin.State == "ready" && result.ServerLogin.SourceID == job.SourceID {
		outcome = "ready"
		return outcome
	}
	if result.Stage == "web-verification-required" || result.ServerLogin != nil && result.ServerLogin.State == "otp_required" {
		outcome = "verification_required"
		return outcome
	}
	if reason, rotate := isProxyActionFailure(action.Action, result); rotate {
		rotCtx, rotCancel := context.WithTimeout(ctx, 30*time.Second)
		_ = s.maybeRotateProxyForAccountFailure(rotCtx, account, reason)
		rotCancel()
	}
	return "failed"
}

func (s *Server) reserveRecovery(p syncProfile, job hmesync.RecoveryJob) (string, bool) {
	s.syncProfilesMu.Lock()
	defer s.syncProfilesMu.Unlock()
	cfg, err := s.readSyncProfiles()
	if err != nil {
		return "failed", false
	}
	for i := range cfg.Profiles {
		current := &cfg.Profiles[i]
		if current.ID != p.ID || current.URL != p.URL || current.Token != p.Token {
			continue
		}
		allowed := false
		for _, source := range current.RecoverySources {
			if source == job.SourceID {
				allowed = true
			}
		}
		if !allowed {
			return "local_unavailable", false
		}
		if current.RecoveryHandled == nil {
			current.RecoveryHandled = map[string]recoveryAttempt{}
		}
		key := recoveryAttemptKey(job)
		previous := current.RecoveryHandled[key]
		if previous.JobID == job.ID {
			return previous.Outcome, false
		}
		if previous.Outcome == "verification_required" {
			return "verification_required", false
		}
		if time.Now().Before(previous.NextAllowed) {
			return "local_unavailable", false
		}
		current.RecoveryHandled[key] = recoveryAttempt{job.ID, "failed", time.Now().Add(5 * time.Minute)}
		if s.writeSyncProfiles(cfg) != nil {
			return "failed", false
		}
		return "", true
	}
	return "local_unavailable", false
}
func (s *Server) finishRecovery(p syncProfile, job hmesync.RecoveryJob, outcome string) {
	s.syncProfilesMu.Lock()
	defer s.syncProfilesMu.Unlock()
	cfg, err := s.readSyncProfiles()
	if err != nil {
		return
	}
	for i := range cfg.Profiles {
		current := &cfg.Profiles[i]
		if current.ID != p.ID || current.URL != p.URL || current.Token != p.Token {
			continue
		}
		key := recoveryAttemptKey(job)
		attempt := current.RecoveryHandled[key]
		if attempt.JobID != job.ID {
			return
		}
		attempt.Outcome = outcome
		current.RecoveryHandled[key] = attempt
		if s.writeSyncProfiles(cfg) != nil {
			s.setRecoveryStatus(p.ID, "failed", "恢复结果保存失败，请检查本机配置")
		}
		return
	}
}

func recoveryAttemptKey(job hmesync.RecoveryJob) string {
	if job.Kind == "web_session" {
		return job.SourceID + ":web"
	}
	return job.SourceID
}

func isRecoveryManualVerificationStatus(status Status) bool {
	if status.VerificationRequired {
		return true
	}
	switch status.State {
	case "verification_required", "awaiting_device_code", "awaiting_sms", "awaiting_existing_sms", "awaiting_account_validation":
		return true
	default:
		return false
	}
}

func isRecoveryInProgressState(state string) bool {
	switch state {
	case "", "starting", "initializing", "signing_in", "auto_reconnecting":
		return true
	default:
		return false
	}
}

func (s *Server) allowRecoveryAutoLogin(account *Account) bool {
	if account == nil || account.ID == "" {
		return false
	}
	now := s.proxyNow()
	if prev, ok := s.recoveryAutoLoginAt.Load(account.ID); ok {
		if ts, ok := prev.(time.Time); ok && now.Sub(ts) < recoveryAutoLoginCooldown {
			return false
		}
	}
	s.recoveryAutoLoginAt.Store(account.ID, now)
	return true
}

// ensureAccountOnlineForRecovery ensures the bound local account worker is
// running and authenticated before dispatching a server recovery action.
// If the local account is offline or stuck unauthenticated (and not restricted
// or awaiting manual verification), it automatically launches a bounded
// saved-session / saved-password login and waits for it to come online.
func (s *Server) ensureAccountOnlineForRecovery(ctx context.Context, p syncProfile, account *Account) bool {
	if account == nil || ctx.Err() != nil {
		return false
	}
	isLaunching := func() bool {
		account.mu.Lock()
		defer account.mu.Unlock()
		return account.launching
	}

	status := s.accountStatus(account)
	if status.Running && status.Authenticated {
		return true
	}
	if s.accountBlockedFromAutoResume(account) || accountstate.Restricted(status.State) || isRecoveryManualVerificationStatus(status) {
		return false
	}

	// Phase 1: if the worker is already launching or mid-login, wait briefly first.
	if isLaunching() || (status.Running && isRecoveryInProgressState(status.State)) {
		deadline := time.Now().Add(recoveryInitialWaitWindow)
		for (!status.Running || !status.Authenticated) && time.Now().Before(deadline) && ctx.Err() == nil {
			if s.accountBlockedFromAutoResume(account) || accountstate.Restricted(status.State) || isRecoveryManualVerificationStatus(status) {
				return false
			}
			if !isLaunching() && (!status.Running || !isRecoveryInProgressState(status.State)) {
				break
			}
			if !waitRecovery(ctx, recoveryPollInterval) {
				return false
			}
			status = s.accountStatus(account)
		}
		if status.Running && status.Authenticated {
			return true
		}
		if s.accountBlockedFromAutoResume(account) || accountstate.Restricted(status.State) || isRecoveryManualVerificationStatus(status) {
			return false
		}
	}

	// Phase 2: local account is offline or stuck unauthenticated; automatically
	// restore/re-login using saved credentials if permitted and off cooldown.
	if ctx.Err() != nil {
		return false
	}
	canResume := savedLoginReady(account.Dir, account.AppleID)
	canPassword := hasSavedLoginPassword(account.Dir, account.AppleID)
	if !canResume && !canPassword {
		return false
	}
	if !s.allowRecoveryAutoLogin(account) {
		return false
	}

	resume := canResume
	if status.Running && !status.Authenticated {
		if canPassword {
			// Full startAccount cleanly stops the stuck unauthenticated worker
			// and starts a fresh login using the saved DPAPI password.
			resume = false
		} else if canResume {
			if s.startRecoveryAccount == nil {
				stopCtx, stopCancel := context.WithTimeout(ctx, 15*time.Second)
				_ = s.stopIn(stopCtx, account.Dir)
				stopCancel()
			}
			resume = true
		} else {
			return false
		}
	}

	s.setRecoveryStatus(p.ID, "recovering", "本机账号未登录，正在自动完成本机登录后补登服务器")
	oldPID := status.PID
	launchAt := time.Now()
	launch := func(launchCtx context.Context) control.Result {
		if s.startRecoveryAccount != nil {
			return s.startRecoveryAccount(launchCtx, account, resume)
		}
		if resume {
			return s.startSavedAccount(launchCtx, account)
		}
		return s.startAccount(launchCtx, account, credentials{AppleID: account.AppleID})
	}

	launchDeadline := time.Now().Add(min(15*time.Second, recoveryAutoLoginTimeout))
	var startRes control.Result
	for {
		launchCtx, launchCancel := context.WithTimeout(ctx, 30*time.Second)
		startRes = launch(launchCtx)
		launchCancel()
		if startRes.OK || startRes.Message != "正在启动，请稍等" || !time.Now().Before(launchDeadline) || ctx.Err() != nil {
			break
		}
		if !waitRecovery(ctx, recoveryPollInterval) {
			return false
		}
	}
	if !startRes.OK {
		return false
	}

	// Phase 3: wait for the auto-started local worker to reach online.
	readyDeadline := time.Now().Add(recoveryAutoLoginTimeout)
	for time.Now().Before(readyDeadline) && ctx.Err() == nil {
		status = s.accountStatus(account)
		if status.Running && status.Authenticated {
			s.setRecoveryStatus(p.ID, "recovering", "本机账号已自动上线，正在恢复服务器登录")
			return true
		}
		if s.accountBlockedFromAutoResume(account) || accountstate.Restricted(status.State) || isRecoveryManualVerificationStatus(status) {
			return false
		}
		if !isLaunching() && !status.Running {
			workerUpdated := (status.PID != 0 && status.PID != oldPID) || status.UpdatedAt.After(launchAt)
			if workerUpdated || time.Since(launchAt) >= recoveryLaunchGrace {
				return false
			}
		}
		if !waitRecovery(ctx, recoveryPollInterval) {
			return false
		}
	}
	status = s.accountStatus(account)
	return status.Running && status.Authenticated
}
