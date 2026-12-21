package dashboard

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"time"

	"github.com/Laky-64/appleservices/internal/control"
	"github.com/Laky-64/appleservices/internal/hmesync"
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
	deadline := time.Now().Add(20 * time.Second)
	status := s.accountStatus(account)
	for (!status.Running || !status.Authenticated) && time.Now().Before(deadline) && ctx.Err() == nil {
		account.mu.Lock()
		launching := account.launching
		account.mu.Unlock()
		if !launching && !status.Running {
			break
		}
		if !waitRecovery(ctx, 500*time.Millisecond) {
			return "local_unavailable"
		}
		status = s.accountStatus(account)
	}
	if !status.Running || !status.Authenticated {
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
