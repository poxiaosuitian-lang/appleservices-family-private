package dashboard

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	appleservices "github.com/Laky-64/appleservices"
	"github.com/Laky-64/appleservices/aps"
	"github.com/Laky-64/appleservices/gsa"
	"github.com/Laky-64/appleservices/internal/accountstate"
	"github.com/Laky-64/appleservices/internal/control"
	"github.com/Laky-64/appleservices/nativeadi"
)

type standbyPushTransport interface {
	Connect(context.Context) error
	Listen(context.Context, func(aps.Event) error) error
	State() aps.State
	Close() error
}

type standbyAccountPush struct {
	accountID string
	dir       string
	cancel    context.CancelFunc
	done      chan struct{}

	mu          sync.Mutex
	connected   bool
	responding  map[string]bool
	pendingTx   string
	pendingCmd  int
	pendingKind string
	receivedAt  time.Time
}

type standbyIdentity struct {
	config    nativeadi.Config
	adsid     string
	heartbeat string
	pushState aps.State
}

func standbyRequestID(transaction string) string {
	sum := sha256.Sum256([]byte(transaction))
	return fmt.Sprintf("%x", sum[:16])
}

func loadStandbyIdentity(account *Account) (standbyIdentity, error) {
	var id standbyIdentity
	config, err := localDeviceConfig(account)
	if err != nil {
		return id, err
	}
	var session appleservices.Session
	data, err := os.ReadFile(filepath.Join(account.Dir, "session.json"))
	if err != nil || len(data) > 2<<20 || json.Unmarshal(data, &session) != nil {
		return id, errors.New("账号登录会话不可用")
	}
	hb := strings.TrimSpace(session.Tokens["com.apple.gs.idms.hb"])
	adsid := strings.TrimSpace(session.DSID)
	if adsid == "" || hb == "" {
		return id, errors.New("账号缺少设备心跳凭据")
	}
	var savedPush aps.State
	pushRaw, err := os.ReadFile(filepath.Join(account.Dir, "push.json"))
	if err != nil || len(pushRaw) > 2<<20 || json.Unmarshal(pushRaw, &savedPush) != nil || !bytes.Equal(savedPush.Token, config.PushToken) {
		return id, errors.New("账号独立 Mac 推送凭据不可用")
	}
	id.config = config
	id.adsid = adsid
	id.heartbeat = hb
	id.pushState = savedPush
	return id, nil
}

type serialBoundAnisette struct {
	provider gsa.AnisetteProvider
	serial   string
}

func (s serialBoundAnisette) Headers() (map[string]string, error) {
	headers, err := s.provider.Headers()
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(headers)+1)
	for k, v := range headers {
		if !strings.EqualFold(k, "X-Apple-I-SRL-NO") {
			out[k] = v
		}
	}
	if s.serial != "" {
		out["X-Apple-I-SRL-NO"] = s.serial
	}
	return out, nil
}

func executeStandbyPushResponse(ctx context.Context, config nativeadi.Config, adsid, heartbeat string, command int, transaction string, allow bool) (string, error) {
	client, err := nativeadi.NewClient(config)
	if err != nil {
		return "", err
	}
	defer client.Close()
	if err := client.Start(ctx); err != nil {
		return "", err
	}
	code := ""
	if command == aps.SignInRequestCommand && allow {
		codeCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		code, err = client.Code(codeCtx)
		cancel()
		if err != nil {
			return "", err
		}
	}
	provider := serialBoundAnisette{provider: client, serial: config.Serial}
	if err := gsa.RespondToAuthPushWithToken(provider, adsid, heartbeat, command, transaction, allow); err != nil {
		return "", err
	}
	return code, nil
}

func (s *Server) runStandbyPushListeners(ctx context.Context) {
	defer s.stopAllStandbyPush()
	s.reconcileStandbyPush(ctx)
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.reconcileStandbyPush(ctx)
		}
	}
}

func (s *Server) standbyEligible(account *Account) (standbyIdentity, bool) {
	if account == nil || account.ID == "" || account.Dir == "" {
		return standbyIdentity{}, false
	}
	account.mu.Lock()
	launching := account.launching
	account.mu.Unlock()
	status := s.readStatusFrom(account.Dir)
	if launching || status.Running || accountstate.Restricted(status.State) {
		return standbyIdentity{}, false
	}
	id, err := loadStandbyIdentity(account)
	if err != nil {
		return standbyIdentity{}, false
	}
	return id, true
}

func (s *Server) reconcileStandbyPush(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	s.accountsMu.Lock()
	accounts := append([]*Account(nil), s.accounts...)
	s.accountsMu.Unlock()

	activeIDs := make(map[string]bool, len(accounts))
	for _, account := range accounts {
		if account == nil {
			continue
		}
		activeIDs[account.ID] = true
		id, ok := s.standbyEligible(account)
		if !ok {
			s.stopStandbyPush(account.ID)
			continue
		}
		s.ensureStandbyPush(ctx, account, id)
	}

	s.standbyPushMu.Lock()
	var stale []string
	for id := range s.standbyPush {
		if !activeIDs[id] {
			stale = append(stale, id)
		}
	}
	s.standbyPushMu.Unlock()
	for _, id := range stale {
		s.stopStandbyPush(id)
	}
}

func (s *Server) ensureStandbyPush(parent context.Context, account *Account, initial standbyIdentity) {
	s.standbyPushMu.Lock()
	if _, exists := s.standbyPush[account.ID]; exists {
		s.standbyPushMu.Unlock()
		return
	}
	if s.standbyPush == nil {
		s.standbyPush = make(map[string]*standbyAccountPush)
	}
	listenCtx, cancel := context.WithCancel(parent)
	entry := &standbyAccountPush{
		accountID: account.ID,
		dir:       filepath.Clean(account.Dir),
		cancel:    cancel,
		done:      make(chan struct{}),
	}
	s.standbyPush[account.ID] = entry
	s.standbyPushMu.Unlock()

	go s.standbyPushLoop(listenCtx, account, entry, initial)
}

func (s *Server) standbyPushLoop(ctx context.Context, account *Account, entry *standbyAccountPush, current standbyIdentity) {
	defer func() {
		close(entry.done)
		s.standbyPushMu.Lock()
		if s.standbyPush[entry.accountID] == entry {
			delete(s.standbyPush, entry.accountID)
		}
		s.standbyPushMu.Unlock()
	}()

	backoff := 3 * time.Second
	first := true
	for {
		if ctx.Err() != nil {
			return
		}
		if !first {
			refreshed, ok := s.standbyEligible(account)
			if !ok {
				return
			}
			current = refreshed
		}
		first = false

		factory := s.newStandbyPush
		if factory == nil {
			factory = func(st aps.State) (standbyPushTransport, error) { return aps.NewClient(st) }
		}
		client, err := factory(current.pushState)
		if err != nil {
			return
		}
		connCtx, connCancel := context.WithTimeout(ctx, 25*time.Second)
		err = client.Connect(connCtx)
		connCancel()
		if err != nil {
			_ = client.Close()
			if ctx.Err() != nil {
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			if backoff < 30*time.Second {
				backoff *= 2
			}
			continue
		}
		if !bytes.Equal(client.State().Token, current.pushState.Token) {
			_ = client.Close()
			return
		}
		backoff = 3 * time.Second
		entry.mu.Lock()
		entry.connected = true
		entry.mu.Unlock()

		adsid := current.adsid
		_ = client.Listen(ctx, func(event aps.Event) error {
			if event.Unsupported || (event.AccountID != "" && event.AccountID != adsid) {
				return nil
			}
			autoApproveReqID := ""
			entry.mu.Lock()
			switch event.Command {
			case aps.SignInRequestCommand:
				entry.pendingTx = event.TransactionID
				entry.pendingCmd = aps.SignInRequestCommand
				entry.pendingKind = ""
				entry.receivedAt = time.Now().UTC()
				if s.config.AutoApproveRequests && event.TransactionID != "" {
					autoApproveReqID = standbyRequestID(event.TransactionID)
				}
			case aps.UnlockAccountCommand:
				entry.pendingTx = event.TransactionID
				entry.pendingCmd = aps.UnlockAccountCommand
				entry.pendingKind = "unlock"
				entry.receivedAt = time.Now().UTC()
				if s.config.AutoApproveRequests && event.TransactionID != "" {
					autoApproveReqID = standbyRequestID(event.TransactionID)
				}
			case aps.CancelRequestCommand:
				if entry.pendingTx != "" && entry.pendingTx == event.PreviousTransactionID {
					entry.pendingTx = ""
					entry.pendingCmd = 0
					entry.pendingKind = ""
				}
			}
			entry.mu.Unlock()
			if autoApproveReqID != "" {
				go func(reqID string) {
					autoCtx, autoCancel := context.WithTimeout(ctx, 25*time.Second)
					defer autoCancel()
					s.standbyPushAction(autoCtx, account, control.Action{Action: "allow", RequestID: reqID})
				}(autoApproveReqID)
			}
			return nil
		})
		_ = client.Close()
		entry.mu.Lock()
		entry.connected = false
		entry.mu.Unlock()
		if ctx.Err() != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
	}
}

func (s *Server) stopStandbyPush(accountID string) {
	if accountID == "" {
		return
	}
	s.standbyPushMu.Lock()
	entry := s.standbyPush[accountID]
	if entry != nil {
		delete(s.standbyPush, accountID)
	}
	s.standbyPushMu.Unlock()
	if entry != nil {
		entry.cancel()
		<-entry.done
	}
}

func (s *Server) stopStandbyPushForDir(dir string) {
	clean := filepath.Clean(dir)
	s.standbyPushMu.Lock()
	var matches []*standbyAccountPush
	for id, entry := range s.standbyPush {
		if entry.dir == clean {
			matches = append(matches, entry)
			delete(s.standbyPush, id)
		}
	}
	s.standbyPushMu.Unlock()
	for _, entry := range matches {
		entry.cancel()
		<-entry.done
	}
}

func (s *Server) stopAllStandbyPush() {
	s.standbyPushMu.Lock()
	entries := make([]*standbyAccountPush, 0, len(s.standbyPush))
	for id, entry := range s.standbyPush {
		entries = append(entries, entry)
		delete(s.standbyPush, id)
	}
	s.standbyPushMu.Unlock()
	for _, entry := range entries {
		entry.cancel()
		<-entry.done
	}
}

func (s *Server) standbyPushConnected(account *Account) bool {
	if account == nil {
		return false
	}
	s.standbyPushMu.Lock()
	entry := s.standbyPush[account.ID]
	s.standbyPushMu.Unlock()
	if entry == nil {
		return false
	}
	entry.mu.Lock()
	defer entry.mu.Unlock()
	return entry.connected
}

func (s *Server) standbyPending(account *Account) *control.Pending {
	if account == nil {
		return nil
	}
	s.standbyPushMu.Lock()
	entry := s.standbyPush[account.ID]
	s.standbyPushMu.Unlock()
	if entry == nil {
		return nil
	}
	entry.mu.Lock()
	defer entry.mu.Unlock()
	if entry.pendingTx == "" {
		return nil
	}
	return &control.Pending{
		ID:         standbyRequestID(entry.pendingTx),
		Kind:       entry.pendingKind,
		ReceivedAt: entry.receivedAt,
	}
}

func (s *Server) standbyPushAction(parent context.Context, account *Account, action control.Action) control.Result {
	if account == nil {
		return control.Result{Message: "账号不存在"}
	}
	if s.accountBlockedFromAutoResume(account) {
		return control.Result{Message: "账户受限，已暂停处理登录请求"}
	}
	if action.RequestID == "" {
		return control.Result{Message: "请重新查看当前登录请求"}
	}
	if parent.Err() != nil {
		return control.Result{Message: "操作已取消或超时"}
	}
	s.standbyPushMu.Lock()
	entry := s.standbyPush[account.ID]
	s.standbyPushMu.Unlock()
	if entry == nil {
		return control.Result{Message: "当前没有待处理的请求"}
	}
	entry.mu.Lock()
	tx := entry.pendingTx
	cmd := entry.pendingCmd
	kind := entry.pendingKind
	if tx == "" || standbyRequestID(tx) != action.RequestID {
		entry.mu.Unlock()
		return control.Result{Message: "请求已取消或发生变化"}
	}
	if entry.responding[tx] {
		entry.mu.Unlock()
		return control.Result{Message: "正在处理该请求，请稍等"}
	}
	if entry.responding == nil {
		entry.responding = make(map[string]bool)
	}
	entry.responding[tx] = true
	entry.mu.Unlock()
	defer func() {
		entry.mu.Lock()
		delete(entry.responding, tx)
		entry.mu.Unlock()
	}()

	id, err := loadStandbyIdentity(account)
	if err != nil {
		return control.Result{Message: err.Error()}
	}
	id.config.LibraryPath, id.config.Python = s.config.Library, s.config.Python

	ctx, cancel := context.WithTimeout(parent, 45*time.Second)
	defer cancel()
	responder := s.respondStandbyPush
	if responder == nil {
		responder = executeStandbyPushResponse
	}
	allow := action.Action == "allow"
	code, err := responder(ctx, id.config, id.adsid, id.heartbeat, cmd, tx, allow)
	if err != nil {
		if kind == "unlock" {
			return control.Result{Message: "Apple 未接受本次 Mac 解锁响应"}
		}
		return control.Result{Message: "Apple 未接受本次登录响应"}
	}

	entry.mu.Lock()
	if entry.pendingTx == tx {
		entry.pendingTx = ""
		entry.pendingCmd = 0
		entry.pendingKind = ""
	}
	entry.mu.Unlock()

	if kind == "unlock" {
		if allow {
			return control.Result{OK: true, AccountID: account.ID, Message: "已通过此 Mac 批准解锁账户请求，请回到网页继续操作"}
		}
		return control.Result{OK: true, AccountID: account.ID, Message: "已拒绝该解锁请求"}
	}
	if !allow {
		return control.Result{OK: true, AccountID: account.ID, Message: "已拒绝该登录请求"}
	}
	return control.Result{
		OK:        true,
		AccountID: account.ID,
		Code:      code,
		HideAt:    time.Now().Add(time.Minute).UTC(),
		Message:   "操作已完成",
	}
}
