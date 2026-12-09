package dashboard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	appleservices "github.com/Laky-64/appleservices"
	"github.com/Laky-64/appleservices/aps"
	"github.com/Laky-64/appleservices/internal/control"
	"github.com/Laky-64/appleservices/nativeadi"
)

type fakeStandbyPush struct {
	token   []byte
	events  chan aps.Event
	closed  chan struct{}
	closeMu sync.Once
}

func TestStandbyPushResponseIsSubmittedOnceWhileInFlight(t *testing.T) {
	for _, failure := range []bool{false, true} {
		t.Run(fmt.Sprintf("failure-%v", failure), func(t *testing.T) {
			account, _ := standbyFixture(t, 11)
			entry := &standbyAccountPush{pendingTx: "fixture-request", pendingCmd: aps.SignInRequestCommand}
			server := &Server{standbyPush: map[string]*standbyAccountPush{account.ID: entry}}
			entered, release := make(chan struct{}), make(chan struct{})
			var releaseOnce sync.Once
			defer releaseOnce.Do(func() { close(release) })
			var calls atomic.Int32
			server.respondStandbyPush = func(ctx context.Context, _ nativeadi.Config, _, _ string, _ int, _ string, _ bool) (string, error) {
				if calls.Add(1) == 1 {
					close(entered)
					select {
					case <-release:
					case <-ctx.Done():
						return "", ctx.Err()
					}
					if failure {
						return "", errors.New("fixture failure")
					}
				}
				return "123456", nil
			}
			action := control.Action{Action: "allow", RequestID: standbyRequestID(entry.pendingTx)}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			finished := make(chan control.Result, 1)
			go func() { finished <- server.standbyPushAction(ctx, account, action) }()
			select {
			case <-entered:
			case <-ctx.Done():
				t.Fatal("first response did not start")
			}
			conflict := action
			conflict.Action = "deny"
			if result := server.standbyPushAction(ctx, account, conflict); result.OK {
				t.Error("a conflicting response was submitted while approval was in flight")
			}
			if calls.Load() != 1 || server.standbyPending(account) == nil {
				t.Error("concurrent response changed or resubmitted the pending request")
			}
			expectedCalls := int32(1)
			if !failure {
				// A newer push must remain actionable while an older response is
				// finishing; deduplication belongs to a transaction, not the account.
				entry.mu.Lock()
				entry.pendingTx = "fixture-new-request"
				entry.mu.Unlock()
				newAction := control.Action{Action: "allow", RequestID: standbyRequestID("fixture-new-request")}
				if next := server.standbyPushAction(ctx, account, newAction); !next.OK {
					t.Error("an older in-flight response blocked a newer request")
				}
				expectedCalls++
			}
			releaseOnce.Do(func() { close(release) })
			select {
			case result := <-finished:
				if result.OK == failure {
					t.Error("first response returned the wrong result")
				}
			case <-ctx.Done():
				t.Fatal("first response did not finish")
			}
			retry := server.standbyPushAction(ctx, account, action)
			if failure {
				if !retry.OK || calls.Load() != 2 {
					t.Error("failed response did not release the request for an explicit retry")
				}
			} else if retry.OK || calls.Load() != expectedCalls {
				t.Error("a completed request was submitted again")
			}
		})
	}
}

func newFakeStandbyPush(token []byte) *fakeStandbyPush {
	return &fakeStandbyPush{
		token:  append([]byte(nil), token...),
		events: make(chan aps.Event, 8),
		closed: make(chan struct{}),
	}
}

func (f *fakeStandbyPush) Connect(context.Context) error { return nil }
func (f *fakeStandbyPush) State() aps.State              { return aps.State{Token: append([]byte(nil), f.token...)} }
func (f *fakeStandbyPush) Close() error {
	f.closeMu.Do(func() { close(f.closed) })
	return nil
}

func (f *fakeStandbyPush) Listen(ctx context.Context, handle func(aps.Event) error) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-f.closed:
			return nil
		case ev := <-f.events:
			if err := handle(ev); err != nil {
				return err
			}
		}
	}
}

func standbyFixture(t *testing.T, seed byte) (*Account, []byte) {
	t.Helper()
	account := localCodeFixture(t, seed)
	token := bytes.Repeat([]byte{seed}, 32)
	sessionData, _ := json.Marshal(appleservices.Session{
		AppleID:             account.AppleID,
		DSID:                "adsid-fixture",
		DeviceIdentityToken: "device-id-token",
		Tokens:              map[string]string{"com.apple.gs.idms.hb": "hb-token-fixture"},
	})
	pushData, _ := json.Marshal(aps.State{Token: token})
	if err := os.WriteFile(filepath.Join(account.Dir, "session.json"), sessionData, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(account.Dir, "push.json"), pushData, 0600); err != nil {
		t.Fatal(err)
	}
	return account, token
}

func TestStandbyPushReceivesAndApprovesMacUnlockWhileAccountStopped(t *testing.T) {
	server, err := New(Config{Dir: t.TempDir(), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer server.listener.Close()

	account, token := standbyFixture(t, 7)
	server.accounts = []*Account{account}

	fake := newFakeStandbyPush(token)
	server.newStandbyPush = func(st aps.State) (standbyPushTransport, error) {
		if !bytes.Equal(st.Token, token) {
			t.Fatal("standby push received wrong account token")
		}
		return fake, nil
	}

	var gotCmd int
	var gotTx, gotADSID, gotHB string
	var gotAllow bool
	server.respondStandbyPush = func(_ context.Context, cfg nativeadi.Config, adsid, hb string, cmd int, tx string, allow bool) (string, error) {
		if cfg.Identifier[0] != 7 {
			t.Fatal("wrong account device config used for unlock approval")
		}
		gotADSID, gotHB, gotCmd, gotTx, gotAllow = adsid, hb, cmd, tx, allow
		return "", nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	server.reconcileStandbyPush(ctx)
	defer server.stopAllStandbyPush()

	deadline := time.Now().Add(2 * time.Second)
	for !server.standbyPushConnected(account) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !server.standbyPushConnected(account) {
		t.Fatal("standby push did not connect for stopped account")
	}

	// Foreign ADSID push must be ignored.
	fake.events <- aps.Event{Command: aps.UnlockAccountCommand, AccountID: "foreign-adsid", TransactionID: "foreign-txn"}
	// Matching cmd=310 unlock push must surface in Pending and AccountView.
	fake.events <- aps.Event{Command: aps.UnlockAccountCommand, AccountID: "adsid-fixture", TransactionID: "unlock-txn-777"}

	var snap view
	for time.Now().Before(deadline) {
		snap = server.snapshotFor(context.Background(), account.ID)
		if snap.Pending != nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if snap.Status.Running || snap.Status.Authenticated || !snap.Status.PushConnected {
		t.Fatalf("unexpected stopped-account status: %+v", snap.Status)
	}
	if snap.Pending == nil || snap.Pending.Kind != "unlock" || snap.Pending.ID != standbyRequestID("unlock-txn-777") {
		t.Fatalf("expected pending unlock request, got %+v", snap.Pending)
	}
	if len(snap.Accounts) != 1 || !snap.Accounts[0].HasPending || snap.Accounts[0].PendingKind != "unlock" {
		t.Fatalf("account list did not advertise pending unlock: %+v", snap.Accounts)
	}

	// Approve the Mac unlock request via /api/action while the worker remains stopped.
	reqBody := `{"action":"allow","request_id":"` + snap.Pending.ID + `"}`
	req := httptest.NewRequest("POST", server.URL()+"/api/action?account="+account.ID, strings.NewReader(reqBody))
	req.Header.Set("X-App-Token", server.token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	server.ServeHTTP(rec, req)

	var result control.Result
	if json.Unmarshal(rec.Body.Bytes(), &result) != nil || !result.OK || result.Code != "" {
		t.Fatalf("unexpected unlock approval result: %+v (%s)", result, rec.Body.String())
	}
	if gotADSID != "adsid-fixture" || gotHB != "hb-token-fixture" || gotCmd != 310 || gotTx != "unlock-txn-777" || !gotAllow {
		t.Fatalf("unexpected responder args: adsid=%q hb=%q cmd=%d tx=%q allow=%v", gotADSID, gotHB, gotCmd, gotTx, gotAllow)
	}
	if after := server.snapshotFor(context.Background(), account.ID); after.Pending != nil {
		t.Fatal("approved unlock request remained pending")
	}

	// Cancellation (cmd=400) clears pending request.
	fake.events <- aps.Event{Command: aps.UnlockAccountCommand, AccountID: "adsid-fixture", TransactionID: "unlock-txn-888"}
	deadline = time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if server.standbyPending(account) != nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	fake.events <- aps.Event{Command: aps.CancelRequestCommand, PreviousTransactionID: "unlock-txn-888"}
	deadline = time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if server.standbyPending(account) == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if server.standbyPending(account) != nil {
		t.Fatal("cmd=400 cancellation did not clear standby pending request")
	}

	// Stopping for worker launch closes the standby socket synchronously.
	server.stopStandbyPushForDir(account.Dir)
	select {
	case <-fake.closed:
	default:
		t.Fatal("stopStandbyPushForDir did not close standby push transport")
	}
}

func TestStandbyPushAutoApprovesSignInAndUnlockRequests(t *testing.T) {
	server, err := New(Config{Dir: t.TempDir(), Port: 0, AutoApproveRequests: true})
	if err != nil {
		t.Fatal(err)
	}
	defer server.listener.Close()

	account, token := standbyFixture(t, 9)
	server.accounts = []*Account{account}

	fake := newFakeStandbyPush(token)
	server.newStandbyPush = func(st aps.State) (standbyPushTransport, error) {
		return fake, nil
	}

	type approval struct {
		cmd   int
		tx    string
		allow bool
	}
	approved := make(chan approval, 4)
	server.respondStandbyPush = func(_ context.Context, _ nativeadi.Config, _, _ string, cmd int, tx string, allow bool) (string, error) {
		approved <- approval{cmd: cmd, tx: tx, allow: allow}
		if cmd == aps.SignInRequestCommand {
			return "123456", nil
		}
		return "", nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	server.reconcileStandbyPush(ctx)
	defer server.stopAllStandbyPush()

	deadline := time.Now().Add(2 * time.Second)
	for !server.standbyPushConnected(account) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}

	fake.events <- aps.Event{Command: aps.SignInRequestCommand, AccountID: "adsid-fixture", TransactionID: "signin-auto-1"}
	select {
	case got := <-approved:
		if got.cmd != aps.SignInRequestCommand || got.tx != "signin-auto-1" || !got.allow {
			t.Fatalf("unexpected sign-in auto-approval: %+v", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for sign-in auto-approval")
	}

	fake.events <- aps.Event{Command: aps.UnlockAccountCommand, AccountID: "adsid-fixture", TransactionID: "unlock-auto-2"}
	select {
	case got := <-approved:
		if got.cmd != aps.UnlockAccountCommand || got.tx != "unlock-auto-2" || !got.allow {
			t.Fatalf("unexpected unlock auto-approval: %+v", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for unlock auto-approval")
	}

	// Pending state must clear automatically without manual action.
	deadline = time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if server.standbyPending(account) == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if snap := server.snapshotFor(context.Background(), account.ID); snap.Pending != nil || !snap.AutoApproveRequests {
		t.Fatalf("expected auto-approved clean snapshot, got pending=%+v auto=%v", snap.Pending, snap.AutoApproveRequests)
	}
}
