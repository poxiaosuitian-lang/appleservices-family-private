package dashboard

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Laky-64/appleservices"
	"github.com/Laky-64/appleservices/anisette"
	"github.com/Laky-64/appleservices/internal/control"
)

func TestAddAccountResponseIdentifiesRegisteredAccount(t *testing.T) {
	root := t.TempDir()
	server, err := New(Config{Dir: root, Worker: filepath.Join(root, "missing-worker.exe"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer server.listener.Close()
	// A missing worker keeps this endpoint test offline. Registration still
	// succeeds and must identify its entry, including when login cannot start.
	var accountID string
	for attempt := 0; attempt < 2; attempt++ {
		request := httptest.NewRequest("POST", server.URL()+"/api/accounts/add", strings.NewReader(`{"apple_id":"new@example.test","password":"synthetic-password"}`))
		request.Header.Set("X-App-Token", server.token)
		request.Header.Set("Content-Type", "application/json")
		recorder := httptest.NewRecorder()
		server.ServeHTTP(recorder, request)
		var result control.Result
		if recorder.Code != 200 || json.Unmarshal(recorder.Body.Bytes(), &result) != nil {
			t.Fatal("add-account response was not readable")
		}
		if result.AccountID == "" || len(server.accounts) != 1 || result.AccountID != server.accounts[0].ID {
			t.Fatal("registered account ID was omitted or did not match the registry")
		}
		if attempt > 0 && result.AccountID != accountID {
			t.Fatal("duplicate add changed the account binding")
		}
		accountID = result.AccountID
		if strings.Contains(recorder.Body.String(), "synthetic-password") {
			t.Fatal("add-account response leaked the submitted password")
		}
	}
}

// TestAddingAccountDoesNotOverwriteExistingAccount is the regression test for
// the reported bug: adding a second account used to relaunch the worker in the
// same directory, replacing the first account's session and device identity.
func TestAddingAccountDoesNotOverwriteExistingAccount(t *testing.T) {
	root := t.TempDir()
	// Seed a legacy single-account directory the way the old code left it.
	legacy := root
	session := map[string]string{"appleId": "first@example.com", "DSID": "111"}
	data, _ := json.Marshal(session)
	if err := os.WriteFile(filepath.Join(legacy, "session.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	// A provisioned device identity, shaped exactly like the real one: the
	// worker refuses a directory whose device cannot be loaded.
	device := appleservices.Device{
		Identifier:       bytes.Repeat([]byte{0x5a}, 16),
		ProvisioningBlob: []byte("provisioning-blob"),
		SerialNumber:     "SERIAL-ONE",
	}
	data, _ = json.Marshal(device)
	os.WriteFile(filepath.Join(legacy, "device.json"), data, 0600)

	server, err := New(Config{Dir: root, Worker: filepath.Join(root, "worker.exe"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer server.listener.Close()
	if len(server.accounts) != 1 {
		t.Fatalf("legacy account not adopted as the first account: %d", len(server.accounts))
	}
	firstDir := server.accounts[0].Dir
	if filepath.Clean(firstDir) == filepath.Clean(root) {
		t.Fatal("legacy state was reused instead of moved into its own directory")
	}
	original, _ := os.ReadFile(filepath.Join(firstDir, "session.json"))
	if string(original) == "" {
		t.Fatal("legacy session was not carried over")
	}

	// A second account must never share the first account's device identity:
	// Apple answers ec=-29004 "possible environment mismatch" when two logins
	// present the same device, breaking both. It must also leave the first
	// account untouched, whether it is accepted or refused.
	firstDevice, _ := os.ReadFile(filepath.Join(firstDir, "device.json"))
	before := len(server.accounts)
	_, id := server.addAccount(context.Background(), credentials{AppleID: "second@example.com", Password: "pw"})

	after, _ := os.ReadFile(filepath.Join(firstDir, "session.json"))
	if string(after) != string(original) {
		t.Fatal("adding an account modified the existing account's session")
	}
	if again, _ := os.ReadFile(filepath.Join(firstDir, "device.json")); string(again) != string(firstDevice) {
		t.Fatal("adding an account modified the existing account's device identity")
	}
	if id != "" {
		second := server.lookup(id)
		blob, err := os.ReadFile(filepath.Join(second.Dir, "device.json"))
		if err == nil && string(blob) == string(firstDevice) {
			t.Fatal("second account was given a copy of the first account's device identity")
		}
	} else if len(server.accounts) != before {
		t.Fatal("a refused account was still registered")
	}

	// The registry must survive a restart with the accounts intact.
	reopened, err := New(Config{Dir: root, Worker: filepath.Join(root, "worker.exe"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.listener.Close()
	if len(reopened.accounts) != len(server.accounts) {
		t.Fatalf("registry lost accounts across restart: %d vs %d", len(reopened.accounts), len(server.accounts))
	}
	// A duplicate email resolves to the existing entry rather than adding one.
	if _, dupID := reopened.addAccount(context.Background(), credentials{AppleID: "first@example.com", Password: "pw"}); dupID != reopened.accounts[0].ID {
		t.Fatal("duplicate account was not mapped back to the existing entry")
	}
	if len(reopened.accounts) != len(server.accounts) {
		t.Fatal("duplicate add created extra state")
	}
}

// TestNewIdentityIsNeverACopy verifies per-account state isolation and prevents
// fake provisioning markers from being introduced in a newly created identity.
func TestNewIdentityIsNeverACopy(t *testing.T) {
	freshDir := t.TempDir()
	if err := provisionIdentity(freshDir); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(freshDir, "device.json"))
	if err != nil {
		t.Fatal(err)
	}
	var device appleservices.Device
	if err := json.Unmarshal(data, &device); err != nil {
		t.Fatal(err)
	}
	if len(device.Identifier) != 16 || len(device.ProvisioningBlob) != 0 {
		t.Fatal("new identity contains fake provisioning credentials")
	}
	dir := t.TempDir()
	// A directory that already has an identity must not be re-provisioned.
	if err := os.WriteFile(filepath.Join(dir, "device.json"), []byte(`{"Identifier":"c29tZS1pZGVudGl0eQ=="}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := provisionIdentity(dir); err == nil {
		t.Fatal("an existing identity was overwritten")
	}
	after, _ := os.ReadFile(filepath.Join(dir, "device.json"))
	if !strings.Contains(string(after), "c29tZS1pZGVudGl0eQ==") {
		t.Fatal("the existing identity was modified")
	}

	// A fresh identity is 16 bytes and unrelated to any other account's.
	state := anisette.NewState()
	if len(state.Identifier) != 16 {
		t.Fatalf("generated identifier is %d bytes, want 16", len(state.Identifier))
	}
	other := anisette.NewState()
	if string(state.Identifier) == string(other.Identifier) {
		t.Fatal("two generated identities collided")
	}
}

func TestRemoveAccountDeletesPairedMacEnvironment(t *testing.T) {
	root := t.TempDir()
	server, err := New(Config{Dir: root, Worker: filepath.Join(root, "missing-worker.exe"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer server.listener.Close()

	_, id1 := server.addAccount(context.Background(), credentials{AppleID: "keep@example.test", Password: "pw1"})
	_, id2 := server.addAccount(context.Background(), credentials{AppleID: "delete@example.test", Password: "pw2"})
	if id1 == "" || id2 == "" {
		t.Fatalf("failed to register test accounts: id1=%q id2=%q", id1, id2)
	}
	keep := server.lookup(id1)
	keepDir := keep.Dir
	keep.pending = &credentials{AppleID: keep.AppleID, Password: "test-only-password"}
	keep.launching = true
	keep.message = "pending operation"
	deleteDir := server.lookup(id2).Dir

	if server.safeAccountDirToDelete(root) || server.safeAccountDirToDelete(filepath.Join(root, "accounts")) {
		t.Fatal("safeAccountDirToDelete allowed root or accounts parent deletion")
	}

	res := server.removeAccount(context.Background(), id2)
	if !res.OK {
		t.Fatalf("removeAccount failed: %+v", res)
	}
	if _, err := os.Stat(deleteDir); !os.IsNotExist(err) {
		t.Fatalf("expected removed account Mac environment dir %q to be deleted, stat err=%v", deleteDir, err)
	}
	if _, err := os.Stat(keepDir); err != nil {
		t.Fatalf("removing one account damaged another account directory: %v", err)
	}
	if server.lookup(id2) != nil || len(server.accounts) != 1 {
		t.Fatalf("removed account still present in registry: len=%d", len(server.accounts))
	}
	if got := server.lookup(id1); got != keep || got.pending == nil || !got.launching || got.message != "pending operation" {
		t.Fatal("removing an account discarded another account's in-flight state")
	}
}

func TestAddingAccountPreservesUnregisteredStateDirectory(t *testing.T) {
	for _, name := range []string{"device.json", "session.json"} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			server, err := New(Config{Dir: root, Worker: filepath.Join(root, "missing-worker.exe"), Port: 0})
			if err != nil {
				t.Fatal(err)
			}
			defer server.listener.Close()
			orphan := filepath.Join(accountsDir(root), "01-account")
			if err := os.MkdirAll(orphan, 0700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(orphan, name)
			const saved = "existing account state"
			if err := os.WriteFile(path, []byte(saved), 0600); err != nil {
				t.Fatal(err)
			}
			_, id := server.addAccount(context.Background(), credentials{AppleID: "fresh@example.test", Password: "pw"})
			if data, err := os.ReadFile(path); err != nil || string(data) != saved {
				t.Fatal("adding an account deleted or changed unregistered state")
			}
			if id != "02-account" || server.lookup(id).Dir == orphan {
				t.Fatalf("new account reused an existing directory: id=%q", id)
			}
		})
	}
}

func TestUnreadableRegistryBlocksAccountCreation(t *testing.T) {
	root := t.TempDir()
	const damaged = `{"accounts":[`
	if err := os.WriteFile(registryPath(root), []byte(damaged), 0600); err != nil {
		t.Fatal(err)
	}
	server, err := New(Config{Dir: root, Worker: filepath.Join(root, "missing-worker.exe"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer server.listener.Close()
	if message := server.snapshot(context.Background()).Message; !strings.Contains(message, "账号列表") {
		t.Error("unreadable registry was not surfaced in the dashboard")
	}
	if result := server.Start(context.Background(), credentials{AppleID: "fresh@example.test", Password: "pw"}); result.OK {
		t.Error("unreadable registry allowed account creation")
	}
	if data, err := os.ReadFile(registryPath(root)); err != nil || string(data) != damaged {
		t.Fatal("account creation overwrote a registry that could not be loaded")
	}
	if _, err := os.Stat(accountsDir(root)); !os.IsNotExist(err) {
		t.Fatal("unreadable registry allowed creation of new account state")
	}
}

func TestRemoveAccountPreservesConcurrentRegistryChanges(t *testing.T) {
	for _, operation := range []string{"add", "remove"} {
		t.Run(operation, func(t *testing.T) {
			root := t.TempDir()
			server, err := New(Config{Dir: root, Worker: filepath.Join(root, "missing-worker.exe"), Port: 0})
			if err != nil {
				t.Fatal(err)
			}
			defer server.listener.Close()
			_, first := server.addAccount(context.Background(), credentials{AppleID: "first@example.test", Password: "pw"})
			_, second := server.addAccount(context.Background(), credentials{AppleID: "second@example.test", Password: "pw"})
			if first == "" || second == "" {
				t.Fatal("could not register fixture accounts")
			}
			// Hold removal while its push listener finishes, so another registry
			// mutation completes between the initial lookup and the final save.
			stopping, stopped := make(chan struct{}), make(chan struct{})
			server.standbyPush = map[string]*standbyAccountPush{
				first: {cancel: func() { close(stopping) }, done: stopped},
			}
			released := false
			defer func() {
				if !released {
					close(stopped)
				}
			}()
			result := make(chan control.Result, 1)
			go func() { result <- server.removeAccount(context.Background(), first) }()
			select {
			case <-stopping:
			case <-time.After(5 * time.Second):
				t.Fatal("removal did not reach push shutdown")
			}
			var added string
			if operation == "add" {
				_, added = server.addAccount(context.Background(), credentials{AppleID: "third@example.test", Password: "pw"})
				if added == "" {
					t.Fatal("concurrent addition failed")
				}
			} else if res := server.removeAccount(context.Background(), second); !res.OK {
				t.Fatal("concurrent removal failed")
			}
			close(stopped)
			released = true
			select {
			case res := <-result:
				if !res.OK {
					t.Fatal("first removal failed")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("removal did not finish")
			}
			entries, err := loadRegistry(root, root)
			if err != nil {
				t.Fatal(err)
			}
			if operation == "add" {
				if len(entries) != 2 || server.lookup(added) == nil || server.lookup(second) == nil {
					t.Fatal("removal lost a concurrently added account")
				}
			} else if len(entries) != 0 || server.lookup(second) != nil {
				t.Fatal("removal restored a concurrently removed account")
			}
		})
	}
}
