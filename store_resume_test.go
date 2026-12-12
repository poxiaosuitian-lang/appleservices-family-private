package appleservices

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/Laky-64/appleservices/icloud"
)

type commerceCheckpointStore struct {
	memoryStore
	data       []byte
	loads      int
	storeSaves int
}

func (s *commerceCheckpointStore) LoadStoreSession(string, string) ([]byte, error) {
	s.loads++
	return append([]byte(nil), s.data...), nil
}

func (s *commerceCheckpointStore) SaveStoreSession(_, _ string, data []byte) error {
	s.storeSaves++
	s.data = append([]byte(nil), data...)
	return nil
}

func syntheticAccountDevice(seed byte, serial string) *Device {
	id := make([]byte, 16)
	for i := range id {
		id[i] = seed + byte(i+1)
	}
	return &Device{Identifier: id, SerialNumber: serial}
}

func rejectedCommerceCheckpoint(t *testing.T, device *Device) []byte {
	t.Helper()
	guid, mac, err := icloud.DeriveAccountStoreHardware(device.Identifier, device.SerialNumber)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(map[string]any{
		"version": 1, "type": "result", "ok": true, "email": "owner@example.test", "dsid": "1234",
		"guid": guid, "reauthentication_required": true,
		"state": []byte(`{"Identifier":"synthetic-machine-state"}`),
	})
	if _, err := icloud.RestoreFrameworkStoreWithHardware(data, "owner@example.test", "1234", mac); err != nil {
		t.Fatal(err)
	}
	return data
}

func TestRejectedStoreCheckpointSurvivesRestartWithoutTokenReuse(t *testing.T) {
	device := syntheticAccountDevice(1, "C02TEST00001")
	store := &commerceCheckpointStore{memoryStore: memoryStore{device: device}, data: rejectedCommerceCheckpoint(t, device)}
	l := &Login{store: store, creds: Credentials{AppleID: "owner@example.test"}, client: &Client{DSID: "1234"}}
	ready, err := l.RestoreStorePurchaseSession(context.Background())
	if err != nil || ready || l.StorePurchaseSessionReady() || !l.StorePurchaseSessionNeedsReauthentication() ||
		!l.storeCommerce.CanReuseFrameworkState(l.creds.AppleID, l.client.DSID) {
		t.Fatal("rejected persisted session was reported ready")
	}
	if _, err := l.RestoreStorePurchaseSession(context.Background()); err != nil || store.loads != 1 {
		t.Fatal("rejected session reloaded the stale checkpoint")
	}
	_, err = l.CheckSkillStoragePurchaseSession(context.Background(), nil)
	var failure *icloud.StorageError
	if !errors.As(err, &failure) || failure.Stage != "purchase-store-reconnect-required" || store.loads != 1 || store.storeSaves != 1 {
		t.Fatal("preflight reused a rejected token instead of requiring fresh authentication")
	}
	if err := l.saveStorePurchaseSession(); err != nil || store.storeSaves != 2 {
		t.Fatal("rejected state could not be checkpointed")
	}
}

func TestAbsentOrUnreadableStoreSessionDoesNotRequestLogin(t *testing.T) {
	for _, data := range [][]byte{nil, []byte("invalid")} {
		store := &commerceCheckpointStore{memoryStore: memoryStore{device: syntheticAccountDevice(1, "C02TEST00001")}, data: data}
		login := &Login{store: store, creds: Credentials{AppleID: "owner@example.test"}, client: &Client{DSID: "1234"}}
		ready, err := login.RestoreStorePurchaseSession(context.Background())
		if err != nil || ready || login.StorePurchaseSessionNeedsReauthentication() || store.loads != 1 {
			t.Fatal("absent or unreadable checkpoint triggered Store authentication")
		}
	}
}

func TestExplicitStoreRefreshDoesNotAcceptSavedSessionWithoutPassword(t *testing.T) {
	device := syntheticAccountDevice(1, "C02TEST00001")
	store := &commerceCheckpointStore{memoryStore: memoryStore{device: device}, data: rejectedCommerceCheckpoint(t, device)}
	l := &Login{store: store, creds: Credentials{AppleID: "owner@example.test"}, client: &Client{DSID: "1234"}}
	_, _ = l.RestoreStorePurchaseSession(context.Background())
	_, err := l.RefreshSkillStoragePurchaseSession(context.Background(), nil)
	var failure *icloud.StorageError
	if !errors.As(err, &failure) || failure.Stage != "purchase-store-reconnect-required" || store.loads != 1 || store.storeSaves != 1 || l.StorePurchaseSessionReady() {
		t.Fatal("explicit refresh silently reused saved credentials")
	}
}

func TestAccountStoreHardwareIsolationAcrossAccounts(t *testing.T) {
	deviceA := syntheticAccountDevice(10, "C02ACCT0000A")
	deviceB := syntheticAccountDevice(20, "C02ACCT0000B")
	storeA := &commerceCheckpointStore{memoryStore: memoryStore{device: deviceA}, data: rejectedCommerceCheckpoint(t, deviceA)}
	storeB := &commerceCheckpointStore{memoryStore: memoryStore{device: deviceB}, data: rejectedCommerceCheckpoint(t, deviceA)}

	loginA := &Login{store: storeA, creds: Credentials{AppleID: "owner@example.test"}, client: &Client{DSID: "1234"}}
	loginB := &Login{store: storeB, creds: Credentials{AppleID: "owner@example.test"}, client: &Client{DSID: "1234"}}

	macA, err := loginA.accountStoreHardware()
	if err != nil {
		t.Fatal(err)
	}
	macB, err := loginB.accountStoreHardware()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(macA, macB) {
		t.Fatalf("separate account devices shared Store MAC %x", macA)
	}

	// Account B must reject a checkpoint minted with Account A's MAC/GUID
	// (including legacy shared host-NIC checkpoints) rather than reusing it.
	ready, err := loginB.RestoreStorePurchaseSession(context.Background())
	if err != nil || ready || loginB.storeCommerce != nil || loginB.StorePurchaseSessionNeedsReauthentication() {
		t.Fatal("account restored a checkpoint bound to a different device MAC/GUID")
	}

	// Without a persisted device identity, accountStoreHardware must fail
	// closed instead of falling back to the host's physical NIC.
	noDevice := &Login{store: &commerceCheckpointStore{}, creds: Credentials{AppleID: "owner@example.test"}, client: &Client{DSID: "1234"}}
	_, err = noDevice.accountStoreHardware()
	var failure *icloud.StorageError
	if !errors.As(err, &failure) || failure.Stage != "purchase-store-device-identity" {
		t.Fatalf("missing device did not fail closed: %v", err)
	}
}
